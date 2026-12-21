/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::context::EasContext;
use crate::{
    push::{ExchangePush, ExchangeReceiver},
    session::ExchangeSessionSlot,
    store::FolderRef,
};
use common::{
    Server,
    ipc::{PushNotification, ViewerStateChange},
};
use smallvec::SmallVec;
use std::{future::pending, mem, sync::Arc, time::Duration};
use tokio::{
    sync::{oneshot, watch},
    time::{Instant, sleep_until},
};
use types::type_state::DataType;
use utils::map::bitmap::Bitmap;

const WATCHED_TYPES: [DataType; 6] = [
    DataType::Email,
    DataType::Mailbox,
    DataType::Calendar,
    DataType::CalendarEvent,
    DataType::AddressBook,
    DataType::ContactCard,
];

const PARKED_TTL_SLACK: Duration = Duration::from_secs(60);

pub struct ChangeWait {
    receiver: ExchangeReceiver,
    notifications: Vec<PushNotification>,
    accounts: SmallVec<[u32; 2]>,
    types: Bitmap<DataType>,
    deadline: Instant,
    superseded: Option<oneshot::Receiver<()>>,
    own_syncs: Option<(watch::Sender<OwnSyncs>, watch::Receiver<OwnSyncs>)>,
}

struct ParkedPing {
    _release: oneshot::Sender<()>,
    own_syncs: watch::Sender<OwnSyncs>,
}

#[derive(Default)]
pub struct OwnSyncs {
    running: u32,
    folders: SmallVec<[(u32, FolderRef); 4]>,
}

pub struct OwnSyncGuard {
    own_syncs: watch::Sender<OwnSyncs>,
}

pub enum Settled {
    Written(SmallVec<[(u32, FolderRef); 4]>),
    Unwritten,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    Changed(Bitmap<DataType>),
    Expired,
}

impl ChangeWait {
    pub fn new(server: &Server, ctx: &EasContext<'_>, heartbeat: u32) -> Self {
        let mut types = Bitmap::from_iter(WATCHED_TYPES);
        types.intersection(&ctx.data_types);
        ChangeWait {
            receiver: server.subscribe_exchange(&ctx.access_token, types),
            notifications: Vec::new(),
            accounts: SmallVec::from_elem(ctx.account_id, 1),
            types,
            deadline: Instant::now() + Duration::from_secs(u64::from(heartbeat)),
            superseded: None,
            own_syncs: None,
        }
    }

    pub fn supersede_parked(&mut self, server: &Server, ctx: &EasContext<'_>) {
        let (release, superseded) = oneshot::channel();
        let (own_syncs, own_receiver) = watch::channel(OwnSyncs::default());
        let own_sender = own_syncs.clone();
        let ttl = self.deadline.saturating_duration_since(Instant::now()) + PARKED_TTL_SLACK;
        if server
            .insert_exchange_session(
                ctx.device_account,
                u128::from(ctx.device.slot),
                Arc::new(ParkedPing {
                    _release: release,
                    own_syncs,
                }),
                ttl,
            )
            .is_ok()
        {
            self.superseded = Some(superseded);
            self.own_syncs = Some((own_sender, own_receiver));
        }
    }

    pub async fn settle(&mut self) -> Settled {
        let Some((own_sender, own_receiver)) = &mut self.own_syncs else {
            return Settled::Unwritten;
        };
        loop {
            tokio::select! {
                settled = own_receiver.wait_for(|syncs| syncs.running == 0) => {
                    let settled = settled.ok();
                    if settled.is_none_or(|syncs| syncs.folders.is_empty()) {
                        return Settled::Unwritten;
                    }
                }
                _ = sleep_until(self.deadline) => return Settled::Expired,
                _ = released(&mut self.superseded) => return Settled::Expired,
            }
            let mut settled = None;
            own_sender.send_if_modified(|syncs| {
                if syncs.running == 0 {
                    settled = Some(mem::take(&mut syncs.folders));
                }
                false
            });
            match settled {
                Some(folders) if folders.is_empty() => return Settled::Unwritten,
                Some(folders) => return Settled::Written(folders),
                None => {}
            }
        }
    }

    pub fn watch(&mut self, accounts: impl Iterator<Item = u32>) {
        for account_id in accounts {
            if !self.accounts.contains(&account_id) {
                self.accounts.push(account_id);
            }
        }
    }

    pub async fn next(&mut self) -> WaitOutcome {
        loop {
            self.notifications.clear();
            tokio::select! {
                is_open = self.receiver.recv(&mut self.notifications) => {
                    if !is_open {
                        return WaitOutcome::Expired;
                    }
                    let changed = self.changed_types();
                    if !changed.is_empty() {
                        return WaitOutcome::Changed(changed);
                    }
                }
                _ = sleep_until(self.deadline) => return WaitOutcome::Expired,
                _ = released(&mut self.superseded) => return WaitOutcome::Expired,
            }
        }
    }

    fn changed_types(&self) -> Bitmap<DataType> {
        let mut changed = Bitmap::new();
        for notification in &self.notifications {
            match notification {
                PushNotification::StateChange(change)
                | PushNotification::ViewerStateChange(ViewerStateChange { change, .. })
                    if self.accounts.contains(&change.account_id) =>
                {
                    changed.union(&change.types);
                }
                PushNotification::EmailPush(push) if self.accounts.contains(&push.account_id) => {
                    changed.insert(DataType::Email);
                }
                _ => {}
            }
        }
        changed.intersection(&self.types);
        changed
    }
}

impl OwnSyncGuard {
    pub fn begin(
        server: &Server,
        ctx: &EasContext<'_>,
        folders: &[(u32, FolderRef)],
    ) -> Option<Self> {
        let parked = server
            .exchange_session::<ParkedPing>(ctx.device_account, u128::from(ctx.device.slot))?;
        if parked.own_syncs.receiver_count() == 0 {
            return None;
        }
        parked.own_syncs.send_modify(|syncs| {
            syncs.running += 1;
            for folder in folders {
                if !syncs.folders.contains(folder) {
                    syncs.folders.push(*folder);
                }
            }
        });
        Some(OwnSyncGuard {
            own_syncs: parked.own_syncs.clone(),
        })
    }
}

impl Drop for OwnSyncGuard {
    fn drop(&mut self) {
        self.own_syncs.send_modify(|syncs| {
            syncs.running = syncs.running.saturating_sub(1);
        });
    }
}

async fn released(superseded: &mut Option<oneshot::Receiver<()>>) {
    match superseded {
        Some(superseded) => {
            let _ = superseded.await;
        }
        None => pending().await,
    }
}
