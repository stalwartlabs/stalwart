/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::context::EasContext;
use crate::{
    push::{ExchangePush, ExchangeReceiver},
    session::ExchangeSessionSlot,
};
use common::{
    Server,
    ipc::{PushNotification, ViewerStateChange},
};
use smallvec::SmallVec;
use std::{future::pending, sync::Arc, time::Duration};
use tokio::{
    sync::oneshot,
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
}

struct ParkedPing {
    _release: oneshot::Sender<()>,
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
        }
    }

    pub fn supersede_parked(&mut self, server: &Server, ctx: &EasContext<'_>) {
        let (release, superseded) = oneshot::channel();
        let ttl = self.deadline.saturating_duration_since(Instant::now()) + PARKED_TTL_SLACK;
        if server
            .insert_exchange_session(
                ctx.device_account,
                u128::from(ctx.device.slot),
                Arc::new(ParkedPing { _release: release }),
                ttl,
            )
            .is_ok()
        {
            self.superseded = Some(superseded);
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

async fn released(superseded: &mut Option<oneshot::Receiver<()>>) {
    match superseded {
        Some(superseded) => {
            let _ = superseded.await;
        }
        None => pending().await,
    }
}
