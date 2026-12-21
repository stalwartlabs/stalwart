/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    estimate::{FolderProbe, MailHierarchy, MailProbes},
    groupware::{GroupwareProbe, GroupwareProbes, Hierarchy},
};
use ::email::cache::MessageCacheFetch;
use common::Server;
use smallvec::SmallVec;
use types::type_state::DataType;
use utils::map::bitmap::Bitmap;

pub enum Probe {
    Mail(FolderProbe),
    Groupware(GroupwareProbe),
}

struct AccountProbes {
    account_id: u32,
    mail: MailProbes,
    mail_slots: Vec<usize>,
    groupware: GroupwareProbes,
    groupware_slots: Vec<usize>,
    seen: Option<u64>,
    hierarchy: Option<MailHierarchy>,
}

#[derive(Default)]
pub struct WatchProbes {
    accounts: SmallVec<[AccountProbes; 2]>,
}

impl WatchProbes {
    pub fn push(&mut self, account_id: u32, slot: usize, probe: Probe) {
        if !self
            .accounts
            .iter()
            .any(|account| account.account_id == account_id)
        {
            self.accounts.push(AccountProbes {
                account_id,
                mail: MailProbes::default(),
                mail_slots: Vec::new(),
                groupware: GroupwareProbes::default(),
                groupware_slots: Vec::new(),
                seen: None,
                hierarchy: None,
            });
        }
        let Some(account) = self
            .accounts
            .iter_mut()
            .find(|account| account.account_id == account_id)
        else {
            return;
        };
        match probe {
            Probe::Mail(probe) => {
                account.mail.push(probe);
                account.mail_slots.push(slot);
            }
            Probe::Groupware(probe) => {
                account.groupware.push(probe);
                account.groupware_slots.push(slot);
            }
        }
    }

    pub fn set(&mut self, account_id: u32, slot: usize, probe: Probe) {
        let Some(account) = self
            .accounts
            .iter_mut()
            .find(|account| account.account_id == account_id)
        else {
            return self.push(account_id, slot, probe);
        };
        match probe {
            Probe::Mail(probe) => match account.mail_slots.iter().position(|held| *held == slot) {
                Some(index) => {
                    account.mail.replace(index, probe);
                    account.seen = None;
                }
                None => self.push(account_id, slot, Probe::Mail(probe)),
            },
            Probe::Groupware(probe) => {
                match account
                    .groupware_slots
                    .iter()
                    .position(|held| *held == slot)
                {
                    Some(index) => account.groupware.replace(index, probe),
                    None => self.push(account_id, slot, Probe::Groupware(probe)),
                }
            }
        }
    }

    pub fn clear(&mut self) {
        self.accounts.clear();
    }

    pub fn account_ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.accounts.iter().map(|account| account.account_id)
    }

    pub async fn scan(
        &mut self,
        server: &Server,
        woken: Bitmap<DataType>,
        mut report: impl FnMut(usize),
    ) -> trc::Result<Hierarchy> {
        for account in &mut self.accounts {
            if !account.mail.is_empty() {
                let cache = server.get_cached_messages(account.account_id).await?;
                let digest = account
                    .hierarchy
                    .get_or_insert_with(|| MailHierarchy::new(&cache));
                if !digest.matches(&cache) || account.mail.has_missing_mailbox(&cache) {
                    return Ok(Hierarchy::Changed);
                }
                if account.seen != Some(cache.last_change_id) {
                    account.seen = Some(cache.last_change_id);
                    let slots = &account.mail_slots;
                    account.mail.scan(&cache, |index| {
                        if let Some(slot) = slots.get(index) {
                            report(*slot);
                        }
                    });
                }
            }
            if !account.groupware.is_empty() {
                let slots = &account.groupware_slots;
                let hierarchy = account
                    .groupware
                    .scan(server, account.account_id, woken, |index, count| {
                        if count > 0
                            && let Some(slot) = slots.get(index)
                        {
                            report(*slot);
                        }
                    })
                    .await?;
                if hierarchy == Hierarchy::Changed {
                    return Ok(Hierarchy::Changed);
                }
            }
        }
        Ok(Hierarchy::Unchanged)
    }
}
