/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{Server, auth::AccessToken};
use groupware::{cache::GroupwareCache, calendar::Calendar};
use registry::schema::structs::Account;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder},
};
use trc::AddContext;
use types::{
    acl::{Acl, AclGrant},
    collection::Collection,
    id::Id,
};
use utils::map::bitmap::Bitmap;

const RESOURCE_DELEGATE_RIGHTS: Bitmap<Acl> = Bitmap::from_bits(
    (1 << Acl::Read as u64)
        | (1 << Acl::ReadItems as u64)
        | (1 << Acl::AddItems as u64)
        | (1 << Acl::ModifyItems as u64)
        | (1 << Acl::RemoveItems as u64)
        | (1 << Acl::ModifyRSVP as u64)
        | (1 << Acl::SchedulingReadFreeBusy as u64)
        | (1 << Acl::SchedulingReply as u64),
);
const MAX_DELEGATE_WRITE_ATTEMPTS: usize = 3;

pub struct ResourceDelegates {
    resource_id: u32,
    delegates: Vec<u32>,
}

impl ResourceDelegates {
    pub fn reconcile(resource_id: Id, account: &Account) -> Option<Self> {
        let Account::Resource(account) = account else {
            return None;
        };
        Some(ResourceDelegates {
            resource_id: resource_id.document_id(),
            delegates: account.delegate_ids.iter().map(Id::document_id).collect(),
        })
    }

    pub fn resource_id(&self) -> u32 {
        self.resource_id
    }

    pub async fn apply(&self, server: &Server, access_token: &AccessToken) -> trc::Result<()> {
        let account_id = self.resource_id;
        let resource = server
            .account(account_id)
            .await
            .caused_by(trc::location!())?;
        let Some(calendar_id) = server
            .get_or_create_default_calendar(&resource, &resource)
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(());
        };

        for attempt in 1..=MAX_DELEGATE_WRITE_ATTEMPTS {
            let Some(calendar_) = server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                    account_id,
                    Collection::Calendar,
                    calendar_id,
                ))
                .await
                .caused_by(trc::location!())?
            else {
                return Ok(());
            };
            let calendar = calendar_
                .to_unarchived::<Calendar>()
                .caused_by(trc::location!())?;
            let mut new_calendar = calendar
                .deserialize::<Calendar>()
                .caused_by(trc::location!())?;
            self.apply_to(&mut new_calendar.acls);
            if new_calendar.acls.len() == calendar.inner.acls.len()
                && calendar
                    .inner
                    .acls
                    .iter()
                    .zip(new_calendar.acls.iter())
                    .all(|(current, new)| current == new)
            {
                return Ok(());
            }

            let mut batch = BatchBuilder::new();
            new_calendar
                .update(
                    access_token.changed_by().charged_to(&resource),
                    calendar,
                    account_id,
                    calendar_id,
                    &mut batch,
                )
                .caused_by(trc::location!())?;
            match server.commit_batch(batch).await {
                Ok(_) => return Ok(()),
                Err(err) if err.is_assertion_failure() && attempt < MAX_DELEGATE_WRITE_ATTEMPTS => {
                }
                Err(err) => return Err(err.caused_by(trc::location!())),
            }
        }

        Ok(())
    }

    fn apply_to(&self, acls: &mut Vec<AclGrant>) {
        acls.retain_mut(|grant| {
            if self.delegates.contains(&grant.account_id) {
                grant.grants.union(&RESOURCE_DELEGATE_RIGHTS);
                true
            } else {
                grant.grants != RESOURCE_DELEGATE_RIGHTS
            }
        });
        for &account_id in &self.delegates {
            if !acls.iter().any(|grant| grant.account_id == account_id) {
                acls.push(AclGrant {
                    account_id,
                    grants: RESOURCE_DELEGATE_RIGHTS,
                });
            }
        }
    }
}
