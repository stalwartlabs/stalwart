/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::mapping::principal::ResourceDelegates;
use common::{Server, auth::AccessToken, cache::invalidate::CacheInvalidationBuilder};
use registry::{
    schema::{
        enums::DnsRecordType,
        prelude::ObjectInner,
        structs::{DnsManagement, Domain, Task, TaskDnsManagement, TaskStatus},
    },
    types::map::Map,
};
use services::task_manager::reconcile::schedule_replacing;
use store::write::BatchBuilder;
use trc::AddContext;
use types::id::Id;
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use services::task_manager::tasks::rebuild_shares::RevokeAccountGrants;
// SPDX-SnippetEnd

#[derive(Default)]
pub(super) struct WriteEffects {
    pub invalidations: CacheInvalidationBuilder,
    pub republish_mx: bool,
    resource_delegates: Vec<ResourceDelegates>,
}

trait MxRepublish {
    fn schedule_mx_republish(&self) -> impl Future<Output = trc::Result<()>> + Send;
}

impl WriteEffects {
    pub fn reconcile_delegates(&mut self, id: Id, object: &ObjectInner) {
        if let ObjectInner::Account(account) = object {
            self.resource_delegates
                .extend(ResourceDelegates::reconcile(id, account));
        }
    }

    #[cfg_attr(not(feature = "enterprise"), allow(unused_mut))]
    pub async fn finish(mut self, server: &Server, access_token: &AccessToken) -> trc::Result<()> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        server
            .revoke_tenant_move_grants(&mut self.invalidations)
            .await;
        // SPDX-SnippetEnd
        let result = server.invalidate_caches(self.invalidations).await;

        if self.republish_mx
            && let Err(err) = server.schedule_mx_republish().await
        {
            trc::error!(err.details("Failed to schedule MX DNS republish"));
        }

        for delegates in &self.resource_delegates {
            if let Err(err) = delegates.apply(server, access_token).await {
                trc::error!(
                    err.account_id(delegates.resource_id())
                        .details("Failed to apply resource delegates")
                        .caused_by(trc::location!())
                );
            }
        }

        result
    }
}

impl MxRepublish for Server {
    async fn schedule_mx_republish(&self) -> trc::Result<()> {
        let domains = self
            .registry()
            .list::<Domain>()
            .await
            .caused_by(trc::location!())?;
        let mut batch = BatchBuilder::new();
        for domain in domains {
            let DnsManagement::Automatic(props) = &domain.object.dns_management else {
                continue;
            };
            let update_records = [DnsRecordType::Mx, DnsRecordType::Spf, DnsRecordType::Tlsa]
                .into_iter()
                .filter(|record| props.publish_records.contains(record))
                .collect::<Vec<_>>();
            if update_records.is_empty() {
                continue;
            }
            schedule_replacing(
                self,
                &mut batch,
                Task::DnsManagement(TaskDnsManagement {
                    domain_id: domain.id.id(),
                    update_records: Map::new(update_records),
                    on_success_renew_certificate: false,
                    status: TaskStatus::now(),
                }),
            )
            .await?;
            batch.commit_point();
        }
        if !batch.is_empty() {
            self.commit_batch(batch).await?;
        }
        Ok(())
    }
}
