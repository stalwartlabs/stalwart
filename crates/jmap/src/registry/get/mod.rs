/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{
    EnterpriseRegistry,
    mapping::{RegistryGetResponse, calendar_link::CalendarScope, video_provider::ProviderAdmin},
};
use common::{Server, auth::AccessToken};
use computed::ComputedProperties;
use email::sieve::rules::SenderListKind;
use jmap_proto::{
    method::get::{GetRequest, GetResponse},
    object::registry::Registry,
};
use jmap_tools::Key;
use registry::{
    jmap::{IntoValue, JmapValue, RegistryValue, ValueOptions},
    schema::prelude::{OBJ_SINGLETON, Object, ObjectType, Property},
    types::id::ObjectId,
};
use scheduling::registry::{SchedulingCaches, is_scheduling_type, refresh};
use store::{ahash::AHashSet, registry::RegistryQuery};
use trc::AddContext;
use types::id::Id;
use visibility::ObjectFilters;

mod computed;
mod visibility;

pub(crate) use visibility::VisibleObjects;

pub trait RegistryGet: Sync + Send {
    fn registry_get(
        &self,
        object_type: ObjectType,
        request: GetRequest<Registry>,
        access_token: &AccessToken,
    ) -> impl Future<Output = trc::Result<GetResponse<Registry>>> + Send;
}

impl RegistryGet for Server {
    async fn registry_get(
        &self,
        object_type: ObjectType,
        mut request: GetRequest<Registry>,
        access_token: &AccessToken,
    ) -> trc::Result<GetResponse<Registry>> {
        if self.registry().is_bootstrap_mode() && !matches!(object_type, ObjectType::Bootstrap) {
            return Err(trc::JmapEvent::Forbidden.into_err().details(concat!(
                "The server is in bootstrap mode. Only the 'Bootstrap' object type ",
                "can be accessed until the bootstrap process is complete.",
            )));
        }
        self.assert_enterprise_object(object_type)?;

        let object_flags = object_type.flags();
        let filters = ObjectFilters::new(object_flags, access_token);
        let (ids, not_found_ids) = request.unwrap_ids(self.core.jmap.get_max_objects)?;
        let has_properties = request.properties.is_some();
        let mut get = RegistryGetResponse {
            access_token,
            server: self,
            account_id: request.account_id.document_id(),
            object_type,
            ids,
            properties: request
                .properties
                .take()
                .map(|p| p.unwrap())
                .unwrap_or_default()
                .into_iter()
                .filter_map(|prop| prop.try_unwrap())
                .collect::<AHashSet<_>>(),
            response: GetResponse {
                account_id: request.account_id.into(),
                state: None,
                list: vec![],
                not_found: not_found_ids,
            },
            object_flags,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            is_tenant_filtered: filters.is_tenant_filtered,
            // SPDX-SnippetEnd
            is_account_filtered: filters.is_account_filtered,
        };
        if has_properties {
            get.properties.insert(Property::Id);
        }

        if object_type == ObjectType::CalendarLink {
            access_token.assert_calendars()?;
        }
        let get = match object_type {
            ObjectType::AcmeProvider
            | ObjectType::AddressBook
            | ObjectType::AllowedIp
            | ObjectType::Application
            | ObjectType::Asn
            | ObjectType::Authentication
            | ObjectType::BlobStore
            | ObjectType::BlockedIp
            | ObjectType::Cache
            | ObjectType::Calendar
            | ObjectType::CalendarAlarm
            | ObjectType::CalendarScheduling
            | ObjectType::Branding
            | ObjectType::Certificate
            | ObjectType::ExternalPublicKey
            | ObjectType::SmimeTrustAnchor
            | ObjectType::SymmetricKey
            | ObjectType::Coordinator
            | ObjectType::DataRetention
            | ObjectType::DataStore
            | ObjectType::Directory
            | ObjectType::DkimReportSettings
            | ObjectType::DmarcReportSettings
            | ObjectType::DnsResolver
            | ObjectType::DnsServer
            | ObjectType::Email
            | ObjectType::Encryption
            | ObjectType::EventTracingLevel
            | ObjectType::FileStorage
            | ObjectType::Http
            | ObjectType::HttpForm
            | ObjectType::HttpLookup
            | ObjectType::Imap
            | ObjectType::InMemoryStore
            | ObjectType::Jmap
            | ObjectType::SystemSettings
            | ObjectType::MemoryLookupKey
            | ObjectType::MemoryLookupKeyValue
            | ObjectType::Metadata
            | ObjectType::Metrics
            | ObjectType::MtaConnectionStrategy
            | ObjectType::MtaDeliverySchedule
            | ObjectType::MtaExtensions
            | ObjectType::MtaHook
            | ObjectType::MtaInboundSession
            | ObjectType::MtaInboundThrottle
            | ObjectType::MtaMilter
            | ObjectType::MtaOutboundStrategy
            | ObjectType::MtaOutboundThrottle
            | ObjectType::MtaQueueQuota
            | ObjectType::MtaRoute
            | ObjectType::MtaStageAuth
            | ObjectType::MtaStageConnect
            | ObjectType::MtaStageData
            | ObjectType::MtaStageEhlo
            | ObjectType::MtaStageMail
            | ObjectType::MtaStageRcpt
            | ObjectType::MtaSts
            | ObjectType::MtaTlsStrategy
            | ObjectType::MtaVirtualQueue
            | ObjectType::NetworkListener
            | ObjectType::ClusterRole
            | ObjectType::OidcProvider
            | ObjectType::ReportSettings
            | ObjectType::Search
            | ObjectType::SearchStore
            | ObjectType::Security
            | ObjectType::SenderAuth
            | ObjectType::Sharing
            | ObjectType::SieveSystemInterpreter
            | ObjectType::SieveSystemScript
            | ObjectType::SieveUserInterpreter
            | ObjectType::SieveUserScript
            | ObjectType::SpamClassifier
            | ObjectType::SpamDnsblServer
            | ObjectType::SpamDnsblSettings
            | ObjectType::SpamFileExtension
            | ObjectType::SpamPyzor
            | ObjectType::SpamRule
            | ObjectType::SpamSettings
            | ObjectType::SpamTag
            | ObjectType::SpfReportSettings
            | ObjectType::StoreLookup
            | ObjectType::TaskManager
            | ObjectType::TlsReportSettings
            | ObjectType::Tracer
            | ObjectType::WebDav
            | ObjectType::Exchange
            | ObjectType::WebHook
            | ObjectType::Account
            | ObjectType::DsnReportSettings
            | ObjectType::MailingList
            | ObjectType::OAuthClient
            | ObjectType::OAuthGrant
            | ObjectType::Role
            | ObjectType::PublicKey
            | ObjectType::DkimSignature
            | ObjectType::Domain
            | ObjectType::PublicOptOut
            | ObjectType::BookingPage
            | ObjectType::Booking
            | ObjectType::Poll
            | ObjectType::PollResponse
            | ObjectType::CalendarLink
            | ObjectType::MaskedEmail => get.objects().await?,
            ObjectType::VideoProvider if !access_token.is_provider_admin() => {
                get.video_providers().await?
            }
            ObjectType::VideoProvider => get.objects().await?,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            ObjectType::AiModel
            | ObjectType::Alert
            | ObjectType::MessagingGateway
            | ObjectType::Enterprise
            | ObjectType::MetricsStore
            | ObjectType::SpamAi
            | ObjectType::TracingStore
            | ObjectType::Tenant => get.objects().await?,
            // SPDX-SnippetEnd
            ObjectType::QueuedMessage => get.queued_messages().await?,
            ObjectType::IndexQueueStatus => get.index_queues().await?,
            ObjectType::Task => get.tasks().await?,
            ObjectType::ClusterNode => get.cluster_nodes().await?,
            ObjectType::ArfExternalReport
            | ObjectType::DmarcExternalReport
            | ObjectType::TlsExternalReport
            | ObjectType::DmarcInternalReport
            | ObjectType::TlsInternalReport => get.reports().await?,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            ObjectType::ArchivedItem => get.archived_items().await?,
            #[cfg(feature = "enterprise")]
            ObjectType::Metric => get.metrics().await?,
            #[cfg(feature = "enterprise")]
            ObjectType::Trace => get.traces().await?,
            // SPDX-SnippetEnd
            ObjectType::SpamTrainingSample => get.spam_samples().await?,
            ObjectType::Log => get.logs().await?,
            ObjectType::Bootstrap => get.bootstrap().await?,
            ObjectType::CalendarSettings => get.calendar_settings().await?,
            ObjectType::BookingProfile => get.booking_profile().await?,
            ObjectType::BookingSlot => get.booking_slots().await?,
            ObjectType::AccountSettings
            | ObjectType::ApiKey
            | ObjectType::AccountPassword
            | ObjectType::AppPassword
            | ObjectType::Passkey => get.account().await?,
            ObjectType::MailRule => get.mail_rules().await?,
            ObjectType::BlockedSender => get.sender_list(SenderListKind::Blocked).await?,
            ObjectType::SafeSender => get.sender_list(SenderListKind::Safe).await?,
            ObjectType::Action => get.not_found_any(),
        };
        Ok(get.response)
    }
}

impl RegistryGetResponse<'_> {
    async fn objects(mut self) -> trc::Result<Self> {
        let server = self.server;
        let value_options = ValueOptions {
            include_secrets: server.core.network.include_secrets,
        };
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let access_token = self.access_token;
        // SPDX-SnippetEnd
        let object_type = self.object_type;
        let filters = ObjectFilters {
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            is_tenant_filtered: self.is_tenant_filtered,
            // SPDX-SnippetEnd
            is_account_filtered: self.is_account_filtered,
        };
        let is_account_filtered = self.is_account_filtered;
        let is_singleton = (self.object_flags & OBJ_SINGLETON) != 0;

        let query = RegistryQuery::new(object_type);
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let query = query.with_tenant(access_token.tenant_id());
        // SPDX-SnippetEnd
        let ids = if let Some(ids) = self.ids.take() {
            ids
        } else {
            server
                .registry()
                .query::<Vec<Id>>(
                    query
                        .with_account(self.account_id)
                        .with_limit(server.core.jmap.get_max_objects),
                )
                .await
                .caused_by(trc::location!())?
        };
        self.response.list.reserve(ids.len());
        let mut scheduling_caches =
            is_scheduling_type(object_type).then(|| SchedulingCaches::new(self.access_token));

        for id in ids {
            let mut object = if let Some(object) = server
                .registry()
                .get(ObjectId::new(object_type, id))
                .await
                .caused_by(trc::location!())?
            {
                if filters
                    .hides(
                        server,
                        self.access_token,
                        self.account_id,
                        &object.inner,
                        scheduling_caches.as_mut(),
                    )
                    .await?
                {
                    self.not_found(id);
                    continue;
                }
                object
            } else if id.is_singleton() && is_singleton {
                Object::from(object_type)
            } else {
                self.not_found(id);
                continue;
            };

            if scheduling_caches.is_some() {
                Box::pin(refresh(server, id, &mut object)).await?;
            }
            let computed = ComputedProperties {
                server,
                is_account_filtered,
                properties: &self.properties,
            }
            .values(id, &mut object, scheduling_caches.as_mut())
            .await?;
            let mut object = object.into_value_with(value_options);
            if let JmapValue::Object(object) = &mut object {
                for (property, value) in computed {
                    object.insert_unchecked(property, value);
                }
            }

            self.insert(id, object);
        }

        Ok(self)
    }
}

pub(crate) struct RequestedIds(Option<Vec<Id>>);

impl RequestedIds {
    pub fn take(&mut self, id: Id) -> bool {
        let Some(ids) = &mut self.0 else {
            return true;
        };
        match ids.binary_search(&id) {
            Ok(idx) => {
                ids.remove(idx);
                true
            }
            Err(_) => false,
        }
    }
}

impl RegistryGetResponse<'_> {
    pub fn insert(&mut self, id: Id, mut value: JmapValue<'static>) {
        if let JmapValue::Object(object) = &mut value {
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            let is_tenant_removed =
                self.is_tenant_filtered && self.access_token.tenant_id().is_some();
            #[cfg(feature = "enterprise")]
            if is_tenant_removed {
                object.remove(&Key::Property(Property::MemberTenantId));
            }
            // SPDX-SnippetEnd
            #[cfg(not(feature = "enterprise"))]
            let is_tenant_removed = false;
            if !is_tenant_removed
                && self.is_account_filtered
                && !is_scheduling_type(self.object_type)
            {
                object.remove(&Key::Property(Property::AccountId));
            }

            object.insert_unchecked(Property::Id, RegistryValue::Id(id));
            if !self.properties.is_empty() {
                object.as_mut_vec().retain_mut(|(prop, _)| {
                    prop.as_property()
                        .is_some_and(|prop| self.properties.contains(prop))
                });
            }
        }
        self.response.list.push(value);
    }

    pub fn wants(&self, property: Property) -> bool {
        self.properties.is_empty() || self.properties.contains(&property)
    }

    pub fn not_found(&mut self, id: Id) {
        self.response.push_not_found(id);
    }

    pub fn take_ids(&mut self) -> RequestedIds {
        RequestedIds(self.ids.take().map(|mut ids| {
            ids.sort_unstable();
            ids.dedup();
            ids
        }))
    }

    pub fn not_found_ids(&mut self, ids: RequestedIds) {
        for id in ids.0.into_iter().flatten() {
            self.not_found(id);
        }
    }

    pub fn wants_singleton(&mut self) -> bool {
        let Some(ids) = self.ids.take() else {
            return true;
        };
        let mut wants_singleton = false;
        for id in ids {
            if id.is_singleton() {
                wants_singleton = true;
            } else {
                self.not_found(id);
            }
        }
        wants_singleton
    }

    pub fn not_found_any(mut self) -> Self {
        for id in self.ids.take().unwrap_or_default() {
            self.response.push_not_found(id);
        }
        self
    }
}
