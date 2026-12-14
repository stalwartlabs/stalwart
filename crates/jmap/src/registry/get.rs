/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{
    EnterpriseRegistry,
    mapping::{
        RegistryGetResponse,
        account::account_get,
        booking_profile::booking_profile_get,
        booking_slot::booking_slot_get,
        bootstrap::bootstrap_get,
        calendar_settings::calendar_settings_get,
        cluster::cluster_node_get,
        index_queue::index_queue_status_get,
        log::log_get,
        public_key::PublicKeyManagement,
        queued_message::queued_message_get,
        report::report_get,
        spam_sample::spam_sample_get,
        task::task_get,
        video_provider::{is_provider_admin, video_provider_get},
    },
};
use common::{Server, auth::AccessToken, network::dkim::generate_dkim_public_key};
use email::sieve::rules::SenderListKind;
use jmap_proto::{
    method::get::{GetRequest, GetResponse},
    object::registry::Registry,
};
use jmap_tools::{Key, Map};
use registry::{
    jmap::{IntoValue, JmapValue, RegistryValue, ValueOptions},
    schema::{
        enums::Permission,
        prelude::{OBJ_FILTER_ACCOUNT, OBJ_SINGLETON, Object, ObjectInner, ObjectType, Property},
        structs::Account,
    },
    types::id::ObjectId,
};
use scheduling::registry::{SchedulingCaches, SharedAccess};
use store::{ahash::AHashSet, registry::RegistryQuery};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use registry::schema::prelude::OBJ_FILTER_TENANT;
// SPDX-SnippetEnd
use trc::AddContext;
use types::id::Id;
use utils::map::vec_map::VecMap;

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
        // Initial assertions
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
            // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            is_tenant_filtered: filters.is_tenant_filtered,
            // SPDX-SnippetEnd
            is_account_filtered: filters.is_account_filtered,
        };
        if has_properties {
            get.properties.insert(Property::Id);
        }

        match object_type {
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
            | ObjectType::MaskedEmail => registry_object_get(get).await,
            ObjectType::VideoProvider if !is_provider_admin(access_token) => {
                video_provider_get(get).await.map(|get| get.into_response())
            }
            ObjectType::VideoProvider => registry_object_get(get).await,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            ObjectType::AiModel
            | ObjectType::Alert
            | ObjectType::MessagingGateway
            | ObjectType::Enterprise
            | ObjectType::MetricsStore
            | ObjectType::SpamAi
            | ObjectType::TracingStore
            | ObjectType::Tenant => registry_object_get(get).await,
            // SPDX-SnippetEnd
            ObjectType::QueuedMessage => {
                queued_message_get(get).await.map(|get| get.into_response())
            }
            ObjectType::IndexQueueStatus => index_queue_status_get(get)
                .await
                .map(|get| get.into_response()),
            ObjectType::Task => task_get(get).await.map(|get| get.into_response()),
            ObjectType::ClusterNode => cluster_node_get(get).await.map(|get| get.into_response()),
            ObjectType::ArfExternalReport
            | ObjectType::DmarcExternalReport
            | ObjectType::TlsExternalReport
            | ObjectType::DmarcInternalReport
            | ObjectType::TlsInternalReport => report_get(get).await.map(|get| get.into_response()),

            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            ObjectType::ArchivedItem => {
                crate::registry::mapping::archived_item::archived_item_get(get)
                    .await
                    .map(|get| get.into_response())
            }
            #[cfg(feature = "enterprise")]
            ObjectType::Metric => crate::registry::mapping::telemetry::metric_get(get)
                .await
                .map(|get| get.into_response()),
            #[cfg(feature = "enterprise")]
            ObjectType::Trace => crate::registry::mapping::telemetry::trace_get(get)
                .await
                .map(|get| get.into_response()),
            // SPDX-SnippetEnd
            ObjectType::SpamTrainingSample => {
                spam_sample_get(get).await.map(|get| get.into_response())
            }
            ObjectType::Log => log_get(get).await.map(|get| get.into_response()),
            ObjectType::Bootstrap => bootstrap_get(get).await.map(|get| get.into_response()),
            ObjectType::CalendarSettings => calendar_settings_get(get)
                .await
                .map(|get| get.into_response()),
            ObjectType::BookingProfile => booking_profile_get(get)
                .await
                .map(|get| get.into_response()),
            ObjectType::BookingSlot => booking_slot_get(get).await.map(|get| get.into_response()),
            ObjectType::AccountSettings
            | ObjectType::ApiKey
            | ObjectType::AccountPassword
            | ObjectType::AppPassword
            | ObjectType::Passkey => account_get(get).await.map(|get| get.into_response()),
            ObjectType::MailRule => crate::registry::mapping::mail_rule::mail_rule_get(get)
                .await
                .map(|get| get.into_response()),
            ObjectType::BlockedSender => {
                crate::registry::mapping::sender_list::sender_list_get(get, SenderListKind::Blocked)
                    .await
                    .map(|get| get.into_response())
            }
            ObjectType::SafeSender => {
                crate::registry::mapping::sender_list::sender_list_get(get, SenderListKind::Safe)
                    .await
                    .map(|get| get.into_response())
            }
            ObjectType::Action => Ok(get.not_found_any().into_response()),
        }
    }
}

async fn registry_object_get(
    mut get: RegistryGetResponse<'_>,
) -> trc::Result<GetResponse<Registry>> {
    let server = get.server;
    let value_options = ValueOptions {
        include_secrets: server.core.network.include_secrets,
    };
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    let access_token = get.access_token;
    // SPDX-SnippetEnd
    let object_type = get.object_type;
    let filters = ObjectFilters {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        is_tenant_filtered: get.is_tenant_filtered,
        // SPDX-SnippetEnd
        is_account_filtered: get.is_account_filtered,
    };
    let is_account_filtered = get.is_account_filtered;
    let is_singleton = (get.object_flags & OBJ_SINGLETON) != 0;

    let query = RegistryQuery::new(object_type);
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    let query = query.with_tenant(access_token.tenant_id());
    // SPDX-SnippetEnd
    let ids = if let Some(ids) = get.ids.take() {
        ids
    } else {
        server
            .registry()
            .query::<Vec<Id>>(
                query
                    .with_account(get.account_id)
                    .with_limit(server.core.jmap.get_max_objects),
            )
            .await
            .caused_by(trc::location!())?
    };
    get.response.list.reserve(ids.len());
    let mut scheduling_caches = scheduling::registry::is_scheduling_type(object_type)
        .then(|| SchedulingCaches::new(get.access_token));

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
                    get.access_token,
                    get.account_id,
                    &object.inner,
                    scheduling_caches.as_mut(),
                )
                .await?
            {
                get.not_found(id);
                continue;
            }
            object
        } else if id.is_singleton() && is_singleton {
            Object::from(object_type)
        } else {
            get.not_found(id);
            continue;
        };

        if scheduling_caches.is_some() {
            Box::pin(scheduling::registry::refresh(server, id, &mut object)).await?;
        }
        let extra_properties = computed_properties(
            server,
            is_account_filtered,
            id,
            &mut object,
            &get.properties,
            scheduling_caches.as_mut(),
        )
        .await?;
        let mut object = object.into_value_with(value_options);
        if !extra_properties.is_empty()
            && let JmapValue::Object(obj) = &mut object
        {
            for (key, value) in extra_properties {
                obj.insert_unchecked(key, value);
            }
        }

        get.insert(id, object);
    }

    Ok(get.into_response())
}

pub(crate) async fn computed_properties(
    server: &Server,
    is_account_filtered: bool,
    id: Id,
    object: &mut Object,
    properties: &AHashSet<Property>,
    caches: Option<&mut SchedulingCaches<'_>>,
) -> trc::Result<VecMap<Property, JmapValue<'static>>> {
    let mut extra_properties: VecMap<Property, _> = VecMap::new();
    if let Some(caches) = caches {
        let access = if is_account_filtered {
            caches.access.shared_access(server, &object.inner).await?
        } else {
            SharedAccess::Destroy
        };
        if match object.inner {
            ObjectInner::BookingPage(_) => {
                properties.is_empty() || properties.contains(&Property::PrivateLinks)
            }
            ObjectInner::PollResponse(_) => {
                properties.is_empty() || properties.contains(&Property::Url)
            }
            _ => false,
        } && access >= SharedAccess::Write
        {
            Box::pin(scheduling::registry::fill_urls(
                server,
                id,
                &mut object.inner,
                &mut caches.sites,
                &mut caches.access,
            ))
            .await?;
        }
        if (properties.is_empty() || properties.contains(&Property::MyRights))
            && let Some(rights) = access.rights(&object.inner)
        {
            extra_properties.append(Property::MyRights, rights.into_value());
        }
        match &object.inner {
            ObjectInner::Poll(obj) => {
                if (properties.is_empty() || properties.contains(&Property::Url))
                    && let Some(url) = Box::pin(caches.sites.poll_url(server, obj)).await?
                {
                    extra_properties.append(Property::Url, JmapValue::Str(url.into()));
                }
                if properties.contains(&Property::EffectiveTimeZone) {
                    let zone = Box::pin(caches.zones.poll_zone(server, obj)).await?;
                    extra_properties.append(Property::EffectiveTimeZone, zone_value(zone));
                }
            }
            ObjectInner::BookingPage(obj) => {
                if (properties.is_empty() || properties.contains(&Property::Url))
                    && let Some(url) = Box::pin(caches.sites.page_url(server, obj)).await?
                {
                    extra_properties.append(Property::Url, JmapValue::Str(url.into()));
                }
                if properties.contains(&Property::EffectiveTimeZone) {
                    let zone = Box::pin(caches.zones.page_zone(server, id, obj)).await?;
                    extra_properties.append(Property::EffectiveTimeZone, zone_value(zone));
                }
                if properties.contains(&Property::ScheduleNames) {
                    let names = Box::pin(caches.zones.schedule_names(server, obj.account_id))
                        .await?
                        .map(|name| JmapValue::Str(name.to_string().into()))
                        .collect();
                    extra_properties.append(Property::ScheduleNames, JmapValue::Array(names));
                }
            }
            ObjectInner::Booking(obj) if properties.contains(&Property::EffectiveTimeZone) => {
                let zone = Box::pin(caches.zones.booking_zone(server, obj)).await?;
                extra_properties.append(Property::EffectiveTimeZone, zone_value(zone));
            }
            _ => {}
        }
    }

    match &object.inner {
        ObjectInner::DkimSignature(obj)
            if properties.is_empty() || properties.contains(&Property::PublicKey) =>
        {
            if let Ok(public_key) = generate_dkim_public_key(obj).await {
                extra_properties.append(Property::PublicKey, JmapValue::Str(public_key.into()));
            }
        }
        ObjectInner::Account(obj) => {
            if properties.is_empty() || properties.contains(&Property::UsedDiskQuota) {
                let quota = server.get_used_quota_account(id.document_id()).await?;
                extra_properties.append(Property::UsedDiskQuota, JmapValue::Number(quota.into()));
            }
            if properties.is_empty() || properties.contains(&Property::EmailAddress) {
                let (name, domain_id) = match obj.as_ref() {
                    Account::User(obj) => (obj.name.as_str(), obj.domain_id),
                    Account::Group(obj) => (obj.name.as_str(), obj.domain_id),
                    Account::Resource(obj) => (obj.name.as_str(), obj.domain_id),
                };
                let domain = server.domain_by_id(domain_id.document_id()).await?;
                let email = format!(
                    "{}@{}",
                    name,
                    domain.as_ref().map(|d| d.name()).unwrap_or_default()
                );
                extra_properties.append(Property::EmailAddress, JmapValue::Str(email.into()));
            }
        }
        ObjectInner::MailingList(obj)
            if properties.is_empty() || properties.contains(&Property::EmailAddress) =>
        {
            let domain = server.domain_by_id(obj.domain_id.document_id()).await?;
            let email = format!(
                "{}@{}",
                obj.name,
                domain.as_ref().map(|d| d.name()).unwrap_or_default()
            );
            extra_properties.append(Property::EmailAddress, JmapValue::Str(email.into()));
        }
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        ObjectInner::Tenant(obj)
            if properties.is_empty() || properties.contains(&Property::UsedDiskQuota) =>
        {
            let quota = server.get_used_quota_tenant(id.document_id()).await?;
            extra_properties.append(Property::UsedDiskQuota, JmapValue::Number(quota.into()));
        }
        // SPDX-SnippetEnd
        ObjectInner::PublicKey(obj) => {
            server
                .public_key_properties(obj, properties, &mut extra_properties)
                .await?;
        }
        ObjectInner::Domain(obj)
            if properties.is_empty() || properties.contains(&Property::DnsZoneFile) =>
        {
            extra_properties.append(
                Property::DnsZoneFile,
                JmapValue::Str(server.build_bind_dns_records(id, obj).await?.into()),
            );
        }
        _ => {}
    }

    Ok(extra_properties)
}

#[derive(Clone, Copy)]
pub(crate) struct ObjectFilters {
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    pub is_tenant_filtered: bool,
    // SPDX-SnippetEnd
    pub is_account_filtered: bool,
}

impl ObjectFilters {
    pub(crate) fn new(object_flags: u64, access_token: &AccessToken) -> Self {
        ObjectFilters {
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            is_tenant_filtered: (object_flags & OBJ_FILTER_TENANT) != 0
                && access_token.tenant_id().is_some(),
            // SPDX-SnippetEnd
            is_account_filtered: (object_flags & OBJ_FILTER_ACCOUNT) != 0
                && !access_token.has_permission(Permission::Impersonate),
        }
    }

    pub(crate) async fn hides(
        self,
        server: &Server,
        access_token: &AccessToken,
        account_id: u32,
        object: &ObjectInner,
        caches: Option<&mut SchedulingCaches<'_>>,
    ) -> trc::Result<bool> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if self.is_tenant_filtered
            && access_token.tenant_id().map(Id::from) != object.member_tenant_id()
        {
            return Ok(true);
        }
        // SPDX-SnippetEnd
        if !self.is_account_filtered
            || (object.account_id() == Some(Id::from(account_id))
                && access_token.is_member(account_id))
        {
            return Ok(false);
        }
        match caches {
            Some(caches) if scheduling::registry::is_scheduling_object(object) => {
                Ok(caches.access.shared_access(server, object).await? == SharedAccess::None)
            }
            _ => Ok(true),
        }
    }
}

pub(crate) async fn visible_object(
    server: &Server,
    access_token: &AccessToken,
    account_id: u32,
    caches: &mut SchedulingCaches<'_>,
    id: ObjectId,
) -> trc::Result<Option<ObjectInner>> {
    let Some(object) = server
        .registry()
        .get(id)
        .await
        .caused_by(trc::location!())?
    else {
        return Ok(None);
    };
    if ObjectFilters::new(id.object().flags(), access_token)
        .hides(
            server,
            access_token,
            account_id,
            &object.inner,
            Some(caches),
        )
        .await?
    {
        Ok(None)
    } else {
        Ok(Some(object.inner))
    }
}

pub(crate) fn created_value(
    server: &Server,
    id: Id,
    object: Object,
    sent: &[Property],
    response: Map<'static, Property, RegistryValue>,
    is_account_filtered: bool,
    is_tenant_removed: bool,
) -> JmapValue<'static> {
    let hide_account = !is_tenant_removed
        && is_account_filtered
        && !scheduling::registry::is_scheduling_object(&object.inner);
    let mut value = object.into_value_with(ValueOptions {
        include_secrets: server.core.network.include_secrets,
    });
    if let JmapValue::Object(created) = &mut value {
        created.as_mut_vec().retain(|(key, _)| {
            key.as_property().is_some_and(|property| {
                !sent.contains(property) && !(hide_account && *property == Property::AccountId)
            })
        });
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if is_tenant_removed {
            created.remove(&Key::Property(Property::MemberTenantId));
        }
        // SPDX-SnippetEnd
        for (key, value) in response.into_vec() {
            created.insert(key, value);
        }
        created.insert(Property::Id, RegistryValue::Id(id));
    }
    value
}

impl RegistryGetResponse<'_> {
    pub fn insert(&mut self, id: Id, mut object: JmapValue<'static>) {
        let object_map = object.as_object_mut().unwrap();

        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let is_tenant_removed = self.is_tenant_filtered && self.access_token.tenant_id().is_some();
        #[cfg(feature = "enterprise")]
        if is_tenant_removed {
            object_map.remove(&Key::Property(Property::MemberTenantId));
        }
        // SPDX-SnippetEnd
        #[cfg(not(feature = "enterprise"))]
        let is_tenant_removed = false;
        if !is_tenant_removed
            && self.is_account_filtered
            && !scheduling::registry::is_scheduling_type(self.object_type)
        {
            object_map.remove(&Key::Property(Property::AccountId));
        }

        object_map.insert_unchecked(Property::Id, RegistryValue::Id(id));
        if !self.properties.is_empty() {
            object_map.as_mut_vec().retain_mut(|(prop, _)| {
                prop.as_property()
                    .is_some_and(|prop| self.properties.contains(prop))
            });
        }
        self.response.list.push(object);
    }

    pub fn not_found(&mut self, id: Id) {
        self.response.push_not_found(id);
    }

    pub fn not_found_any(mut self) -> Self {
        for id in self.ids.take().unwrap_or_default() {
            self.response.push_not_found(id);
        }
        self
    }

    pub fn into_response(self) -> GetResponse<Registry> {
        self.response
    }
}

fn zone_value(zone: Option<&'static str>) -> JmapValue<'static> {
    zone.map_or(JmapValue::Null, |zone| JmapValue::Str(zone.into()))
}
