/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{
    EnterpriseRegistry,
    mapping::{RegistrySetResponse, calendar_link::CalendarScope},
};
use common::{Server, auth::AccessToken};
use email::sieve::rules::SenderListKind;
use http_proto::HttpSessionData;
use jmap_proto::{
    error::set::SetError,
    method::set::{SetRequest, SetResponse},
    object::registry::Registry,
    request::MaybeInvalid,
};
use jmap_tools::Map;
use registry::{
    jmap::{IntoValue, JmapValue, RegistryValue, ValueOptions},
    schema::{
        enums::Permission,
        prelude::{OBJ_FILTER_ACCOUNT, OBJ_SINGLETON, Object, ObjectType, Property},
    },
};
use scheduling::registry::is_scheduling_object;
use std::{borrow::Cow, mem};
use types::id::Id;
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use jmap_tools::Key;
#[cfg(feature = "enterprise")]
use registry::schema::prelude::OBJ_FILTER_TENANT;
// SPDX-SnippetEnd

mod effects;
mod objects;

pub trait RegistrySet: Sync + Send {
    fn registry_set(
        &self,
        object_type: ObjectType,
        request: SetRequest<'_, Registry>,
        access_token: &AccessToken,
        session: &HttpSessionData,
    ) -> impl Future<Output = trc::Result<SetResponse<Registry>>> + Send;
}

impl RegistrySet for Server {
    async fn registry_set(
        &self,
        object_type: ObjectType,
        mut request: SetRequest<'_, Registry>,
        access_token: &AccessToken,
        session: &HttpSessionData,
    ) -> trc::Result<SetResponse<Registry>> {
        if self.registry().is_bootstrap_mode() && !matches!(object_type, ObjectType::Bootstrap) {
            return Err(trc::JmapEvent::Forbidden.into_err().details(concat!(
                "The server is in bootstrap mode. Only the 'Bootstrap' object type ",
                "can be modified until the bootstrap process is complete.",
            )));
        }
        self.assert_enterprise_object(object_type)?;

        let object_flags = object_type.flags();
        let is_singleton = (object_flags & OBJ_SINGLETON) != 0;
        let has_account_id = (object_flags & OBJ_FILTER_ACCOUNT) != 0;
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let is_tenant_filtered =
            (object_flags & OBJ_FILTER_TENANT) != 0 && access_token.tenant_id().is_some();
        // SPDX-SnippetEnd
        let can_set_account = access_token.has_permission(Permission::Impersonate);
        let is_account_filtered = has_account_id && !can_set_account;

        let mut response = SetResponse::from_request(&request, self.core.jmap.set_max_objects)?;

        let create = request.unwrap_create();

        let mut destroy = response.collect_will_destroy(request.unwrap_destroy());
        if is_singleton && !destroy.is_empty() {
            response.not_destroyed.extend(
                destroy
                    .drain(..)
                    .map(|id| (MaybeInvalid::Value(id), SetError::singleton())),
            );
        }

        let update = request
            .unwrap_update()
            .into_iter()
            .filter_map(|(id, value)| {
                let id = match id {
                    MaybeInvalid::Value(id) => id,
                    invalid => {
                        response.not_updated.append(invalid, SetError::not_found());
                        return None;
                    }
                };
                if is_singleton {
                    if id.is_singleton() {
                        Some((id, value))
                    } else {
                        response.not_updated.append(id, SetError::not_found());
                        None
                    }
                } else if !destroy.contains(&id) {
                    Some((id, value))
                } else {
                    response.not_updated.append(id, SetError::will_destroy());
                    None
                }
            })
            .collect::<Vec<_>>();

        let mut set = RegistrySetResponse {
            access_token,
            server: self,
            remote_ip: session.remote_ip,
            account_id: request.account_id.document_id(),
            object_type,
            response,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            is_tenant_filtered,
            // SPDX-SnippetEnd
            is_account_filtered,
            create,
            update,
            destroy,
        };
        if object_type == ObjectType::CalendarLink {
            access_token.assert_calendars()?;
        }
        let set = match object_type {
            ObjectType::AddressBook
            | ObjectType::Asn
            | ObjectType::Authentication
            | ObjectType::BlobStore
            | ObjectType::Cache
            | ObjectType::Calendar
            | ObjectType::CalendarAlarm
            | ObjectType::CalendarScheduling
            | ObjectType::Branding
            | ObjectType::Coordinator
            | ObjectType::DataRetention
            | ObjectType::DataStore
            | ObjectType::DkimReportSettings
            | ObjectType::DmarcReportSettings
            | ObjectType::DnsResolver
            | ObjectType::Email
            | ObjectType::Encryption
            | ObjectType::FileStorage
            | ObjectType::Http
            | ObjectType::HttpForm
            | ObjectType::Imap
            | ObjectType::InMemoryStore
            | ObjectType::Jmap
            | ObjectType::SystemSettings
            | ObjectType::Metadata
            | ObjectType::Metrics
            | ObjectType::MtaConnectionStrategy
            | ObjectType::MtaExtensions
            | ObjectType::MtaInboundSession
            | ObjectType::MtaOutboundStrategy
            | ObjectType::MtaOutboundThrottle
            | ObjectType::MtaStageAuth
            | ObjectType::MtaStageConnect
            | ObjectType::MtaStageData
            | ObjectType::MtaStageEhlo
            | ObjectType::MtaStageMail
            | ObjectType::MtaStageRcpt
            | ObjectType::MtaSts
            | ObjectType::OidcProvider
            | ObjectType::ReportSettings
            | ObjectType::Search
            | ObjectType::SearchStore
            | ObjectType::Security
            | ObjectType::SenderAuth
            | ObjectType::Sharing
            | ObjectType::SieveSystemInterpreter
            | ObjectType::SieveUserInterpreter
            | ObjectType::SpamClassifier
            | ObjectType::SpamDnsblSettings
            | ObjectType::SpamPyzor
            | ObjectType::SpamSettings
            | ObjectType::SpfReportSettings
            | ObjectType::TaskManager
            | ObjectType::TlsReportSettings
            | ObjectType::WebDav
            | ObjectType::Exchange
            | ObjectType::DsnReportSettings
            | ObjectType::AcmeProvider
            | ObjectType::AllowedIp
            | ObjectType::Application
            | ObjectType::BlockedIp
            | ObjectType::Certificate
            | ObjectType::ExternalPublicKey
            | ObjectType::SmimeTrustAnchor
            | ObjectType::SymmetricKey
            | ObjectType::Directory
            | ObjectType::DnsServer
            | ObjectType::EventTracingLevel
            | ObjectType::HttpLookup
            | ObjectType::MemoryLookupKey
            | ObjectType::MemoryLookupKeyValue
            | ObjectType::MtaVirtualQueue
            | ObjectType::MtaQueueQuota
            | ObjectType::MtaRoute
            | ObjectType::MtaDeliverySchedule
            | ObjectType::MtaInboundThrottle
            | ObjectType::MtaTlsStrategy
            | ObjectType::MtaMilter
            | ObjectType::MtaHook
            | ObjectType::NetworkListener
            | ObjectType::ClusterRole
            | ObjectType::SieveSystemScript
            | ObjectType::SieveUserScript
            | ObjectType::SpamDnsblServer
            | ObjectType::SpamFileExtension
            | ObjectType::SpamRule
            | ObjectType::SpamTag
            | ObjectType::StoreLookup
            | ObjectType::Tracer
            | ObjectType::WebHook
            | ObjectType::PublicKey
            | ObjectType::DkimSignature
            | ObjectType::Account
            | ObjectType::MailingList
            | ObjectType::OAuthClient
            | ObjectType::OAuthGrant
            | ObjectType::Role
            | ObjectType::Domain
            | ObjectType::VideoProvider
            | ObjectType::PublicOptOut
            | ObjectType::BookingPage
            | ObjectType::Booking
            | ObjectType::Poll
            | ObjectType::PollResponse
            | ObjectType::CalendarLink
            | ObjectType::MaskedEmail => set.set_objects().await?,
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
            | ObjectType::Tenant => set.set_objects().await?,
            // SPDX-SnippetEnd
            ObjectType::ArfExternalReport
            | ObjectType::DmarcExternalReport
            | ObjectType::TlsExternalReport
            | ObjectType::DmarcInternalReport
            | ObjectType::TlsInternalReport => set.reports().await?,

            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            ObjectType::ArchivedItem => set.archived_items().await?,
            // SPDX-SnippetEnd
            ObjectType::SpamTrainingSample => set.spam_samples().await?,

            ObjectType::CalendarSettings => set.calendar_settings().await?,

            ObjectType::BookingProfile => set.booking_profile().await?,

            ObjectType::AccountSettings
            | ObjectType::ApiKey
            | ObjectType::AccountPassword
            | ObjectType::AppPassword
            | ObjectType::Passkey => set.account().await?,

            ObjectType::QueuedMessage => set.queued_messages().await?,

            ObjectType::IndexQueueStatus => set.index_queues().await?,

            ObjectType::Task => set.tasks().await?,

            ObjectType::MailRule => set.mail_rules().await?,

            ObjectType::BlockedSender => set.sender_list(SenderListKind::Blocked).await?,

            ObjectType::SafeSender => set.sender_list(SenderListKind::Safe).await?,

            ObjectType::Action => set.actions().await?,

            ObjectType::Bootstrap => Box::pin(set.bootstrap()).await?,

            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            ObjectType::Metric | ObjectType::Trace => {
                set.fail_all_create("Telemetry objects cannot be created");
                set.fail_all_update("Telemetry objects cannot be modified");
                set.fail_all_destroy("Telemetry objects cannot be deleted");
                set
            }
            // SPDX-SnippetEnd
            ObjectType::BookingSlot => {
                set.fail_all_create("Booking slots cannot be created");
                set.fail_all_update("Booking slots cannot be modified");
                set.fail_all_destroy("Booking slots cannot be deleted");
                set
            }
            ObjectType::Log | ObjectType::ClusterNode => {
                set.fail_all_create("Telemetry objects cannot be created");
                set.fail_all_update("Telemetry objects cannot be modified");
                set.fail_all_destroy("Telemetry objects cannot be deleted");
                set
            }
        };
        Ok(set.response)
    }
}

impl RegistrySetResponse<'_> {
    pub fn fail_all(&mut self, error: SetError<Property>) {
        for (client_id, _) in self.create.drain() {
            self.response.not_created.append(client_id, error.clone());
        }
        for (id, _) in self.update.drain(..) {
            self.response.not_updated.append(id, error.clone());
        }
        for id in self.destroy.drain(..) {
            self.response.not_destroyed.append(id, error.clone());
        }
    }

    pub fn fail_all_singleton_create(&mut self) {
        for (client_id, _) in self.create.drain() {
            self.response
                .not_created
                .append(client_id, SetError::singleton());
        }
    }

    pub fn fail_applied(&mut self, error: SetError<Property>) {
        let response = &mut self.response;
        response.not_created.extend(
            mem::take(&mut response.created)
                .into_keys()
                .map(|client_id| (client_id, error.clone())),
        );
        response.not_updated.extend(
            mem::take(&mut response.updated)
                .into_keys()
                .map(|id| (MaybeInvalid::Value(id), error.clone())),
        );
        response.not_destroyed.extend(
            mem::take(&mut response.destroyed)
                .into_iter()
                .map(|id| (MaybeInvalid::Value(id), error.clone())),
        );
    }

    pub fn fail_all_create(&mut self, error: impl Into<Cow<'static, str>>) {
        let error = error.into();
        for (client_id, _) in self.create.drain() {
            self.response.not_created.append(
                client_id,
                SetError::forbidden().with_description(error.clone()),
            );
        }
    }

    pub fn fail_all_update(&mut self, error: impl Into<Cow<'static, str>>) {
        let error = error.into();
        for (id, _) in self.update.drain(..) {
            self.response
                .not_updated
                .append(id, SetError::forbidden().with_description(error.clone()));
        }
    }

    pub fn fail_all_destroy(&mut self, error: impl Into<Cow<'static, str>>) {
        let error = error.into();
        for id in self.destroy.drain(..) {
            self.response
                .not_destroyed
                .append(id, SetError::forbidden().with_description(error.clone()));
        }
    }

    fn created_value(
        &self,
        id: Id,
        object: Object,
        sent: &[Property],
        response: Map<'static, Property, RegistryValue>,
    ) -> JmapValue<'static> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let is_tenant_removed = self.is_tenant_filtered;
        // SPDX-SnippetEnd
        #[cfg(not(feature = "enterprise"))]
        let is_tenant_removed = false;
        let hide_account =
            !is_tenant_removed && self.is_account_filtered && !is_scheduling_object(&object.inner);
        let mut value = object.into_value_with(ValueOptions {
            include_secrets: self.server.core.network.include_secrets,
        });
        if let JmapValue::Object(created) = &mut value {
            created.as_mut_vec().retain(|(key, _)| {
                key.as_property().is_some_and(|property| {
                    !sent.contains(property) && !(hide_account && *property == Property::AccountId)
                })
            });
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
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
}
