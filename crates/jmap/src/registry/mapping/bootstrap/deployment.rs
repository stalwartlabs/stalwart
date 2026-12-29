/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::options::BootstrapOption;
use crate::registry::error::{IntoSetError, IntoWritten};
use common::{
    DATABASE_SCHEMA_VERSION, Server, config::storage::Storage,
    network::acme::account::acme_create_account,
};
use directory::core::secret::hash_secret;
use jmap_proto::error::set::SetError;
use jmap_tools::{Key, Map as JmapMap};
use rand::{RngExt, distr::Alphanumeric, rng};
use registry::{
    jmap::JmapValue,
    schema::{
        enums::{AcmeChallengeType, DnsRecordType},
        prelude::{Object, Property},
        structs::{
            Account, AcmeProvider, Authentication, Bootstrap, CertificateManagement,
            CertificateManagementProperties, Credential, DataStore, DkimManagement,
            DkimManagementProperties, DnsManagement, DnsManagementProperties, Domain,
            PasswordCredential, SystemSettings, Task, TaskDnsManagement, TaskDomainManagement,
            TaskStatus, UserAccount, UserRoles,
        },
    },
    types::{ObjectImpl, list::List, map::Map},
};
use std::time::Duration;
use store::{
    RegistryStore, Store, Subspace,
    registry::{bootstrap::Bootstrap as RegistryBootstrap, write::RegistryWrite},
    write::{AnyKey, BatchBuilder, key::SystemKind},
};
use types::id::Id;
use utils::outbound::OutboundPolicy;

const PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const ADMIN_PASSWORD_LENGTH: usize = 16;

const PUBLISHED_RECORDS: &[DnsRecordType] = &[
    DnsRecordType::Dkim,
    DnsRecordType::Srv,
    DnsRecordType::TlsRpt,
    DnsRecordType::AutoConfig,
    DnsRecordType::AutoConfigLegacy,
    DnsRecordType::AutoDiscover,
    DnsRecordType::OpenPgpKey,
];

const PUBLISHED_RECORDS_WITH_MX: &[DnsRecordType] = &[
    DnsRecordType::Dkim,
    DnsRecordType::Mx,
    DnsRecordType::Spf,
    DnsRecordType::Dmarc,
    DnsRecordType::Srv,
    DnsRecordType::MtaSts,
    DnsRecordType::TlsRpt,
    DnsRecordType::AutoConfig,
    DnsRecordType::AutoConfigLegacy,
    DnsRecordType::AutoDiscover,
    DnsRecordType::OpenPgpKey,
];

pub(super) struct Deployment<'x> {
    server: &'x Server,
    registry: RegistryStore,
    domain_name: String,
}

pub(super) trait BlankStore: Sync + Send {
    fn open_blank(&self) -> impl Future<Output = Result<Store, SetError<Property>>> + Send;
}

pub(super) trait CheckBootstrap: Sync + Send {
    fn check_bootstrap(
        &self,
        bootstrap: &Bootstrap,
        store: &Store,
    ) -> impl Future<Output = Result<(), SetError<Property>>> + Send;
}

trait RegistrySetup: Sync + Send {
    fn apply(
        &self,
        write: RegistryWrite<'_>,
    ) -> impl Future<Output = Result<Id, SetError<Property>>> + Send;

    fn insert(
        &self,
        property: Property,
        object: Object,
    ) -> impl Future<Output = Result<Id, SetError<Property>>> + Send;

    fn set_default_directory(
        &self,
        directory_id: Id,
    ) -> impl Future<Output = Result<Id, SetError<Property>>> + Send;
}

trait IntoSettingsError {
    fn into_settings_error(self) -> SetError<Property>;
}

impl BlankStore for DataStore {
    async fn open_blank(&self) -> Result<Store, SetError<Property>> {
        let refused = || SetError::invalid_properties().with_property(Property::DataStore);
        let store = Store::build(self.clone())
            .await
            .map_err(|err| refused().with_description(err))?;
        store.create_tables().await.map_err(|err| {
            refused().with_description(format!("Failed to initialize data store: {err}"))
        })?;

        let probe = store.get_value::<u32>(AnyKey {
            subspace: Subspace::System,
            key: vec![SystemKind::SchemaVersion as u8],
        });
        let reason = match tokio::time::timeout(PROBE_TIMEOUT, probe).await {
            Ok(Ok(None)) => return Ok(store),
            Ok(Ok(Some(DATABASE_SCHEMA_VERSION))) => {
                "The selected data store has already been initialized."
            }
            Ok(Ok(Some(_))) => concat!(
                "The selected data store was created by an older version ",
                "or a different edition of Stalwart and cannot be used."
            ),
            Ok(Err(err)) => {
                trc::error!(err.caused_by(trc::location!()));
                "Failed to initialize data store, check logs for details."
            }
            Err(_elapsed) => concat!(
                "Timed out probing the data store after 30 seconds. ",
                "Check that the backend is reachable: for FoundationDB verify ",
                "the cluster file points at reachable coordinators, for SQL ",
                "verify the host and credentials, and for S3 verify the endpoint ",
                "and bucket. See the server logs for details."
            ),
        };
        Err(refused().with_description(reason))
    }
}

impl CheckBootstrap for Server {
    async fn check_bootstrap(
        &self,
        bootstrap: &Bootstrap,
        store: &Store,
    ) -> Result<(), SetError<Property>> {
        let registry = self.registry();
        for (property, object) in [
            (
                Property::BlobStore,
                Some(bootstrap.blob_store.clone().into()),
            ),
            (
                Property::SearchStore,
                Some(bootstrap.search_store.clone().into()),
            ),
            (
                Property::InMemoryStore,
                Some(bootstrap.in_memory_store.clone().into()),
            ),
            (
                Property::Directory,
                bootstrap.directory.object().map(Into::into),
            ),
            (
                Property::DnsServer,
                bootstrap.dns_server.object().map(Into::into),
            ),
            (Property::Tracer, Some(bootstrap.tracer.clone().into())),
        ] {
            if let Some(object) = object {
                registry.insert(property, object).await?;
            }
        }

        let mut check =
            RegistryBootstrap::new_uninitialized(registry.clone()).with_data_store(store.clone());
        let _ = Storage::parse(&mut check).await;
        match check.errors.into_iter().next() {
            Some(err) => Err(err.into_set_error()),
            None => Ok(()),
        }
    }
}

impl<'x> Deployment<'x> {
    pub fn new(server: &'x Server, store: Store, domain_name: String) -> Self {
        Deployment {
            server,
            registry: RegistryStore::from_inner_bootstrapped(
                server.registry().initialize_inner(store),
            ),
            domain_name,
        }
    }

    pub async fn write(
        self,
        bootstrap: Bootstrap,
    ) -> Result<Option<JmapValue<'static>>, SetError<Property>> {
        if let Err(err) = self.registry.write_data_store(&bootstrap.data_store).await {
            let details = format!("Failed to save data store settings: {err}");
            trc::error!(err.caused_by(trc::location!()));
            return Err(SetError::invalid_properties()
                .with_property(Property::DataStore)
                .with_description(details));
        }

        let directory = bootstrap.directory.object();
        let dns_server = bootstrap.dns_server.object();
        for (property, object) in [
            (Property::BlobStore, bootstrap.blob_store.into()),
            (Property::SearchStore, bootstrap.search_store.into()),
            (Property::InMemoryStore, bootstrap.in_memory_store.into()),
            (Property::Tracer, bootstrap.tracer.into()),
        ] {
            self.registry.insert(property, object).await?;
        }

        let has_directory = directory.is_some();
        if let Some(directory) = directory {
            let directory_id = self
                .registry
                .insert(Property::Directory, directory.into())
                .await?;
            self.registry
                .set_default_directory(directory_id)
                .await
                .map_err(|err| err.with_property(Property::Directory))?;
        }
        let dns_server_id = match dns_server {
            Some(dns_server) => Some(
                self.registry
                    .insert(Property::DnsServer, dns_server.into())
                    .await?,
            ),
            None => None,
        };
        let acme_provider_id = if bootstrap.request_tls_certificate {
            self.create_acme_provider(dns_server_id.is_some()).await?
        } else {
            None
        };

        let publish_records = Map::new(
            if bootstrap.publish_mx {
                PUBLISHED_RECORDS_WITH_MX
            } else {
                PUBLISHED_RECORDS
            }
            .to_vec(),
        );
        let domain = Domain {
            name: self.domain_name.clone(),
            enable: true,
            certificate_management: match acme_provider_id {
                Some(acme_provider_id) => {
                    CertificateManagement::Automatic(CertificateManagementProperties {
                        acme_provider_id,
                        subject_alternative_names: Default::default(),
                    })
                }
                None => CertificateManagement::Manual,
            },
            dkim_management: if bootstrap.generate_dkim_keys {
                DkimManagement::Automatic(DkimManagementProperties::default())
            } else {
                DkimManagement::Manual
            },
            dns_management: match dns_server_id {
                Some(dns_server_id) => DnsManagement::Automatic(DnsManagementProperties {
                    dns_server_id,
                    origin: None,
                    publish_records: publish_records.clone(),
                    allow_subdomain_signing: true,
                }),
                None => DnsManagement::Manual,
            },
            ..Default::default()
        };
        let domain_id = self
            .registry
            .insert(Property::DefaultDomain, domain.into())
            .await?;
        let settings = SystemSettings {
            default_hostname: bootstrap.default_hostname,
            default_domain_id: domain_id,
            ..Default::default()
        };
        self.registry
            .insert(Property::DefaultDomain, settings.into())
            .await?;

        let mut batch = BatchBuilder::new();
        if dns_server_id.is_some() {
            batch.schedule_task(Task::DnsManagement(TaskDnsManagement {
                domain_id,
                update_records: publish_records,
                on_success_renew_certificate: acme_provider_id.is_some(),
                status: TaskStatus::now(),
            }));
        } else if acme_provider_id.is_some() {
            batch.schedule_task(Task::AcmeRenewal(TaskDomainManagement {
                domain_id,
                status: TaskStatus::now(),
            }));
        }
        if bootstrap.generate_dkim_keys {
            batch.schedule_task(Task::DkimManagement(TaskDomainManagement {
                domain_id,
                status: TaskStatus::now(),
            }));
        }
        if !batch.is_empty()
            && let Err(err) = self.registry.store().write_batch(&mut batch).await
        {
            trc::error!(err.caused_by(trc::location!()));
        }

        if has_directory {
            Ok(None)
        } else {
            self.create_admin(domain_id).await.map(Some)
        }
    }

    async fn create_acme_provider(
        &self,
        has_dns_server: bool,
    ) -> Result<Option<Id>, SetError<Property>> {
        let mut acme_provider = AcmeProvider {
            challenge_type: if has_dns_server {
                AcmeChallengeType::Dns01
            } else {
                AcmeChallengeType::TlsAlpn01
            },
            contact: Map::new(vec![format!("postmaster@{}", self.domain_name)]),
            #[cfg(not(feature = "dev_mode"))]
            directory: "https://acme-v02.api.letsencrypt.org/directory".to_string(),
            #[cfg(feature = "dev_mode")]
            directory: "https://localhost:14000/dir".to_string(),
            #[cfg(not(feature = "dev_mode"))]
            description: "Let's Encrypt".to_string(),
            #[cfg(feature = "dev_mode")]
            description: "Pebble".to_string(),
            ..Default::default()
        };
        if let Err(err) =
            acme_create_account(&mut acme_provider, None, OutboundPolicy::Trusted.into()).await
        {
            trc::error!(trc::ResourceEvent::Error.into_err().reason(err));
            return Ok(None);
        }
        self.registry
            .insert(Property::DataStore, acme_provider.into())
            .await
            .map(Some)
    }

    async fn create_admin(self, domain_id: Id) -> Result<JmapValue<'static>, SetError<Property>> {
        let secret = rng()
            .sample_iter(Alphanumeric)
            .take(ADMIN_PASSWORD_LENGTH)
            .map(char::from)
            .collect::<String>();
        let account = Account::User(UserAccount {
            name: "admin".to_string(),
            domain_id,
            credentials: List::from_iter([Credential::Password(PasswordCredential {
                credential_id: Id::new(0),
                secret: hash_secret(
                    &self.server.inner.data.password_verifier,
                    self.server.core.network.security.password_hash_algorithm,
                    secret.clone().into_bytes(),
                )
                .await
                .unwrap_or_default(),
                ..Default::default()
            })]),
            roles: UserRoles::Admin,
            description: "System administrator".to_string().into(),
            ..Default::default()
        });
        self.registry
            .insert(Property::DefaultDomain, account.into())
            .await?;

        Ok(JmapValue::Object(JmapMap::from_iter([
            (
                Key::Property(Property::Username),
                JmapValue::Str(format!("admin@{}", self.domain_name).into()),
            ),
            (
                Key::Property(Property::Secret),
                JmapValue::Str(secret.into()),
            ),
        ])))
    }
}

impl RegistrySetup for RegistryStore {
    async fn apply(&self, write: RegistryWrite<'_>) -> Result<Id, SetError<Property>> {
        match self.write(write).await {
            Ok(result) => result.into_written(),
            Err(err) => Err(err.into_settings_error()),
        }
    }

    async fn insert(&self, property: Property, object: Object) -> Result<Id, SetError<Property>> {
        self.apply(RegistryWrite::insert(&object))
            .await
            .map_err(|err| err.with_property(property))
    }

    async fn set_default_directory(&self, directory_id: Id) -> Result<Id, SetError<Property>> {
        match self.get(Authentication::OBJECT.singleton()).await {
            Ok(Some(old_object)) => {
                let mut authentication = Authentication::from(old_object.clone());
                authentication.directory_id = Some(directory_id);
                self.apply(RegistryWrite::update(
                    Id::singleton(),
                    &authentication.into(),
                    &old_object,
                ))
                .await
            }
            Ok(None) => {
                let authentication = Authentication {
                    directory_id: Some(directory_id),
                    ..Default::default()
                };
                self.apply(RegistryWrite::insert(&authentication.into()))
                    .await
            }
            Err(err) => Err(err.into_settings_error()),
        }
    }
}

impl IntoSettingsError for trc::Error {
    fn into_settings_error(self) -> SetError<Property> {
        let details = format!("Failed to save settings: {self}");
        trc::error!(self.caused_by(trc::location!()));
        SetError::invalid_properties().with_description(details)
    }
}
