/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::set::{RecordOutcome, SetFailure},
    registry::{
        mapping::{RegistryGetResponse, RegistrySetResponse, cluster::CoordinatorSupport},
        patch::{CheckObject, PatchObject, PatchOptions},
    },
};
use common::{Server, psl};
use deployment::{BlankStore, CheckBootstrap, Deployment};
use jmap_proto::error::set::SetError;
use registry::{
    jmap::{IntoValue, JmapValue, ValueOptions},
    schema::{
        prelude::Property,
        structs::{
            BlobStore, Bootstrap, DataStore, DirectoryBootstrap, DnsServerBootstrap, InMemoryStore,
            RocksDbStore, SearchStore, Tracer, TracerLog,
        },
    },
};
use std::mem;
use types::id::Id;
use utils::{DomainPart, is_valid_domain};

mod deployment;
mod options;

const DEFAULT_DATA_PATH: &str = if cfg!(target_os = "freebsd") {
    "/var/db/stalwart/"
} else {
    "/var/lib/stalwart/"
};

trait ServerBootstrap: Sync + Send {
    fn default_bootstrap(&self) -> Bootstrap;

    fn bootstrap_from(
        &self,
        value: JmapValue<'_>,
    ) -> impl Future<Output = Result<Option<JmapValue<'static>>, SetFailure<Property>>> + Send;
}

trait BootstrapNames {
    fn valid_domain(&self) -> Result<String, SetError<Property>>;
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn bootstrap(mut self) -> trc::Result<Self> {
        if !self.server.registry().is_bootstrap_mode() {
            self.not_found(Id::singleton());
        } else if self.wants_singleton() {
            self.insert(
                Id::singleton(),
                self.server
                    .default_bootstrap()
                    .into_value_with(ValueOptions {
                        include_secrets: self.server.core.network.include_secrets,
                    }),
            );
        }
        Ok(self)
    }
}

impl RegistrySetResponse<'_> {
    pub(crate) async fn bootstrap(mut self) -> trc::Result<Self> {
        if !self.server.registry().is_bootstrap_mode() {
            self.fail_all_create("This operation is only allowed in bootstrap mode");
            self.fail_all_update("This operation is only allowed in bootstrap mode");
            self.fail_all_destroy("This operation is only allowed in bootstrap mode");
            return Ok(self);
        }

        self.fail_all_create("Bootstrap objects can only be updated");
        self.fail_all_destroy("Bootstrap objects cannot be deleted");

        for (id, value) in mem::take(&mut self.update) {
            let result = self.server.bootstrap_from(value).await;
            self.response.record_update(id, result)?;
        }

        Ok(self)
    }
}

impl ServerBootstrap for Server {
    fn default_bootstrap(&self) -> Bootstrap {
        let server_hostname = self.registry().local_hostname().to_string();
        let default_domain = psl::domain_str(&server_hostname)
            .unwrap_or("example.org")
            .to_string();

        Bootstrap {
            data_store: DataStore::RocksDb(RocksDbStore {
                path: DEFAULT_DATA_PATH.to_string(),
                ..Default::default()
            }),
            blob_store: BlobStore::Default,
            search_store: SearchStore::Default,
            in_memory_store: InMemoryStore::Default,
            directory: DirectoryBootstrap::Internal,
            tracer: Tracer::Log(TracerLog {
                path: "/var/log/stalwart/".to_string(),
                prefix: "stalwart.log".to_string(),
                ansi: true,
                enable: true,
                ..Default::default()
            }),
            default_hostname: server_hostname,
            default_domain,
            request_tls_certificate: true,
            generate_dkim_keys: true,
            dns_server: DnsServerBootstrap::Manual,
            publish_mx: false,
        }
    }

    async fn bootstrap_from(
        &self,
        value: JmapValue<'_>,
    ) -> Result<Option<JmapValue<'static>>, SetFailure<Property>> {
        let mut bootstrap = self.default_bootstrap();
        bootstrap.update_from(value, PatchOptions::default())?;
        bootstrap.check()?;
        let domain_name = bootstrap.valid_domain()?;
        bootstrap
            .in_memory_store
            .check_coordinator(self)
            .await?
            .map_err(|err| err.with_property(Property::InMemoryStore))?;

        let store = bootstrap.data_store.open_blank().await?;
        self.check_bootstrap(&bootstrap, &store).await?;
        Deployment::new(self, store, domain_name)
            .write(bootstrap)
            .await
            .map_err(Into::into)
    }
}

impl BootstrapNames for Bootstrap {
    fn valid_domain(&self) -> Result<String, SetError<Property>> {
        if !is_valid_domain(&ascii_domain(&self.default_hostname)) {
            return Err(SetError::invalid_properties()
                .with_property(Property::DefaultHostname)
                .with_description("Invalid server hostname"));
        }
        let domain_name = ascii_domain(&self.default_domain);
        if is_valid_domain(&domain_name) {
            Ok(domain_name)
        } else {
            Err(SetError::invalid_properties()
                .with_property(Property::DefaultDomain)
                .with_description("Invalid default domain"))
        }
    }
}

fn ascii_domain(name: &str) -> String {
    name.trim()
        .to_lowercase()
        .to_ascii_domain()
        .map(|name| name.into_owned())
        .unwrap_or_default()
}
