/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod legacy;
mod v1;

use crate::{DATABASE_SCHEMA_VERSION, KV_LOCK_CONFIG_MIGRATION};
use registry::{
    pickle::PickledStream,
    schema::prelude::{Object, ObjectInner, ObjectType},
    types::{
        EnumImpl,
        error::{Error, ValidationError},
        id::ObjectId,
    },
};
use std::{
    cmp::Ordering,
    fmt::Write,
    time::{Duration, Instant},
};
use store::{
    InMemoryStore, SerializeInfallible, Store, Subspace, rand,
    registry::{
        bootstrap::Bootstrap,
        write::{RegistryWrite, RegistryWriteResult},
    },
    write::{AnyClass, AnyKey, BatchBuilder, ValueClass, assert::AssertValue, key::SystemKind},
    xxhash_rust::xxh3::xxh3_64,
};
use trc::AddContext;

pub const CONFIG_VERSION: u32 = 1;
const LEGACY_CONFIG_VERSION: u32 = 0;
const LEASE_SECS: u64 = 60;
const LEASE_RENEW_AFTER: Duration = Duration::from_secs(20);
const PEER_POLL_INTERVAL: Duration = Duration::from_secs(1);
const PEER_LOG_INTERVAL: Duration = Duration::from_secs(30);
const MAX_WRITE_ATTEMPTS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationOutcome {
    UpToDate,
    NotInitialized,
    Migrated { from: u32 },
    MigratedByPeer,
}

pub struct ConfigMigration<'x> {
    bp: &'x mut Bootstrap,
    data: &'x Store,
    memory: &'x InMemoryStore,
    lease: u64,
    renewed_at: Instant,
}

struct ConfigVersion;

impl ConfigVersion {
    fn key() -> AnyKey<[u8; 1]> {
        AnyKey {
            subspace: Subspace::System,
            key: [SystemKind::ConfigVersion as u8],
        }
    }

    fn class() -> ValueClass {
        ValueClass::Any(AnyClass {
            subspace: Subspace::System,
            key: vec![SystemKind::ConfigVersion as u8],
        })
    }

    fn stamp(batch: &mut BatchBuilder) {
        batch.set(Self::class(), CONFIG_VERSION.serialize());
    }

    async fn read(store: &Store) -> trc::Result<u32> {
        store
            .get_value_fresh::<u32>(Self::key())
            .await
            .map(|version| version.unwrap_or(LEGACY_CONFIG_VERSION))
            .caused_by(trc::location!())
    }
}

enum Rewrite {
    Moved(Object),
    Purge,
    Skip,
}

impl<'x> ConfigMigration<'x> {
    pub async fn run(
        bp: &'x mut Bootstrap,
        data: &'x Store,
        memory: &'x InMemoryStore,
    ) -> trc::Result<MigrationOutcome> {
        let schema_version = data
            .get_value::<u32>(AnyKey {
                subspace: Subspace::System,
                key: [SystemKind::SchemaVersion as u8],
            })
            .await
            .caused_by(trc::location!())?;
        if schema_version != Some(DATABASE_SCHEMA_VERSION) {
            return Ok(MigrationOutcome::NotInitialized);
        }

        let mut version = ConfigVersion::read(data).await?;
        match version.cmp(&CONFIG_VERSION) {
            Ordering::Equal => return Ok(MigrationOutcome::UpToDate),
            Ordering::Greater => return Err(newer_version_error(version)),
            Ordering::Less => {}
        }

        let mut migration = ConfigMigration {
            bp,
            data,
            memory,
            lease: rand::random(),
            renewed_at: Instant::now(),
        };
        let mut logged_at = Instant::now();
        loop {
            if migration
                .memory
                .try_lease(KV_LOCK_CONFIG_MIGRATION, &[], migration.lease, LEASE_SECS)
                .await
                .map_err(|err| migration.with_build_errors(err))?
            {
                migration.renewed_at = Instant::now();
                let result = migration.migrate().await;
                let released = migration
                    .memory
                    .release_lease(KV_LOCK_CONFIG_MIGRATION, &[], migration.lease)
                    .await;
                let outcome = result?;
                if let Err(err) = released {
                    trc::error!(
                        err.details("Failed to release the configuration migration lock")
                            .caused_by(trc::location!())
                    );
                }
                return Ok(outcome);
            }

            tokio::time::sleep(PEER_POLL_INTERVAL).await;
            version = ConfigVersion::read(data).await?;
            match version.cmp(&CONFIG_VERSION) {
                Ordering::Equal => return Ok(MigrationOutcome::MigratedByPeer),
                Ordering::Greater => return Err(newer_version_error(version)),
                Ordering::Less => {}
            }
            if logged_at.elapsed() >= PEER_LOG_INTERVAL {
                logged_at = Instant::now();
                eprintln!("Waiting for another node to finish migrating the configuration.");
            }
        }
    }

    async fn migrate(&mut self) -> trc::Result<MigrationOutcome> {
        let from = ConfigVersion::read(self.data).await?;
        if from >= CONFIG_VERSION {
            return Ok(MigrationOutcome::MigratedByPeer);
        }

        for version in from..CONFIG_VERSION {
            match version {
                LEGACY_CONFIG_VERSION => v1::migrate(self).await?,
                _ => {
                    return Err(migration_error(format!(
                        "No migration from config version {version}."
                    )));
                }
            }
        }

        self.renew_lease_if_due().await?;
        let mut batch = BatchBuilder::new();
        let assert = if from == LEGACY_CONFIG_VERSION {
            AssertValue::None
        } else {
            AssertValue::U32(from)
        };
        batch.assert_value(ConfigVersion::class(), assert);
        ConfigVersion::stamp(&mut batch);
        match self.data.write_batch(&mut batch).await {
            Ok(_) => {}
            Err(err)
                if err.is_assertion_failure()
                    && ConfigVersion::read(self.data).await? == CONFIG_VERSION =>
            {
                return Ok(MigrationOutcome::MigratedByPeer);
            }
            Err(err) => return Err(err.caused_by(trc::location!())),
        }

        self.bp.notices.push(
            trc::EventType::Server(trc::ServerEvent::Startup)
                .into_err()
                .details(format!(
                    "Configuration migrated from version {from} to {CONFIG_VERSION}"
                )),
        );

        Ok(MigrationOutcome::Migrated { from })
    }

    fn with_build_errors(&self, err: trc::Error) -> trc::Error {
        let memory_id = ObjectType::InMemoryStore.singleton();
        self.bp.errors.iter().fold(err, |err, error| match error {
            Error::Build { object_id, message } if *object_id == memory_id => err.reason(message),
            _ => err,
        })
    }

    async fn renew_lease_if_due(&mut self) -> trc::Result<()> {
        if self.renewed_at.elapsed() < LEASE_RENEW_AFTER {
            return Ok(());
        }
        if self
            .memory
            .renew_lease(KV_LOCK_CONFIG_MIGRATION, &[], self.lease, LEASE_SECS)
            .await
            .caused_by(trc::location!())?
            || self
                .memory
                .try_lease(KV_LOCK_CONFIG_MIGRATION, &[], self.lease, LEASE_SECS)
                .await
                .caused_by(trc::location!())?
        {
            self.renewed_at = Instant::now();
            Ok(())
        } else {
            Err(migration_error(
                "The configuration migration lock was lost to another node.".to_string(),
            ))
        }
    }

    async fn affected(
        &self,
        object_type: ObjectType,
        is_affected: impl Fn(&[u8]) -> bool + Send + Sync,
    ) -> trc::Result<Vec<ObjectId>> {
        let mut ids = Vec::new();
        self.bp
            .registry
            .iterate_objects(object_type, &mut |id, _, value| {
                if is_affected(value) {
                    ids.push(id);
                }
                true
            })
            .await?;
        Ok(ids)
    }

    async fn load(&mut self, object_id: ObjectId) -> trc::Result<Option<(Object, Vec<u8>)>> {
        let Some(raw) = self
            .bp
            .registry
            .get_raw(object_id)
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(None);
        };
        let inner = PickledStream::new(&raw)
            .and_then(|mut stream| ObjectInner::unpickle(object_id.object(), &mut stream));
        match inner {
            Some(inner) => Ok(Some((Object::with_revision(inner, xxh3_64(&raw)), raw))),
            None => {
                self.bp.build_warning(
                    object_id,
                    "Configuration migration skipped this object because it could not be decoded",
                );
                Ok(None)
            }
        }
    }

    async fn rewrite(
        &mut self,
        object_id: ObjectId,
        build: impl Fn(&mut Bootstrap, ObjectId, &Object, &[u8]) -> Rewrite,
    ) -> trc::Result<()> {
        let mut errors = Vec::new();
        for _ in 0..MAX_WRITE_ATTEMPTS {
            self.renew_lease_if_due().await?;
            let Some((old, raw)) = self.load(object_id).await? else {
                return Ok(());
            };
            errors.clear();
            let result = match build(self.bp, object_id, &old, &raw) {
                Rewrite::Moved(_) if !old.validate(&mut errors) => {
                    self.bp.build_warning(
                        object_id,
                        format!(
                            "Configuration migration could not move a retired value into this object because it fails validation: {}",
                            describe(&errors)
                        ),
                    );
                    return Ok(());
                }
                Rewrite::Moved(moved) => match self.write_update(object_id, &moved, &old).await {
                    Ok(Some(errors)) => {
                        self.bp.build_warning(
                                object_id,
                                format!(
                                    "Configuration migration dropped a moved value that fails validation: {}",
                                    describe(&errors)
                                ),
                            );
                        self.write_update(object_id, &old, &old).await
                    }
                    other => other,
                },
                Rewrite::Purge => self.write_update(object_id, &old, &old).await,
                Rewrite::Skip => return Ok(()),
            };
            match result {
                Ok(None) => return Ok(()),
                Ok(Some(errors)) => {
                    self.bp.build_warning(
                        object_id,
                        format!(
                            "Configuration migration left this object unchanged because it fails validation: {}",
                            describe(&errors)
                        ),
                    );
                    return Ok(());
                }
                Err(err) if err.is_assertion_failure() => continue,
                Err(err) => return Err(err),
            }
        }
        Err(migration_error(format!(
            "Object {} kept changing during the configuration migration.",
            object_id.object().as_str()
        )))
    }

    async fn write_update(
        &self,
        object_id: ObjectId,
        object: &Object,
        old: &Object,
    ) -> trc::Result<Option<Vec<ValidationError>>> {
        match self
            .bp
            .registry
            .write(RegistryWrite::update(object_id.id(), object, old))
            .await
            .caused_by(trc::location!())?
        {
            RegistryWriteResult::Success(_) => Ok(None),
            RegistryWriteResult::ValidationError { errors } => Ok(Some(errors)),
            other => Err(migration_error(format!(
                "Failed to update {} during the configuration migration: {other:?}",
                object_id.object().as_str()
            ))),
        }
    }
}

fn describe(errors: &[ValidationError]) -> String {
    let mut out = String::new();
    for (pos, error) in errors.iter().enumerate() {
        if pos > 0 {
            out.push_str("; ");
        }
        let _ = write!(out, "{error}");
    }
    out
}

fn newer_version_error(version: u32) -> trc::Error {
    migration_error(format!(
        "The configuration was written by a newer Stalwart version (config version {version}, expected {CONFIG_VERSION})."
    ))
}

fn migration_error(message: String) -> trc::Error {
    trc::EventType::Server(trc::ServerEvent::StartupError)
        .into_err()
        .details(message)
}
