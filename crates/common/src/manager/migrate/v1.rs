/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    ConfigMigration, Rewrite,
    legacy::{self, LegacyRelayAuth, RetiredSlot},
};
use registry::schema::{
    prelude::{ObjectInner, ObjectType},
    structs::{MtaRelayAuth, MtaRoute},
};

const TEMPLATE_SLOTS: [(ObjectType, &[RetiredSlot]); 2] = [
    (ObjectType::CalendarAlarm, &[RetiredSlot::ALARM_TEMPLATE]),
    (
        ObjectType::CalendarScheduling,
        &[
            RetiredSlot::SCHEDULING_EMAIL_TEMPLATE,
            RetiredSlot::SCHEDULING_RSVP_TEMPLATE,
        ],
    ),
];

pub(super) async fn migrate(migration: &mut ConfigMigration<'_>) -> trc::Result<()> {
    relay_auth(migration).await?;
    #[cfg(feature = "enterprise")]
    {
        enterprise::domain_logos(migration).await?;
        enterprise::tenant_logos(migration).await?;
        enterprise::server_logo(migration).await?;
    }
    templates(migration).await
}

async fn relay_auth(migration: &mut ConfigMigration<'_>) -> trc::Result<()> {
    for object_id in migration
        .affected(ObjectType::MtaRoute, legacy::has_relay_auth)
        .await?
    {
        migration
            .rewrite(object_id, |bp, object_id, old, raw| {
                match LegacyRelayAuth::read(raw) {
                    Some(LegacyRelayAuth::Complete(basic)) => {
                        let ObjectInner::MtaRoute(route) = &old.inner else {
                            return Rewrite::Skip;
                        };
                        let MtaRoute::Relay(relay) = route.as_ref() else {
                            return Rewrite::Skip;
                        };
                        if relay.auth != MtaRelayAuth::None {
                            return Rewrite::Purge;
                        }
                        let mut relay = relay.clone();
                        relay.auth = MtaRelayAuth::Basic(basic);
                        Rewrite::Moved(MtaRoute::Relay(relay).into())
                    }
                    Some(LegacyRelayAuth::Partial) => {
                        bp.build_warning(
                            object_id,
                            "Relay authentication was removed during the configuration migration because only a username or only a secret was stored",
                        );
                        Rewrite::Purge
                    }
                    Some(LegacyRelayAuth::Absent) | None => Rewrite::Skip,
                }
            })
            .await?;
    }
    Ok(())
}

async fn templates(migration: &mut ConfigMigration<'_>) -> trc::Result<()> {
    for (object_type, slots) in TEMPLATE_SLOTS {
        migration
            .rewrite(object_type.singleton(), |bp, object_id, _, raw| {
                if legacy::has_retired(raw, slots) {
                    bp.build_warning(
                        object_id,
                        "Custom HTML template removed during the configuration migration; branding now styles these emails and pages",
                    );
                    Rewrite::Purge
                } else {
                    Rewrite::Skip
                }
            })
            .await?;
    }
    Ok(())
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
mod enterprise {
    use super::{
        ConfigMigration, Rewrite,
        legacy::{self, RetiredSlot},
    };
    use crate::manager::migrate::{describe, migration_error};
    use registry::{
        schema::{
            prelude::{Object, ObjectInner, ObjectType},
            structs::Branding,
        },
        types::id::ObjectId,
    };
    use store::registry::write::{RegistryWrite, RegistryWriteResult};
    use trc::AddContext;

    pub(super) async fn domain_logos(migration: &mut ConfigMigration<'_>) -> trc::Result<()> {
        move_logos(
            migration,
            ObjectType::Domain,
            RetiredSlot::DOMAIN_LOGO,
            legacy::domain_logo,
            |inner| match inner {
                ObjectInner::Domain(domain) => Some(&mut domain.branding.logo),
                _ => None,
            },
        )
        .await
    }

    pub(super) async fn tenant_logos(migration: &mut ConfigMigration<'_>) -> trc::Result<()> {
        move_logos(
            migration,
            ObjectType::Tenant,
            RetiredSlot::TENANT_LOGO,
            legacy::tenant_logo,
            |inner| match inner {
                ObjectInner::Tenant(tenant) => Some(&mut tenant.branding.logo),
                _ => None,
            },
        )
        .await
    }

    async fn move_logos(
        migration: &mut ConfigMigration<'_>,
        object_type: ObjectType,
        slot: RetiredSlot,
        read_logo: fn(&[u8]) -> Option<String>,
        brand_logo: fn(&mut ObjectInner) -> Option<&mut Option<String>>,
    ) -> trc::Result<()> {
        for object_id in migration
            .affected(object_type, |raw| legacy::has_retired(raw, &[slot]))
            .await?
        {
            migration
                .rewrite(object_id, |_, _, old, raw| {
                    let Some(logo) = read_logo(raw) else {
                        return Rewrite::Skip;
                    };
                    let mut moved = old.clone();
                    match brand_logo(&mut moved.inner) {
                        Some(current) if current.is_none() => {
                            *current = Some(logo);
                            Rewrite::Moved(moved)
                        }
                        Some(_) => Rewrite::Purge,
                        None => Rewrite::Skip,
                    }
                })
                .await?;
        }
        Ok(())
    }

    pub(super) async fn server_logo(migration: &mut ConfigMigration<'_>) -> trc::Result<()> {
        let enterprise_id = ObjectType::Enterprise.singleton();
        let Some(raw) = migration
            .bp
            .registry
            .get_raw(enterprise_id)
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(());
        };
        let Some(logo) = legacy::enterprise_logo(&raw) else {
            return Ok(());
        };
        drop(raw);

        let branding_id = ObjectType::Branding.singleton();
        let current = migration
            .bp
            .registry
            .get_fresh(branding_id)
            .await
            .caused_by(trc::location!())?;
        let result = match current {
            Some(old) => {
                let mut moved = old.clone();
                match &mut moved.inner {
                    ObjectInner::Branding(branding) if branding.logo.is_none() => {
                        branding.logo = Some(logo);
                        migration
                            .bp
                            .registry
                            .write(RegistryWrite::update(branding_id.id(), &moved, &old))
                            .await
                    }
                    _ => Ok(RegistryWriteResult::Success(branding_id.id())),
                }
            }
            None => {
                let branding = Object::from(Branding {
                    logo: Some(logo),
                    ..Default::default()
                });
                migration
                    .bp
                    .registry
                    .write(RegistryWrite::insert(&branding))
                    .await
            }
        };
        report_branding_write(migration, branding_id, result.caused_by(trc::location!())?)?;

        migration
            .rewrite(enterprise_id, |_, _, _, raw| {
                if legacy::has_retired(raw, &[RetiredSlot::ENTERPRISE_LOGO]) {
                    Rewrite::Purge
                } else {
                    Rewrite::Skip
                }
            })
            .await
    }

    fn report_branding_write(
        migration: &mut ConfigMigration<'_>,
        branding_id: ObjectId,
        result: RegistryWriteResult,
    ) -> trc::Result<()> {
        match result {
            RegistryWriteResult::Success(_) => Ok(()),
            RegistryWriteResult::ValidationError { errors } => {
                migration.bp.build_warning(
                    branding_id,
                    format!(
                        "Configuration migration dropped the server logo because it fails validation: {}",
                        describe(&errors)
                    ),
                );
                Ok(())
            }
            other => Err(migration_error(format!(
                "Failed to write the server branding during the configuration migration: {other:?}"
            ))),
        }
    }
}
// SPDX-SnippetEnd
