/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#[cfg(feature = "s3")]
use super::backup_error;
use registry::schema::structs;
use std::{path::PathBuf, sync::Arc};

#[derive(Clone)]
pub(crate) enum Target {
    FileSystem(Arc<PathBuf>),
    #[cfg(feature = "s3")]
    S3(Arc<crate::backend::s3::S3Store>),
}

impl Target {
    pub(crate) async fn open(config: structs::BackupTarget) -> trc::Result<Self> {
        match config {
            structs::BackupTarget::Disabled => Err(trc::StoreEvent::NotConfigured
                .into_err()
                .details("Backups are disabled")),
            structs::BackupTarget::FileSystem(config) if config.path.is_empty() => {
                Err(trc::StoreEvent::NotConfigured
                    .into_err()
                    .details("No backup directory is configured"))
            }
            structs::BackupTarget::FileSystem(config) => {
                Ok(Target::FileSystem(Arc::new(PathBuf::from(config.path))))
            }
            #[cfg(feature = "s3")]
            structs::BackupTarget::S3(config) => {
                crate::backend::s3::S3Store::connect(structs::S3Store {
                    verify_after_write: false,
                    ..config
                })
                .await
                .map(|store| Target::S3(Arc::new(store)))
                .map_err(backup_error)
            }
            #[cfg(not(feature = "s3"))]
            structs::BackupTarget::S3(_) => Err(trc::StoreEvent::NotSupported
                .into_err()
                .details("This server was built without S3 support")),
        }
    }
}
