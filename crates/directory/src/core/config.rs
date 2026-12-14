/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Directories, Directory, UnavailableDirectory,
    backend::{ldap::LdapDirectory, oidc::OpenIdDirectory, sql::SqlDirectory},
};
#[cfg(feature = "enterprise")]
use registry::schema::structs::SystemSettings;
use registry::schema::{
    prelude::ObjectType,
    structs::{self, Authentication},
};
use std::{collections::HashMap, sync::Arc};
use store::registry::bootstrap::Bootstrap;
use utils::outbound::TrustedDestinations;

impl Directories {
    pub async fn build(bp: &mut Bootstrap) -> Self {
        let mut directories = HashMap::default();
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let trusted = Arc::new(TrustedDestinations::parse(
            bp.setting_infallible::<SystemSettings>()
                .await
                .tenant_trusted_destinations
                .iter()
                .map(String::as_str),
            |_| {},
        ));
        // SPDX-SnippetEnd
        #[cfg(not(feature = "enterprise"))]
        let trusted = Arc::<TrustedDestinations>::default();

        for directory in bp.list_infallible::<structs::Directory>().await {
            let id = directory.id;
            let directory_type = directory.object.object_type();
            let result = match directory.object {
                structs::Directory::Ldap(directory) => LdapDirectory::open(directory).await,
                structs::Directory::Sql(directory) => {
                    SqlDirectory::open(directory, &bp.data_store).await
                }
                structs::Directory::Oidc(directory) => {
                    OpenIdDirectory::open(directory, &trusted).await
                }
            };

            let directory = match result {
                Ok(directory) => directory,
                Err(err) => {
                    bp.build_warning(id, err.clone());
                    Directory::Unavailable(UnavailableDirectory::new(directory_type, err))
                }
            };
            directories.insert(id.id().id() as u32, Arc::new(directory));
        }

        let auth = bp.setting_infallible::<Authentication>().await;
        let default_directory = if let Some(directory_id) = auth.directory_id {
            match directories.get(&(directory_id.id() as u32)) {
                Some(default_directory) => default_directory.clone().into(),
                None => {
                    bp.build_error(
                        ObjectType::Authentication.singleton(),
                        format!("Default directory with ID {} not found", directory_id),
                    );
                    None
                }
            }
        } else {
            None
        };

        Directories {
            default_directory,
            directories,
        }
    }
}
