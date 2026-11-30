/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#[cfg(target_os = "linux")]
use common::manager::systemd::ServiceState;
use common::{BuildServer, Inner, ipc::RegistryChange};
use registry::schema::prelude::ObjectType;
use std::sync::Arc;

const RELOAD_ON_SIGNAL: [ObjectType; 2] = [ObjectType::Certificate, ObjectType::DataStore];

pub async fn reload_on_signal(inner: &Arc<Inner>) {
    #[cfg(target_os = "linux")]
    ServiceState::Reloading.notify();

    let server = inner.build_server();
    for object in RELOAD_ON_SIGNAL {
        match server.reload_registry(RegistryChange::Reload(object)).await {
            Ok(result) => result.log(),
            Err(err) => {
                trc::error!(err.details("Failed to reload on signal"));
            }
        }
    }

    #[cfg(target_os = "linux")]
    ServiceState::Ready.notify();
}
