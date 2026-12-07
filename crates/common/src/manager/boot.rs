/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{backup::BackupParams, console::store_console};
use crate::{
    BuildServer, Caches, Core, Data, IPC_CHANNEL_BUFFER, Inner, Ipc,
    config::{
        network::AsnGeoLookupConfig,
        server::{Listeners, listener::recovery_mode_addr},
        storage::Storage,
        telemetry::Telemetry,
    },
    ipc::{BroadcastEvent, PushEvent, QueueEvent, ReportingEvent, TrainTaskController},
    manager::{defaults::BootstrapDefaults, migrate::ConfigMigration},
};
use arc_swap::ArcSwap;
use compact_str::CompactString;
use std::{
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::Arc,
};
use store::{
    RegistryStore,
    backup::{RestoreMode, RestoreParams, restore_data_store},
    registry::bootstrap::Bootstrap,
};
use tokio::sync::{Notify, mpsc};
use utils::{UnwrapFailure, failed, runtime};

pub struct BootManager {
    pub bootstrap: Bootstrap,
    pub inner: Arc<Inner>,
    pub servers: Listeners,
    pub ipc_rxs: IpcReceivers,
}

pub struct IpcReceivers {
    pub push_rx: Option<mpsc::Receiver<PushEvent>>,
    pub queue_rx: Option<mpsc::Receiver<QueueEvent>>,
    pub report_rx: Option<mpsc::Receiver<ReportingEvent>>,
    pub broadcast_rx: Option<mpsc::Receiver<BroadcastEvent>>,
}

const HELP: &str = concat!(
    "Stalwart Server v",
    env!("CARGO_PKG_VERSION"),
    r#"

Usage: stalwart [OPTIONS]

Options:
  -c, --config <PATH>              Start server with the specified configuration file
  -e, --export <PATH>              Export all store data to a specific path
  -i, --import <PATH>              Import store data from a specific path
  -o, --console                    Open the store console
  -r, --restore-backup <PATH>      Restore the data store from a local backup directory, then exit
      --backup-name <NAME>         Backup to restore (default: the newest one in the directory)
      --backup-key-file <PATH>     File holding the base64 key of an encrypted backup
      --force                      Overwrite an existing database when restoring
  -h, --help                       Print help
  -V, --version                    Print version
"#
);

#[derive(PartialEq, Eq)]
enum StoreOp {
    Export(BackupParams),
    Import(PathBuf),
    Console,
    None,
}

impl BootManager {
    pub async fn init() -> Self {
        let mut config_path = std::env::var("CONFIG_PATH").ok();
        let mut import_export = StoreOp::None;
        let mut restore_source: Option<PathBuf> = None;
        let mut restore_backup_name = None;
        let mut restore_key_file: Option<PathBuf> = None;
        let mut restore_mode = RestoreMode::RequireEmpty;

        if config_path.is_none() {
            let mut args = std::env::args().skip(1);

            while let Some(arg) = args.next().and_then(|arg| {
                arg.strip_prefix("--")
                    .or_else(|| arg.strip_prefix('-'))
                    .map(|arg| arg.to_string())
            }) {
                let (key, value) = if let Some((key, value)) = arg.split_once('=') {
                    (key.to_string(), Some(value.trim().to_string()))
                } else if hashify::set!(arg.as_bytes(), "console", "o", "force") {
                    (arg, None)
                } else {
                    (arg, args.next())
                };

                match (key.as_str(), value) {
                    ("help" | "h", _) => {
                        eprintln!("{HELP}");
                        std::process::exit(0);
                    }
                    ("version" | "V", _) => {
                        println!("{}", env!("CARGO_PKG_VERSION"));
                        std::process::exit(0);
                    }
                    ("config" | "c", Some(value)) => {
                        config_path = Some(value);
                    }
                    ("export" | "e", Some(value)) => {
                        import_export = StoreOp::Export(BackupParams::new(value.into()));
                    }
                    ("import" | "i", Some(value)) => {
                        import_export = StoreOp::Import(value.into());
                    }
                    ("console" | "o", None) => {
                        import_export = StoreOp::Console;
                    }
                    ("restore-backup" | "r", Some(value)) => {
                        restore_source = Some(value.into());
                    }
                    ("backup-name", Some(value)) => {
                        restore_backup_name = Some(value);
                    }
                    ("backup-key-file", Some(value)) => {
                        restore_key_file = Some(value.into());
                    }
                    ("force", None) => {
                        restore_mode = RestoreMode::Overwrite;
                    }
                    (_, None) => {
                        failed(&format!("Unrecognized command '{key}', try '--help'."));
                    }
                    (_, Some(_)) => failed(&format!(
                        "Missing value for argument '{key}', try '--help'."
                    )),
                }
            }

            if config_path.is_none() {
                if import_export == StoreOp::None && restore_source.is_none() {
                    eprintln!("{HELP}");
                } else {
                    eprintln!("Missing '--config' argument for import/export/restore.")
                }
                std::process::exit(0);
            }
        }

        if let (Some(source), Some(config_path)) = (restore_source, config_path.as_ref()) {
            let params = RestoreParams {
                source,
                backup_name: restore_backup_name,
                key: restore_key_file.map(|path| {
                    std::fs::read_to_string(&path).unwrap_or_else(|err| {
                        failed(&format!("Failed to read {}: {err}", path.display()))
                    })
                }),
                mode: restore_mode,
            };
            match restore_data_store(PathBuf::from(config_path), params).await {
                Ok(info) => {
                    println!("Restored backup {} ({} bytes).", info.name, info.size);
                    std::process::exit(0);
                }
                Err(err) => failed(&format!("Restore failed: {err}")),
            }
        }

        // Initialize registry
        let registry = RegistryStore::init(
            PathBuf::from(config_path.unwrap()),
            import_export == StoreOp::None,
        )
        .await
        .failed("⚠️ Startup failed");
        let mut bootstrap = Bootstrap::new(registry).await;
        bootstrap.data_store.clone().report_cluster(&mut bootstrap);

        // Add safe defaults if missing
        if import_export == StoreOp::None {
            bootstrap.insert_safe_defaults().await;
        }

        // Start listeners
        let mut servers = Listeners::parse(&mut bootstrap).await;
        servers.bind_and_drop_priv(&mut bootstrap);

        // Parse storage
        let storage = Storage::parse(&mut bootstrap).await;
        if import_export == StoreOp::None
            && !bootstrap.registry.is_bootstrap_mode()
            && !bootstrap.registry.is_recovery_mode()
        {
            ConfigMigration::run(&mut bootstrap, &storage.data, &storage.memory)
                .await
                .failed("Configuration migration failed");
        }
        let (ipc, ipc_rxs) = build_ipc(!storage.coordinator.is_none());

        // Parse telemetry
        let telemetry = Telemetry::parse(&mut bootstrap, &storage, ipc.index_queue_notify()).await;

        match import_export {
            StoreOp::None => {
                // Parse components
                let core = Core::parse(&mut bootstrap, storage).await;
                let data = Data::parse(&mut bootstrap).await;
                let (cache, swap_rx) = Caches::parse(&mut bootstrap, &core.storage).await;

                // Enable telemetry

                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                telemetry.enable(core.is_enterprise_edition());
                // SPDX-SnippetEnd

                #[cfg(not(feature = "enterprise"))]
                telemetry.enable(false);

                if bootstrap.registry.is_bootstrap_mode() {
                    trc::event!(
                        Server(trc::ServerEvent::BootstrapMode),
                        Hostname = CompactString::from(bootstrap.registry.local_hostname()),
                        Details = format!(
                            "No configuration file was found. Port {} is open for initial setup.",
                            recovery_mode_addr().port()
                        ),
                        Version = env!("CARGO_PKG_VERSION"),
                    );
                } else if bootstrap.registry.is_recovery_mode() {
                    trc::event!(
                        Server(trc::ServerEvent::RecoveryMode),
                        Details = format!(
                            "Port {} is open for troubleshooting and recovery.",
                            recovery_mode_addr().port()
                        ),
                        Hostname = CompactString::from(bootstrap.registry.local_hostname()),
                        Version = env!("CARGO_PKG_VERSION"),
                    );
                } else {
                    trc::event!(
                        Server(trc::ServerEvent::Startup),
                        Hostname = CompactString::from(bootstrap.registry.local_hostname()),
                        Version = env!("CARGO_PKG_VERSION"),
                    );
                }

                if core.storage.coordinator.is_enabled() {
                    trc::event!(
                        Cluster(trc::ClusterEvent::Startup),
                        NodeId = bootstrap.registry.node_id(),
                        Type = CompactString::from(
                            bootstrap.registry.cluster_role().unwrap_or("[default]")
                        ),
                        Details = bootstrap.registry.cluster_push_shard()
                    );
                }

                // Build shared inner
                let has_remote_asn = matches!(
                    core.network.asn_geo_lookup,
                    AsnGeoLookupConfig::Resource { .. }
                );
                let inner = Arc::new(Inner {
                    shared_core: ArcSwap::new(Arc::from(core)),
                    data,
                    ipc,
                    cache,
                });

                if !bootstrap.registry.is_recovery_mode() {
                    // Start the cache swap tier writer
                    crate::cache::swap::SwapTier::start(&inner, swap_rx);

                    // Load spam model
                    if let Err(err) = inner.build_server().spam_model_reload().await {
                        trc::error!(
                            err.details("Failed to load spam filter model")
                                .caused_by(trc::location!())
                        );
                    }

                    // Fetch ASN database
                    if has_remote_asn {
                        inner
                            .build_server()
                            .lookup_asn_country(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
                            .await;
                    }
                }

                // Parse TCP acceptors
                servers
                    .parse_tcp_acceptors(&mut bootstrap, inner.clone())
                    .await;

                BootManager {
                    inner,
                    bootstrap,
                    servers,
                    ipc_rxs,
                }
            }
            StoreOp::Export(path) => {
                // Enable telemetry
                telemetry.enable(false);

                // Parse settings and backup
                Core::parse(&mut bootstrap, storage)
                    .await
                    .backup(path)
                    .await;
                drop(bootstrap);
                runtime::exit(0);
            }
            StoreOp::Import(path) => {
                // Enable telemetry
                telemetry.enable(false);

                // Parse settings and restore
                Core::parse(&mut bootstrap, storage)
                    .await
                    .restore(path)
                    .await;
                drop(bootstrap);
                runtime::exit(0);
            }
            StoreOp::Console => {
                // Store console
                store_console(Core::parse(&mut bootstrap, storage).await.storage.data).await;
                drop(bootstrap);
                runtime::exit(0);
            }
        }
    }
}

pub fn build_ipc(has_pubsub: bool) -> (Ipc, IpcReceivers) {
    // Build ipc receivers
    let (push_tx, push_rx) = mpsc::channel(IPC_CHANNEL_BUFFER);
    let (queue_tx, queue_rx) = mpsc::channel(IPC_CHANNEL_BUFFER);
    let (report_tx, report_rx) = mpsc::channel(IPC_CHANNEL_BUFFER);
    let (broadcast_tx, broadcast_rx) = mpsc::channel(IPC_CHANNEL_BUFFER);
    (
        Ipc {
            push_tx,
            push_subscribers: Default::default(),
            queue_tx,
            report_tx,
            broadcast_tx: has_pubsub.then_some(broadcast_tx),
            task_tx: Default::default(),
            index_tx: Arc::new(Notify::new()),
            train_task_controller: Arc::new(TrainTaskController::default()),
        },
        IpcReceivers {
            push_rx: Some(push_rx),
            queue_rx: Some(queue_rx),
            report_rx: Some(report_rx),
            broadcast_rx: has_pubsub.then_some(broadcast_rx),
        },
    )
}
