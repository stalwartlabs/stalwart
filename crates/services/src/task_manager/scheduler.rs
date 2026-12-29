/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use std::time::Duration;
use std::{
    collections::BinaryHeap,
    sync::Arc,
    time::{Instant, SystemTime},
};

use crate::task_manager::reconcile::insert_task_if_absent;
use common::{
    BuildServer, Inner, LONG_1D_SLUMBER,
    config::mailstore::spamfilter,
    gateway::store::{ExternalPublicKeyStore, KEY_CHECK_INTERVAL},
};
use registry::{
    schema::{
        enums::{TaskSpamFilterMaintenanceType, TaskStoreMaintenanceType, TaskType},
        structs::{
            Task, TaskExternalPublicKeyMaintenance, TaskSpamFilterMaintenance, TaskStatus,
            TaskStoreMaintenance,
        },
    },
    types::EnumImpl,
};
use store::{InMemoryStore, build::cluster::NodePeers, write::now};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use common::enterprise::alerts::AlertTracker;
#[cfg(feature = "enterprise")]
use store::{BlobStore, write::SearchIndex};
// SPDX-SnippetEnd
use trc::{ClusterEvent, Collector, MetricType, TaskManagerEvent, TelemetryEvent};

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
enum AlertRun {
    Idle(AlertTracker),
    Running(tokio::task::JoinHandle<AlertTracker>),
}
// SPDX-SnippetEnd

#[derive(PartialEq, Eq)]
struct Action {
    due: Instant,
    event: Event,
}

#[derive(PartialEq, Eq, Debug)]
enum Event {
    PurgeAccount,
    PurgeDataStore,
    PurgeBlobStore,
    Backup,
    OtelMetrics,
    CalculateMetrics,
    TrainSpamClassifier,
    CheckExternalPublicKeys,
    RenewNodeIdLease,
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    InternalMetrics,
    #[cfg(feature = "enterprise")]
    AlertMetrics,
    #[cfg(feature = "enterprise")]
    RenewLicense,
    #[cfg(feature = "enterprise")]
    RepairBlobMirror,
    // SPDX-SnippetEnd
}

#[derive(Default)]
struct Queue {
    heap: BinaryHeap<Action>,
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
const METRIC_ALERTS_INTERVAL: Duration = Duration::from_secs(5 * 60);
// SPDX-SnippetEnd

pub fn spawn_task_scheduler(inner: Arc<Inner>) {
    tokio::spawn(async move {
        trc::event!(TaskManager(TaskManagerEvent::SchedulerStarted));
        let start_time = SystemTime::now();
        let node_peers = Arc::new(NodePeers::default());

        // Add all events to queue
        let mut queue = Queue::default();
        {
            let server = inner.build_server();

            // Account purge
            queue.schedule(
                Instant::now() + server.core.email.account_purge_frequency.time_to_next(),
                Event::PurgeAccount,
            );
            queue.schedule(
                Instant::now() + server.core.email.data_purge_frequency.time_to_next(),
                Event::PurgeDataStore,
            );
            queue.schedule(
                Instant::now() + server.core.email.blob_purge_frequency.time_to_next(),
                Event::PurgeBlobStore,
            );
            queue.schedule(
                Instant::now() + server.core.email.backup_frequency.time_to_next(),
                Event::Backup,
            );

            // Node ID lease renewal
            queue.schedule(
                Instant::now() + server.registry().refresh_node_id_interval(),
                Event::RenewNodeIdLease,
            );

            // Spam classifier training
            if let Some(train_interval) = server
                .core
                .spam
                .classifier
                .as_ref()
                .and_then(|c| c.train_interval)
            {
                let next_train = match server.inner.data.spam_classifier.load().as_ref() {
                    spamfilter::SpamClassifier::FhClassifier {
                        last_trained_at, ..
                    }
                    | spamfilter::SpamClassifier::CcfhClassifier {
                        last_trained_at, ..
                    } => now().saturating_sub(*last_trained_at).min(train_interval),
                    spamfilter::SpamClassifier::Disabled => train_interval,
                };

                queue.schedule(
                    Instant::now() + Duration::from_secs(next_train),
                    Event::TrainSpamClassifier,
                );
            }

            // Refresh external keys
            queue.schedule(
                Instant::now() + KEY_CHECK_INTERVAL,
                Event::CheckExternalPublicKeys,
            );

            // OTEL Push Metrics
            if let Some(otel) = &server.core.metrics.otel {
                queue.schedule(Instant::now() + otel.interval, Event::OtelMetrics);
            }

            // Calculate expensive metrics
            queue.schedule(Instant::now(), Event::CalculateMetrics);

            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL

            // Enterprise Edition license management
            #[cfg(feature = "enterprise")]
            if server.core.enterprise.is_none() && has_license_api_key(&server).await {
                queue.schedule(Instant::now() + LICENSE_RETRY_MIN, Event::RenewLicense);
            }

            #[cfg(feature = "enterprise")]
            if let Some(enterprise) = &server.core.enterprise {
                queue.schedule(
                    Instant::now() + enterprise.license.renew_in(),
                    Event::RenewLicense,
                );
            }

            #[cfg(feature = "enterprise")]
            {
                queue.schedule(
                    Instant::now()
                        + server
                            .core
                            .enterprise
                            .as_ref()
                            .map_or(INTERNAL_METRICS_UNLICENSED_POLL, |enterprise| {
                                enterprise.metrics_interval.time_to_next()
                            }),
                    Event::InternalMetrics,
                );

                queue.schedule(Instant::now() + METRIC_ALERTS_INTERVAL, Event::AlertMetrics);
                if let BlobStore::Mirrored(mirror) = server.blob_store() {
                    queue.schedule(
                        Instant::now() + mirror.repair_interval(),
                        Event::RepairBlobMirror,
                    );
                }
            }

            // SPDX-SnippetEnd
        }

        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        // Metrics history
        #[cfg(feature = "enterprise")]
        let metrics_history = common::telemetry::metrics::store::SharedMetricHistory::default();
        // SPDX-SnippetEnd

        let mut next_metric_update = Instant::now();
        #[cfg(feature = "enterprise")]
        let mut license_retry = LICENSE_RETRY_MIN;
        #[cfg(feature = "enterprise")]
        let mut alert_run = AlertRun::Idle(AlertTracker::default());

        loop {
            tokio::time::sleep(queue.wake_up_time()).await;

            let server = inner.build_server();
            let roles = &server.core.network.roles;
            let mut tasks = (roles.task_scheduler).then(Vec::new);

            while let Some(event) = queue.pop() {
                match event.event {
                    Event::PurgeAccount => {
                        queue.schedule(
                            Instant::now()
                                + server.core.email.account_purge_frequency.time_to_next(),
                            Event::PurgeAccount,
                        );

                        if let Some(tasks) = tasks.as_mut() {
                            trc::event!(
                                TaskManager(TaskManagerEvent::TaskQueued),
                                Type = TaskStoreMaintenanceType::PurgeAccounts.as_str()
                            );

                            tasks.push(Task::StoreMaintenance(TaskStoreMaintenance {
                                maintenance_type: TaskStoreMaintenanceType::PurgeAccounts,
                                status: TaskStatus::now(),
                                shard_index: None,
                            }));
                        }
                    }
                    Event::PurgeDataStore => {
                        queue.schedule(
                            Instant::now() + server.core.email.data_purge_frequency.time_to_next(),
                            Event::PurgeDataStore,
                        );

                        if let Some(tasks) = tasks.as_mut() {
                            trc::event!(
                                TaskManager(TaskManagerEvent::TaskQueued),
                                Type = TaskStoreMaintenanceType::PurgeData.as_str()
                            );

                            tasks.push(Task::StoreMaintenance(TaskStoreMaintenance {
                                maintenance_type: TaskStoreMaintenanceType::PurgeData,
                                status: TaskStatus::now(),
                                shard_index: None,
                            }));
                        }
                    }
                    Event::PurgeBlobStore => {
                        queue.schedule(
                            Instant::now() + server.core.email.blob_purge_frequency.time_to_next(),
                            Event::PurgeBlobStore,
                        );

                        if let Some(tasks) = tasks.as_mut() {
                            trc::event!(
                                TaskManager(TaskManagerEvent::TaskQueued),
                                Type = TaskStoreMaintenanceType::PurgeBlob.as_str()
                            );

                            tasks.push(Task::StoreMaintenance(TaskStoreMaintenance {
                                maintenance_type: TaskStoreMaintenanceType::PurgeBlob,
                                status: TaskStatus::now(),
                                shard_index: None,
                            }));
                        }
                    }
                    Event::Backup => {
                        queue.schedule(
                            Instant::now() + server.core.email.backup_frequency.time_to_next(),
                            Event::Backup,
                        );

                        if let Some(tasks) = tasks.as_mut()
                            && server.core.email.backup_enabled
                            && server.store().supports_backup()
                        {
                            trc::event!(
                                TaskManager(TaskManagerEvent::TaskQueued),
                                Type = TaskStoreMaintenanceType::Backup.as_str()
                            );

                            tasks.push(Task::StoreMaintenance(TaskStoreMaintenance {
                                maintenance_type: TaskStoreMaintenanceType::Backup,
                                status: TaskStatus::now(),
                                shard_index: None,
                            }));
                        }
                    }
                    Event::RenewNodeIdLease => {
                        queue.schedule(
                            Instant::now() + server.registry().refresh_node_id_interval(),
                            Event::RenewNodeIdLease,
                        );

                        trc::event!(
                            Cluster(ClusterEvent::NodeIdRenewed),
                            NodeId = server.registry().node_id()
                        );

                        let server = server.clone();
                        let node_peers = node_peers.clone();
                        tokio::spawn(async move {
                            if let Err(err) = server.registry().refresh_node_id_lease().await {
                                trc::error!(err.details("Failed to renew node ID lease"));
                            }
                            if matches!(server.in_memory_store(), InMemoryStore::Local(_)) {
                                match server.registry().renewed_peers(&node_peers).await {
                                    Ok(hostnames) if !hostnames.is_empty() => {
                                        trc::event!(
                                            Cluster(ClusterEvent::InMemoryStoreNotShared),
                                            NodeId = server.registry().node_id(),
                                            Hostname = hostnames,
                                            Details = concat!(
                                                "Configure Stalwart Keep or Redis as the ",
                                                "in-memory store on all nodes, and a coordinator"
                                            ),
                                        );
                                    }
                                    Ok(_) => {}
                                    Err(err) => {
                                        trc::error!(err.details("Failed to list node ID leases"));
                                    }
                                }
                            }
                        });
                    }
                    Event::OtelMetrics => {
                        if let Some(otel) = &server.core.metrics.otel {
                            queue.schedule(Instant::now() + otel.interval, Event::OtelMetrics);

                            if roles.metrics_push {
                                let otel = otel.clone();

                                // SPDX-SnippetBegin
                                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                                // SPDX-License-Identifier: LicenseRef-SEL
                                #[cfg(feature = "enterprise")]
                                let is_enterprise = server.is_enterprise_edition();
                                // SPDX-SnippetEnd

                                #[cfg(not(feature = "enterprise"))]
                                let is_enterprise = false;

                                if is_enterprise {
                                    server.inner.refresh_live_gauges();
                                }

                                tokio::spawn(async move {
                                    let elapsed = Instant::now();
                                    otel.push_metrics(is_enterprise, start_time).await;

                                    trc::event!(
                                        Telemetry(TelemetryEvent::MetricsPushed),
                                        Elapsed = elapsed.elapsed()
                                    );
                                });
                            }
                        }
                    }
                    Event::CalculateMetrics => {
                        // Calculate expensive metrics every 5 minutes
                        queue.schedule(
                            Instant::now() + Duration::from_secs(5 * 60),
                            Event::CalculateMetrics,
                        );

                        let update_other_metrics = if Instant::now() >= next_metric_update {
                            next_metric_update = Instant::now() + Duration::from_secs(86400);
                            true
                        } else {
                            false
                        };

                        let server = server.clone();
                        tokio::spawn(async move {
                            let elapsed = Instant::now();
                            if server.core.network.roles.metrics_calculate {
                                // SPDX-SnippetBegin
                                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                                // SPDX-License-Identifier: LicenseRef-SEL
                                #[cfg(feature = "enterprise")]
                                if server.is_enterprise_edition() {
                                    // Obtain queue size
                                    match server.total_queued_messages().await {
                                        Ok(total) => {
                                            Collector::update_gauge(MetricType::QueueCount, total);
                                        }
                                        Err(err) => {
                                            trc::error!(err.details("Failed to obtain queue size"));
                                        }
                                    }

                                    match server.total_index_pending().await {
                                        Ok(pending) => {
                                            for (index, metric_type) in [
                                                (
                                                    SearchIndex::Email,
                                                    MetricType::SearchIndexPendingEmail,
                                                ),
                                                (
                                                    SearchIndex::Calendar,
                                                    MetricType::SearchIndexPendingCalendar,
                                                ),
                                                (
                                                    SearchIndex::Contacts,
                                                    MetricType::SearchIndexPendingContacts,
                                                ),
                                                (
                                                    SearchIndex::File,
                                                    MetricType::SearchIndexPendingFile,
                                                ),
                                                (
                                                    SearchIndex::Tracing,
                                                    MetricType::SearchIndexPendingTracing,
                                                ),
                                            ] {
                                                Collector::update_gauge(
                                                    metric_type,
                                                    pending[index.to_u8() as usize],
                                                );
                                            }
                                        }
                                        Err(err) => {
                                            trc::error!(
                                                err.details("Failed to obtain pending index size")
                                            );
                                        }
                                    }

                                    match server.total_tasks_pending().await {
                                        Ok((pending, due)) => {
                                            Collector::update_gauge(
                                                MetricType::TaskManagerPending,
                                                pending,
                                            );
                                            Collector::update_gauge(
                                                MetricType::TaskManagerDue,
                                                due,
                                            );
                                        }
                                        Err(err) => {
                                            trc::error!(
                                                err.details("Failed to obtain pending task count")
                                            );
                                        }
                                    }
                                }
                                // SPDX-SnippetEnd

                                if update_other_metrics {
                                    match server.total_accounts().await {
                                        Ok(total) => {
                                            Collector::update_gauge(
                                                MetricType::UserCount,
                                                total as u64,
                                            );
                                        }
                                        Err(err) => {
                                            trc::error!(
                                                err.details("Failed to obtain account count")
                                            );
                                        }
                                    }

                                    match server.total_domains().await {
                                        Ok(total) => {
                                            Collector::update_gauge(
                                                MetricType::DomainCount,
                                                total as u64,
                                            );
                                        }
                                        Err(err) => {
                                            trc::error!(
                                                err.details("Failed to obtain domain count")
                                            );
                                        }
                                    }
                                }
                            }

                            // SPDX-SnippetBegin
                            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                            // SPDX-License-Identifier: LicenseRef-SEL
                            #[cfg(feature = "enterprise")]
                            if server.is_enterprise_edition() {
                                let caches = &server.inner.cache;
                                Collector::update_gauge(
                                    MetricType::CacheMessagesSize,
                                    caches.messages_weight(),
                                );
                                Collector::update_gauge(
                                    MetricType::CacheMessagesLargeSize,
                                    caches.messages_large_weight(),
                                );
                                Collector::update_gauge(
                                    MetricType::CacheSize,
                                    caches.other_weight(),
                                );
                            }
                            // SPDX-SnippetEnd

                            match tokio::task::spawn_blocking(memory_stats::memory_stats).await {
                                Ok(Some(stats)) => {
                                    Collector::update_gauge(
                                        MetricType::ServerMemory,
                                        stats.physical_mem as u64,
                                    );
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    trc::error!(
                                        trc::EventType::Server(trc::ServerEvent::ThreadError,)
                                            .reason(err)
                                            .caused_by(trc::location!())
                                            .details("Join Error")
                                    );
                                }
                            }

                            trc::event!(
                                Telemetry(TelemetryEvent::MetricsCollected),
                                Elapsed = elapsed.elapsed()
                            );
                        });
                    }
                    Event::CheckExternalPublicKeys => {
                        queue.schedule(
                            Instant::now() + KEY_CHECK_INTERVAL,
                            Event::CheckExternalPublicKeys,
                        );

                        if server.core.email.gateway.is_some()
                            && let Some(tasks) = tasks.as_mut()
                        {
                            match server.has_due_external_public_keys(now()).await {
                                Ok(true) => {
                                    tasks.push(Task::ExternalPublicKeyMaintenance(
                                        TaskExternalPublicKeyMaintenance {
                                            status: TaskStatus::now(),
                                        },
                                    ));
                                }
                                Ok(false) => {}
                                Err(err) => {
                                    trc::error!(err.caused_by(trc::location!()));
                                }
                            }
                        }
                    }
                    Event::TrainSpamClassifier => {
                        if let Some(train_interval) = server
                            .core
                            .spam
                            .classifier
                            .as_ref()
                            .and_then(|c| c.train_interval)
                        {
                            // Schedule next training
                            queue.schedule(
                                Instant::now() + Duration::from_secs(train_interval),
                                Event::TrainSpamClassifier,
                            );

                            if let Some(tasks) = tasks.as_mut() {
                                trc::event!(
                                    TaskManager(TaskManagerEvent::TaskQueued),
                                    Type = TaskType::SpamFilterMaintenance.as_str()
                                );

                                tasks.push(Task::SpamFilterMaintenance(
                                    TaskSpamFilterMaintenance {
                                        maintenance_type: TaskSpamFilterMaintenanceType::Train,
                                        status: TaskStatus::now(),
                                    },
                                ));
                            }
                        }
                    }

                    // SPDX-SnippetBegin
                    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                    // SPDX-License-Identifier: LicenseRef-SEL
                    #[cfg(feature = "enterprise")]
                    Event::InternalMetrics => {
                        queue.schedule(
                            Instant::now()
                                + server
                                    .core
                                    .enterprise
                                    .as_ref()
                                    .map_or(INTERNAL_METRICS_UNLICENSED_POLL, |enterprise| {
                                        enterprise.metrics_interval.time_to_next()
                                    }),
                            Event::InternalMetrics,
                        );

                        if server.core.storage.metrics.is_active() {
                            use common::telemetry::metrics::store::MetricsStore;

                            let metrics_store = server.core.storage.metrics.clone();
                            let metrics_history = metrics_history.clone();
                            let node_id = server.core.network.node_id;
                            tokio::spawn(async move {
                                let elapsed = Instant::now();
                                if let Err(err) = metrics_store
                                    .write_metrics(node_id, None, metrics_history)
                                    .await
                                {
                                    trc::error!(err.details("Failed to write metrics"));
                                }
                                trc::event!(
                                    Telemetry(TelemetryEvent::MetricsStored),
                                    Elapsed = elapsed.elapsed()
                                );
                            });
                        }
                    }

                    #[cfg(feature = "enterprise")]
                    Event::AlertMetrics => {
                        queue
                            .schedule(Instant::now() + METRIC_ALERTS_INTERVAL, Event::AlertMetrics);

                        let tracker = match std::mem::replace(
                            &mut alert_run,
                            AlertRun::Idle(AlertTracker::default()),
                        ) {
                            AlertRun::Idle(tracker) => Some(tracker),
                            AlertRun::Running(handle) if handle.is_finished() => {
                                Some(handle.await.unwrap_or_default())
                            }
                            running => {
                                alert_run = running;
                                None
                            }
                        };

                        if let Some(mut tracker) = tracker {
                            let server = server.clone();
                            alert_run = AlertRun::Running(tokio::spawn(async move {
                                use smtp::reporting::send::MtaReportSend;

                                let (messages, pending) =
                                    server.evaluate_alerts(&mut tracker).await;
                                for message in messages {
                                    server
                                        .send_autogenerated(
                                            message.from,
                                            message.to.into_iter(),
                                            message.body,
                                            None,
                                            0,
                                        )
                                        .await;
                                }
                                pending.deliver(&mut tracker).await;
                                tracker
                            }));
                        } else {
                            trc::event!(
                                Telemetry(TelemetryEvent::AlertError),
                                Details = "Skipped alert evaluation: the previous run is still in progress"
                            );
                        }
                    }

                    #[cfg(feature = "enterprise")]
                    Event::RepairBlobMirror => {
                        if let BlobStore::Mirrored(mirror) = server.blob_store() {
                            queue.schedule(
                                Instant::now() + mirror.repair_interval(),
                                Event::RepairBlobMirror,
                            );

                            if let Some(tasks) = tasks.as_mut() {
                                trc::event!(
                                    TaskManager(TaskManagerEvent::TaskQueued),
                                    Type = TaskStoreMaintenanceType::RepairBlobMirror.as_str()
                                );

                                tasks.push(Task::StoreMaintenance(TaskStoreMaintenance {
                                    maintenance_type: TaskStoreMaintenanceType::RepairBlobMirror,
                                    status: TaskStatus::now(),
                                    shard_index: None,
                                }));
                            }
                        }
                    }

                    #[cfg(feature = "enterprise")]
                    Event::RenewLicense => {
                        use common::ipc::RegistryChange;
                        use registry::schema::prelude::ObjectType;

                        trc::event!(
                            TaskManager(TaskManagerEvent::TaskQueued),
                            Type = "validateLicense"
                        );

                        let is_licensed = match server
                            .reload_registry(RegistryChange::Reload(ObjectType::Enterprise))
                            .await
                        {
                            Ok(result) => {
                                result.log();
                                if !result.has_errors() {
                                    let is_licensed = if let Some(enterprise) =
                                        server.inner.build_server().core.enterprise.as_ref()
                                    {
                                        let renew_in = if enterprise.license.is_near_expiration() {
                                            // Something went wrong during renewal, try again in 1 day or 1 hour,
                                            // depending on the time left on the license
                                            if enterprise.license.expires_in()
                                                < Duration::from_secs(86400)
                                            {
                                                Duration::from_secs(3600)
                                            } else {
                                                Duration::from_secs(86400)
                                            }
                                        } else {
                                            enterprise.license.renew_in()
                                        };

                                        queue.schedule(
                                            Instant::now() + renew_in,
                                            Event::RenewLicense,
                                        );
                                        true
                                    } else {
                                        false
                                    };

                                    server
                                        .cluster_broadcast(common::ipc::BroadcastEvent::reload(
                                            ObjectType::Enterprise,
                                        ))
                                        .await;
                                    is_licensed
                                } else {
                                    false
                                }
                            }
                            Err(err) => {
                                trc::error!(err.details("Failed to reload configuration."));
                                false
                            }
                        };

                        if is_licensed {
                            license_retry = LICENSE_RETRY_MIN;
                        } else if has_license_api_key(&server).await {
                            trc::event!(
                                Server(trc::ServerEvent::Licensing),
                                Details = "Enterprise license renewal failed, retrying",
                                NextRetry = trc::Value::Timestamp(now() + license_retry.as_secs()),
                            );
                            queue.schedule(Instant::now() + license_retry, Event::RenewLicense);
                            license_retry = (license_retry * 2).min(LICENSE_RETRY_MAX);
                        }
                    } // SPDX-SnippetEnd
                }
            }

            for task in tasks.into_iter().flatten() {
                if let Err(err) = insert_task_if_absent(&server, task).await {
                    trc::error!(err.details("Failed to write scheduled task"));
                }
            }
        }
    });
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
const LICENSE_RETRY_MIN: Duration = Duration::from_secs(300);
#[cfg(feature = "enterprise")]
const LICENSE_RETRY_MAX: Duration = Duration::from_secs(3600);
#[cfg(feature = "enterprise")]
const INTERNAL_METRICS_UNLICENSED_POLL: Duration = Duration::from_secs(300);

#[cfg(feature = "enterprise")]
async fn has_license_api_key(server: &common::Server) -> bool {
    match server
        .registry()
        .object::<registry::schema::structs::Enterprise>(types::id::Id::singleton())
        .await
    {
        Ok(enterprise) => enterprise.is_some_and(|enterprise| {
            !matches!(
                enterprise.api_key,
                registry::schema::structs::SecretKeyOptional::None
            )
        }),
        Err(err) => {
            trc::error!(err.details("Failed to read Enterprise settings."));
            false
        }
    }
}
// SPDX-SnippetEnd

impl Queue {
    pub fn schedule(&mut self, due: Instant, event: Event) {
        trc::event!(
            TaskManager(TaskManagerEvent::TaskScheduled),
            Due = trc::Value::Timestamp(
                now() + due.saturating_duration_since(Instant::now()).as_secs()
            ),
            Name = event.name()
        );

        self.heap.push(Action { due, event });
    }

    pub fn wake_up_time(&self) -> Duration {
        self.heap
            .peek()
            .map(|e| e.due.saturating_duration_since(Instant::now()))
            .unwrap_or(LONG_1D_SLUMBER)
    }

    pub fn pop(&mut self) -> Option<Action> {
        if self.heap.peek()?.due <= Instant::now() {
            self.heap.pop()
        } else {
            None
        }
    }
}

impl Ord for Action {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.due.cmp(&other.due).reverse()
    }
}

impl PartialOrd for Action {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Event {
    fn name(&self) -> &'static str {
        match self {
            Event::PurgeAccount => "purgeAccount",
            Event::PurgeDataStore => "purgeDataStore",
            Event::PurgeBlobStore => "purgeBlobStore",
            Event::Backup => "backup",
            Event::OtelMetrics => "otelMetrics",
            Event::CalculateMetrics => "calculateMetrics",
            Event::TrainSpamClassifier => "trainSpamClassifier",
            Event::CheckExternalPublicKeys => "checkExternalPublicKeys",
            Event::RenewNodeIdLease => "renewNodeIdLease",
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <info@stalwartlabs.com>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            Event::InternalMetrics => "internalMetrics",
            #[cfg(feature = "enterprise")]
            Event::AlertMetrics => "alertMetrics",
            #[cfg(feature = "enterprise")]
            Event::RenewLicense => "renewLicense",
            #[cfg(feature = "enterprise")]
            Event::RepairBlobMirror => "repairBlobMirror",
            // SPDX-SnippetEnd
        }
    }
}
