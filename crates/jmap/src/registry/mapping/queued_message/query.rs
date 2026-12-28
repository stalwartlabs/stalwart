/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::query::QueryResponseBuilder,
    registry::{
        mapping::RegistryQueryResponse,
        query::{FilterRange, RegistryQueryFilters},
    },
};
use common::{Server, config::smtp::queue::QueueName};
use jmap_proto::{method::query::QueryResponse, types::state::State};
use registry::{schema::prelude::Property, types::datetime::UTCDateTime};
use smtp::queue::{
    self, Message,
    spool::SmtpSpool,
    walk::{QueueWalk, WalkStep, walk_queues},
};
use std::str::FromStr;
use store::{
    Deserialize, IterateParams, ValueKey,
    ahash::AHashSet,
    write::{Archive, ArchiveBytes, QueueClass, QueueEvent, ValueClass, key::DeserializeBigEndian},
};
use trc::AddContext;

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use common::ipc::QueueNames;
// SPDX-SnippetEnd

const LISTING_READ_LIMIT: usize = 4096;

pub(super) trait QueueListing: Sync + Send {
    fn queued_ids(
        &self,
        max_results: usize,
    ) -> impl Future<Output = trc::Result<AHashSet<u64>>> + Send;

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    fn iterate_tenant_messages(
        &self,
        tenant_id: u32,
        cb: impl for<'x> FnMut(&'x [u8], &'x [u8]) -> trc::Result<bool> + Sync + Send,
    ) -> impl Future<Output = trc::Result<()>> + Send;
    // SPDX-SnippetEnd
}

trait QueueEventKey {
    fn event_key(self, due: u64, queue_id: u64) -> ValueKey<ValueClass>;
}

impl QueueListing for Server {
    async fn queued_ids(&self, max_results: usize) -> trc::Result<AHashSet<u64>> {
        let mut events = AHashSet::with_capacity(8);
        if max_results == 0 {
            return Ok(events);
        }

        walk_queues(
            self.store(),
            QueueWalk::ascending(max_results.saturating_add(1)),
            |event| {
                events.insert(event.queue_id);
                if events.len() < max_results {
                    WalkStep::Continue
                } else {
                    WalkStep::Stop
                }
            },
        )
        .await
        .map(|_| events)
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    async fn iterate_tenant_messages(
        &self,
        tenant_id: u32,
        cb: impl for<'x> FnMut(&'x [u8], &'x [u8]) -> trc::Result<bool> + Sync + Send,
    ) -> trc::Result<()> {
        let tenant_key = |queue_id| {
            ValueKey::from(ValueClass::Queue(QueueClass::TenantMessage {
                tenant_id,
                queue_id,
            }))
        };
        let mut messages = Vec::new();
        self.store()
            .iterate(
                IterateParams::new(tenant_key(0), tenant_key(u64::MAX)).no_values(),
                |key, _| {
                    let key = ValueKey::from(ValueClass::Queue(QueueClass::Message(
                        QueueEvent::deserialize(key)?.queue_id,
                    )));
                    messages.push(IterateParams::new(key.clone(), key));
                    Ok(true)
                },
            )
            .await
            .caused_by(trc::location!())?;

        if messages.is_empty() {
            Ok(())
        } else {
            self.store()
                .iterate_many(messages, cb)
                .await
                .caused_by(trc::location!())
        }
    }
    // SPDX-SnippetEnd
}

impl RegistryQueryResponse<'_> {
    pub(crate) async fn queued_messages(mut self) -> trc::Result<QueryResponse> {
        let mut due_range = FilterRange::default();
        let mut queue_name = None;
        let mut filter_text = None;
        let mut filter_from = None;
        let mut filter_to = None;

        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let tenant_id = self.access_token.tenant_id();
        // SPDX-SnippetEnd
        #[cfg(not(feature = "enterprise"))]
        let tenant_id: Option<u32> = None;

        self.request
            .extract_filters(|property, op, value| match property {
                Property::Due => {
                    if let Some(due) = value.as_str().and_then(|s| UTCDateTime::from_str(s).ok()) {
                        due_range.narrow(op, due.timestamp() as u64) && !due_range.is_empty()
                    } else {
                        false
                    }
                }
                Property::QueueName => {
                    if let Some(value) = value.as_str().and_then(QueueName::new) {
                        queue_name = Some(value);
                        true
                    } else {
                        false
                    }
                }
                Property::ReturnPath => {
                    if let serde_json::Value::String(name) = value {
                        filter_from = Some(name);
                        true
                    } else {
                        false
                    }
                }
                Property::To => {
                    if let serde_json::Value::String(name) = value {
                        filter_to = Some(name);
                        true
                    } else {
                        false
                    }
                }
                Property::Text => {
                    if let serde_json::Value::String(name) = value {
                        filter_text = Some(name);
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            })?;

        if !self.request.is_sorted_only_by(Property::Due) {
            return Err(trc::JmapEvent::UnsupportedSort
                .into_err()
                .details("Only sorting by 'due' is supported for queued messages"));
        }

        let params = self
            .request
            .extract_parameters(self.server.core.jmap.query_max_results, None)?;

        let has_filters = filter_text.is_some() || filter_from.is_some() || filter_to.is_some();
        if has_filters {
            let mut results = Vec::with_capacity(8);
            let mut collect = |key: &[u8], value: &[u8]| {
                let message_ = <Archive<ArchiveBytes> as Deserialize>::deserialize(value)
                    .add_context(|ctx| ctx.ctx(trc::Key::Key, key))?;
                let message = message_
                    .unarchive::<queue::Message>()
                    .add_context(|ctx| ctx.ctx(trc::Key::Key, key))?;

                if let Some(due) = message.next_delivery_event(queue_name)
                    && due_range.contains(due)
                    && queue_name
                        .as_ref()
                        .is_none_or(|q| message.recipients.iter().any(|r| &r.queue == q))
                    && filter_text
                        .as_ref()
                        .map(|text| {
                            message.return_path.contains(text)
                                || message
                                    .recipients
                                    .iter()
                                    .any(|r| r.address().contains(text))
                        })
                        .unwrap_or_else(|| {
                            filter_from
                                .as_ref()
                                .is_none_or(|from| message.return_path.contains(from))
                                && filter_to.as_ref().is_none_or(|to| {
                                    message.recipients.iter().any(|r| r.address().contains(to))
                                })
                        })
                {
                    results.push((key.deserialize_be_u64(0)?, due));
                }

                Ok(true)
            };

            match tenant_id {
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                Some(tenant_id) => {
                    self.server
                        .iterate_tenant_messages(tenant_id, &mut collect)
                        .await?;
                }
                // SPDX-SnippetEnd
                _ => {
                    self.server
                        .store()
                        .iterate(
                            IterateParams::new(
                                ValueKey::from(ValueClass::Queue(QueueClass::Message(0))),
                                ValueKey::from(ValueClass::Queue(QueueClass::Message(u64::MAX))),
                            )
                            .ascending(),
                            &mut collect,
                        )
                        .await
                        .caused_by(trc::location!())?;
                }
            }

            if params.sort_ascending {
                results.sort_by_key(|(_, due)| *due);
            } else {
                results.sort_by_key(|(_, due)| u64::MAX - *due);
            }

            self.respond(results.into_iter().map(|(id, _)| id), None)
        } else {
            let mut response = QueryResponseBuilder::new_streaming(
                self.server.core.jmap.query_max_results,
                State::Initial,
                &self.request,
            );

            if let Some(anchor) = self.request.anchor {
                let anchor_id = anchor.id();
                if let Some(archive) = self.server.read_message_archive(anchor_id).await?
                    && let Ok(archived) = archive.unarchive::<Message>()
                    && let Some(anchor_due) = archived.next_event(queue_name)
                    && due_range.contains(anchor_due)
                {
                    if params.sort_ascending {
                        due_range.from = anchor_due;
                    } else {
                        due_range.to = anchor_due;
                    }
                }
            }

            let page = self
                .request
                .anchor
                .is_none()
                .then(|| response.page_limit())
                .flatten();
            let count_total = response.wants_total();
            let mut entries = Vec::new();
            match tenant_id {
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                Some(tenant_id) => {
                    self.server
                        .iterate_tenant_messages(tenant_id, |key, value| {
                            let message_ =
                                <Archive<ArchiveBytes> as Deserialize>::deserialize(value)
                                    .add_context(|ctx| ctx.ctx(trc::Key::Key, key))?;
                            let message = message_
                                .unarchive::<queue::Message>()
                                .add_context(|ctx| ctx.ctx(trc::Key::Key, key))?;
                            let queue_id = key.deserialize_be_u64(0)?;
                            let mut push = |queue_name| {
                                if let Some(due) = message.next_event(Some(queue_name))
                                    && due_range.contains(due)
                                {
                                    entries.push((due, queue_id));
                                }
                            };
                            if let Some(queue_name) = queue_name {
                                push(queue_name);
                            } else {
                                for queue_name in message
                                    .recipients
                                    .iter()
                                    .filter_map(|rcpt| QueueName::from_bytes(rcpt.queue.as_slice()))
                                    .collect::<QueueNames>()
                                    .iter()
                                {
                                    push(queue_name);
                                }
                            }
                            Ok(true)
                        })
                        .await?;
                }
                // SPDX-SnippetEnd
                _ => {
                    if let Some(queue_name) = queue_name {
                        let mut iterate = IterateParams::new(
                            queue_name.event_key(due_range.from, 0),
                            queue_name.event_key(due_range.to, u64::MAX),
                        )
                        .set_ascending(params.sort_ascending)
                        .no_values();
                        if let Some(page) = page
                            && !count_total
                        {
                            iterate = iterate.limit(page);
                        }

                        self.server
                            .store()
                            .iterate(iterate, |key, _| {
                                let event = QueueEvent::deserialize(key)?;
                                entries.push((event.due, event.queue_id));
                                Ok(count_total || page.is_none_or(|page| entries.len() < page))
                            })
                            .await
                            .caused_by(trc::location!())?;
                    } else {
                        let read_limit = match page {
                            Some(page) if !count_total => page.saturating_add(1),
                            _ => LISTING_READ_LIMIT,
                        };
                        let mut current = None;
                        let mut taken = 0;
                        walk_queues(
                            self.server.store(),
                            QueueWalk {
                                due_from: due_range.from,
                                due_to: due_range.to,
                                ascending: params.sort_ascending,
                                read_limit,
                            },
                            |event| {
                                if current != Some(event.queue_name) {
                                    current = Some(event.queue_name);
                                    taken = 0;
                                }
                                entries.push((event.due, event.queue_id));
                                taken += 1;
                                if count_total || page.is_none_or(|page| taken < page) {
                                    WalkStep::Continue
                                } else {
                                    WalkStep::NextQueue
                                }
                            },
                        )
                        .await?;
                    }
                }
            }

            if params.sort_ascending {
                entries.sort_unstable();
            } else {
                entries.sort_unstable_by(|a, b| b.cmp(a));
            }
            let mut seen_ids = AHashSet::with_capacity(entries.len());
            for (_, id) in entries {
                if seen_ids.insert(id) && !response.add_counted(id.into()) {
                    break;
                }
            }

            response.build()
        }
    }
}

impl QueueEventKey for QueueName {
    fn event_key(self, due: u64, queue_id: u64) -> ValueKey<ValueClass> {
        ValueKey::from(ValueClass::Queue(QueueClass::MessageEvent(QueueEvent {
            due,
            queue_id,
            queue_name: self.into_inner(),
        })))
    }
}
