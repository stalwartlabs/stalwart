/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::query::QueryResponseBuilder,
    registry::{
        mapping::{RegistryQueryResponse, task::TaskStore},
        query::{FilterRange, RegistryQueryFilters, RegistryQueryParameters},
    },
};
use jmap_proto::{method::query::QueryResponse, types::state::State};
use registry::{
    schema::{
        enums::{TaskStatusType, TaskType},
        prelude::Property,
    },
    types::{EnumImpl, datetime::UTCDateTime},
};
use std::{cmp::Ordering, str::FromStr};
use store::{
    IterateParams, ValueKey,
    ahash::AHashSet,
    write::{TaskDue, TaskId, TaskQueueClass, ValueClass},
};
use trc::AddContext;

impl RegistryQueryResponse<'_> {
    pub(crate) async fn tasks(mut self) -> trc::Result<QueryResponse> {
        let mut due_range = FilterRange::default();
        let mut typ = None;
        let mut status_marker = None;

        self.request
            .extract_filters(|property, op, value| match property {
                Property::Due => {
                    if let Some(due) = value.as_str().and_then(|s| UTCDateTime::from_str(s).ok()) {
                        due_range.narrow(op, due.timestamp() as u64) && !due_range.is_empty()
                    } else {
                        false
                    }
                }
                Property::Status => {
                    if let Some(typ) = value.as_str().and_then(TaskStatusType::parse) {
                        let marker = match typ {
                            TaskStatusType::Failed => {
                                due_range.from = u64::MAX;
                                due_range.to = u64::MAX;
                                return true;
                            }
                            TaskStatusType::Pending => None,
                            TaskStatusType::Retry => Some(TaskQueueClass::DUE_RETRY),
                            TaskStatusType::Stalled => Some(TaskQueueClass::DUE_STALLED),
                        };
                        due_range.to = due_range.to.min(u64::MAX - 1);
                        status_marker = Some(marker);
                        !due_range.is_empty()
                    } else {
                        false
                    }
                }
                Property::Type => {
                    if let Some(typ_) = value.as_str().and_then(TaskType::parse) {
                        typ = Some(typ_);
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            })?;

        let anchor_id = self.request.anchor.map(|anchor| anchor.id());
        if !self.request.is_sorted_only_by(Property::Due) {
            return Err(trc::JmapEvent::UnsupportedSort
                .into_err()
                .details("Only sorting by 'due' is supported for tasks"));
        }

        let params = self
            .request
            .extract_parameters(self.server.core.jmap.query_max_results, None)?;

        let mut from_id = 0u64;
        let mut to_id = u64::MAX;
        if let Some(anchor_id) = anchor_id
            && let Some(anchor_task) = self.server.assigned_task(anchor_id).await?
        {
            let anchor_due = anchor_task.due_timestamp();
            if due_range.contains(anchor_due) {
                if params.sort_ascending {
                    due_range.from = anchor_due;
                    from_id = anchor_id;
                } else {
                    due_range.to = anchor_due;
                    to_id = anchor_id;
                }
            }
        }

        let mut response = QueryResponseBuilder::new_streaming(
            self.server.core.jmap.query_max_results,
            State::Initial,
            &self.request,
        );

        let page = response.page_limit();
        let count_total = response.wants_total();
        let (first_type, type_count) = match typ {
            Some(typ) => (typ.to_id(), 1),
            None => (0, TaskType::COUNT as u16),
        };
        let mut total = 0;
        let mut entries = Vec::new();
        let mut seen = AHashSet::new();
        for typ in (first_type..first_type + type_count).filter_map(TaskType::from_id) {
            let from_key = ValueKey::from(ValueClass::TaskQueue(TaskQueueClass::Due {
                id: TaskId::Assigned(from_id),
                typ,
                due: due_range.from,
            }));
            let to_key = ValueKey::from(ValueClass::TaskQueue(TaskQueueClass::Due {
                id: TaskId::Assigned(to_id),
                typ,
                due: due_range.to,
            }));
            let mut iterate =
                IterateParams::new(from_key, to_key).set_ascending(params.sort_ascending);
            if status_marker.is_none() {
                iterate = iterate.no_values();
                if let Some(page) = page
                    && !count_total
                {
                    iterate = iterate.limit(page);
                }
            }

            let mut taken = 0;
            self.server
                .store()
                .iterate(iterate, |key, value| {
                    if status_marker
                        .is_some_and(|marker| marker != TaskQueueClass::due_marker_of(value))
                    {
                        return Ok(true);
                    }
                    let TaskDue { due, id, .. } = TaskDue::deserialize(key)?;
                    if !seen.insert(id) {
                        return Ok(true);
                    }
                    total += 1;
                    if page.is_none_or(|page| taken < page) {
                        entries.push((due, id));
                        taken += 1;
                    }
                    Ok(count_total || page.is_none_or(|page| taken < page))
                })
                .await
                .caused_by(trc::location!())?;

            if let Some(page) = page
                && entries.len() > page
            {
                entries.select_nth_unstable_by(page, |a, b| params.due_order(a, b));
                entries.truncate(page);
            }
        }

        entries.sort_unstable_by(|a, b| params.due_order(a, b));
        for (_, id) in entries {
            if !response.add_id(id.into()) {
                break;
            }
        }

        response.response.total = count_total.then_some(total);
        response.build()
    }
}

trait DueOrder {
    fn due_order(&self, a: &(u64, u64), b: &(u64, u64)) -> Ordering;
}

impl DueOrder for RegistryQueryParameters {
    fn due_order(&self, a: &(u64, u64), b: &(u64, u64)) -> Ordering {
        if self.sort_ascending {
            a.cmp(b)
        } else {
            b.cmp(a)
        }
    }
}
