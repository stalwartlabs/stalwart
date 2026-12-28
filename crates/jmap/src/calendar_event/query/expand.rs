/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{EventQuery, visibility::HiddenAttendees};
use calcard::icalendar::ArchivedICalendar;
use groupware::calendar::{
    CalendarEventContent,
    instance_filter::{AttendeeSearch, EventTextFilter, InstanceTextFilter},
};
use jmap_proto::{
    method::query::{Comparator, QueryRequest},
    object::calendar_event::{CalendarEvent, CalendarEventComparator},
};
use std::cmp::Ordering;
use store::{
    ValueKey,
    roaring::RoaringBitmap,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{OverlapRule, TimeRange, collection::Collection, field::CalendarEventField};

pub(super) trait ExpandableQuery {
    fn assert_is_expandable(&self) -> trc::Result<()>;
}

impl ExpandableQuery for QueryRequest<CalendarEvent> {
    fn assert_is_expandable(&self) -> trc::Result<()> {
        if self.has_filter_operators {
            return Err(trc::JmapEvent::InvalidArguments.into_err().details(
                "The filter must be a single FilterCondition when expanding recurrences",
            ));
        }

        match self
            .sort
            .iter()
            .flatten()
            .find_map(|comparator| match &comparator.property {
                CalendarEventComparator::_T(property) => Some(property),
                _ => None,
            }) {
            Some(unsupported) => Err(trc::JmapEvent::UnsupportedSort
                .into_err()
                .details(unsupported.clone())),
            None => Ok(()),
        }
    }
}

pub(super) struct EventExpansion<'x> {
    query: &'x EventQuery<'x>,
    time_range: TimeRange,
    text_filter: InstanceTextFilter,
}

impl<'x> EventExpansion<'x> {
    pub(super) fn new(
        query: &'x EventQuery<'x>,
        time_range: Option<TimeRange>,
        text_filter: InstanceTextFilter,
    ) -> trc::Result<Self> {
        let Some(time_range) =
            time_range.filter(|range| range.start != i64::MIN && range.end != i64::MAX)
        else {
            return Err(trc::JmapEvent::InvalidArguments.into_err().details(
                "Both 'after' and 'before' filters are required when expanding recurrences",
            ));
        };
        if time_range.end.saturating_sub(time_range.start)
            > query.server.core.groupware.max_expanded_query_duration as i64
        {
            return Err(trc::JmapEvent::ExpandDurationTooLarge.into_err().details(
                "The time span between 'after' and 'before' exceeds maxExpandedQueryDuration",
            ));
        }
        Ok(EventExpansion {
            query,
            time_range,
            text_filter,
        })
    }

    pub(super) async fn instances(
        &self,
        document_ids: RoaringBitmap,
        hidden_attendees: Option<&HiddenAttendees>,
    ) -> trc::Result<Vec<ExpandedResult<'x>>> {
        let query = self.query;
        let max_instances = query.server.core.groupware.max_ical_instances;
        let mut instances = Vec::with_capacity(document_ids.len() as usize);

        for document_id in document_ids {
            let Some(resource) = query.cache.item_by_id(document_id) else {
                continue;
            };
            let Some(archive) = query
                .server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                    query.account_id,
                    Collection::CalendarEvent,
                    document_id,
                    CalendarEventField::Content,
                ))
                .await?
            else {
                continue;
            };
            let data = &archive
                .unarchive::<CalendarEventContent>()
                .caused_by(trc::location!())?
                .unfiltered();
            let event = &data.event;
            let mut scheduling_components = event
                .components
                .iter()
                .filter(|component| component.component_type.is_scheduling_object());
            let is_recurring = match (scheduling_components.next(), scheduling_components.next()) {
                (Some(component), None) => component.is_recurrent(),
                _ => true,
            };
            let mut component_filter = (!self.text_filter.is_empty()).then(|| ComponentFilter {
                event,
                filter: self.text_filter.for_event(
                    event,
                    query.default_language,
                    hidden_attendees.map_or(AttendeeSearch::All, |hidden| {
                        hidden.search_in(document_id, event)
                    }),
                ),
                matches: Vec::new(),
            });
            let created = resource.created_at().unwrap_or_default();
            let updated = resource.modified_at().unwrap_or_default();
            let uid = resource.uid().unwrap_or_default();

            for expansion in data
                .expand(query.default_tz, self.time_range, OverlapRule::Jmap)
                .unwrap_or_default()
            {
                let prefix = match (is_recurring, expansion.recurrence_key()) {
                    (false, _) => 0,
                    (true, Some(recurrence_key)) => recurrence_key.prefix(),
                    (true, None) => continue,
                };
                if component_filter
                    .as_mut()
                    .is_some_and(|filter| !filter.matches(expansion.comp_id))
                {
                    continue;
                }
                if instances.len() >= max_instances {
                    return Err(trc::JmapEvent::CannotCalculateOccurrences
                        .into_err()
                        .details("The number of expanded recurrences exceeds the server limit"));
                }
                instances.push(ExpandedResult {
                    prefix,
                    document_id,
                    start: expansion.start,
                    created,
                    updated,
                    uid,
                });
            }
        }

        Ok(instances)
    }
}

struct ComponentFilter<'x> {
    event: &'x ArchivedICalendar,
    filter: EventTextFilter<'x>,
    matches: Vec<(u32, bool)>,
}

impl ComponentFilter<'_> {
    fn matches(&mut self, component_id: u32) -> bool {
        if let Some((_, is_match)) = self.matches.iter().find(|(id, _)| *id == component_id) {
            return *is_match;
        }
        let is_match = self
            .event
            .components
            .get(component_id as usize)
            .is_some_and(|component| self.filter.matches(component));
        self.matches.push((component_id, is_match));
        is_match
    }
}

#[derive(Debug)]
pub(super) struct ExpandedResult<'x> {
    pub(super) prefix: u32,
    pub(super) document_id: u32,
    start: i64,
    created: i64,
    updated: i64,
    uid: &'x str,
}

impl ExpandedResult<'_> {
    pub(super) fn cmp_with(
        &self,
        other: &Self,
        comparators: &[Comparator<CalendarEventComparator>],
    ) -> Ordering {
        comparators
            .iter()
            .map(|comparator| {
                let ordering = self.cmp_by(other, &comparator.property);
                if comparator.is_ascending {
                    ordering
                } else {
                    ordering.reverse()
                }
            })
            .find(|ordering| ordering.is_ne())
            .unwrap_or(Ordering::Equal)
    }

    fn cmp_by(&self, other: &Self, comparator: &CalendarEventComparator) -> Ordering {
        match comparator {
            CalendarEventComparator::Id => {
                (self.prefix, self.document_id).cmp(&(other.prefix, other.document_id))
            }
            CalendarEventComparator::Start => self.start.cmp(&other.start),
            CalendarEventComparator::Uid => self.uid.cmp(other.uid),
            CalendarEventComparator::Created => self.created.cmp(&other.created),
            CalendarEventComparator::Updated => self.updated.cmp(&other.updated),
            CalendarEventComparator::_T(_) => Ordering::Equal,
        }
    }
}
