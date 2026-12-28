/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{EventQuery, visibility::EventScope};
use calcard::{common::timezone::Tz, jscalendar::JSCalendarDateTime};
use groupware::calendar::{
    CalendarEventContent, expand::MAX_UTC_OFFSET, instance_filter::InstanceTextFilter,
};
use jmap_proto::{
    method::query::Filter, object::calendar_event::CalendarEventFilter, request::MaybeInvalid,
};
use nlp::language::Language;
use std::vec::IntoIter;
use store::{
    ValueKey,
    roaring::RoaringBitmap,
    search::{CalendarSearchField, SearchFilter},
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{OverlapRule, TimeRange, collection::Collection, field::CalendarEventField};

const TEXT_FIELDS: &[CalendarSearchField] = &[
    CalendarSearchField::Title,
    CalendarSearchField::Description,
    CalendarSearchField::Location,
    CalendarSearchField::Owner,
    CalendarSearchField::Attendee,
];

const PARTICIPANT_FIELDS: &[CalendarSearchField] =
    &[CalendarSearchField::Owner, CalendarSearchField::Attendee];

pub(super) struct EventFilters<'x> {
    query: &'x EventQuery<'x>,
    scope: &'x EventScope,
    metadata_matches: IntoIter<RoaringBitmap>,
    pub(super) conditions: Vec<SearchFilter>,
    pub(super) instance_text: InstanceTextFilter,
    pub(super) time_range: Option<TimeRange>,
}

impl<'x> EventFilters<'x> {
    pub(super) fn new(
        query: &'x EventQuery<'x>,
        scope: &'x EventScope,
        metadata_matches: Vec<RoaringBitmap>,
        capacity: usize,
    ) -> Self {
        EventFilters {
            query,
            scope,
            metadata_matches: metadata_matches.into_iter(),
            conditions: Vec::with_capacity(capacity),
            instance_text: InstanceTextFilter::default(),
            time_range: None,
        }
    }

    pub(super) async fn push(&mut self, filter: Filter<CalendarEventFilter>) -> trc::Result<()> {
        match filter {
            Filter::Property(condition) => return self.push_condition(condition).await,
            Filter::And => self.conditions.push(SearchFilter::And),
            Filter::Or => self.conditions.push(SearchFilter::Or),
            Filter::Not => self.conditions.push(SearchFilter::Not),
            Filter::Close => self.conditions.push(SearchFilter::End),
        }
        Ok(())
    }

    async fn push_condition(&mut self, condition: CalendarEventFilter) -> trc::Result<()> {
        let EventQuery {
            cache,
            default_tz,
            default_language,
            ..
        } = *self.query;
        match condition {
            CalendarEventFilter::InCalendar(MaybeInvalid::Value(id)) => {
                self.push_ids(RoaringBitmap::from_iter(
                    cache.children_ids(id.document_id()),
                ));
            }
            CalendarEventFilter::Uid(uid) => self.push_ids(cache.uid_matches(&uid)),
            CalendarEventFilter::Text(text) => {
                self.push_any_field(
                    TEXT_FIELDS,
                    SearchFilter::has_text_detect(
                        CalendarSearchField::Title,
                        text,
                        default_language,
                    ),
                )
                .await?;
            }
            CalendarEventFilter::Participant(participant) => {
                self.push_any_field(
                    PARTICIPANT_FIELDS,
                    SearchFilter::has_text(CalendarSearchField::Owner, participant, Language::None),
                )
                .await?;
            }
            CalendarEventFilter::Title(title) => self.push_field(
                &[CalendarSearchField::Title],
                SearchFilter::has_text_detect(CalendarSearchField::Title, title, default_language),
            ),
            CalendarEventFilter::Description(description) => self.push_field(
                &[CalendarSearchField::Description],
                SearchFilter::has_text_detect(
                    CalendarSearchField::Description,
                    description,
                    default_language,
                ),
            ),
            CalendarEventFilter::Location(location) => self.push_field(
                &[CalendarSearchField::Location],
                SearchFilter::has_text_detect(
                    CalendarSearchField::Location,
                    location,
                    default_language,
                ),
            ),
            CalendarEventFilter::Owner(owner) => self.push_field(
                &[CalendarSearchField::Owner],
                SearchFilter::has_text(CalendarSearchField::Owner, owner, Language::None),
            ),
            CalendarEventFilter::After(after) => {
                if let Some(after) = after.timestamp_in(default_tz) {
                    self.time_range.get_or_insert_default().start = after;
                    let event_ids = TimeBound::After(after).event_ids(self.query).await?;
                    self.push_ids(event_ids);
                }
            }
            CalendarEventFilter::Before(before) => {
                if let Some(before) = before.timestamp_in(default_tz) {
                    self.time_range.get_or_insert_default().end = before;
                    let event_ids = TimeBound::Before(before).event_ids(self.query).await?;
                    self.push_ids(event_ids);
                }
            }
            CalendarEventFilter::Metadata(_) => {
                let matches = self.metadata_matches.next().unwrap_or_default();
                self.push_ids(self.scope.visible_metadata(matches));
            }
            unsupported => {
                return Err(trc::JmapEvent::UnsupportedFilter
                    .into_err()
                    .details(unsupported.into_string()));
            }
        }
        Ok(())
    }

    fn push_ids(&mut self, document_ids: RoaringBitmap) {
        self.conditions.push(SearchFilter::is_in_set(document_ids));
    }

    fn push_field(&mut self, field: &'static [CalendarSearchField; 1], filter: SearchFilter) {
        if self.query.expand_recurrences {
            self.instance_text.add(field, &filter);
        }
        self.scope.text.push(&mut self.conditions, filter);
    }

    async fn push_any_field(
        &mut self,
        fields: &'static [CalendarSearchField],
        filter: SearchFilter,
    ) -> trc::Result<()> {
        let visible_attendees = if self.query.expand_recurrences {
            self.instance_text.add(fields, &filter);
            None
        } else if let Some(hidden) = &self.scope.hidden_attendees {
            Some(
                hidden
                    .visible_matches(self.query, &self.scope.mask, &filter)
                    .await?,
            )
        } else {
            None
        };
        self.scope
            .text
            .push_any_field(&mut self.conditions, filter, fields, visible_attendees);
        Ok(())
    }
}

trait LocalTimestamp {
    fn timestamp_in(&self, tz: Tz) -> Option<i64>;
}

impl LocalTimestamp for JSCalendarDateTime {
    fn timestamp_in(&self, tz: Tz) -> Option<i64> {
        tz.from_local(self.to_naive_date_time()?)
            .map(|dt| dt.timestamp())
    }
}

#[derive(Debug, Clone, Copy)]
enum TimeBound {
    After(i64),
    Before(i64),
}

impl TimeBound {
    fn matches(self, (start, end): (i64, i64), margin: i64) -> bool {
        match self {
            TimeBound::After(after) => after.saturating_sub(margin) < end,
            TimeBound::Before(before) => before.saturating_add(margin) > start,
        }
    }

    fn time_range(self) -> TimeRange {
        match self {
            TimeBound::After(after) => TimeRange::new(after, i64::MAX),
            TimeBound::Before(before) => TimeRange::new(i64::MIN, before),
        }
    }

    async fn event_ids(self, query: &EventQuery<'_>) -> trc::Result<RoaringBitmap> {
        let margin = if query.default_tz.is_utc() {
            0
        } else {
            MAX_UTC_OFFSET
        };
        let mut event_ids = RoaringBitmap::new();

        for resource in query.cache.resources.iter_run(false) {
            let Some(range) = resource.event_time_range() else {
                continue;
            };
            let document_id = resource.document_id();
            if self.matches(range, -margin)
                || (self.matches(range, margin)
                    && (query.expand_recurrences
                        || self.contains_instance(query, document_id).await?))
            {
                event_ids.insert(document_id);
            }
        }

        Ok(event_ids)
    }

    async fn contains_instance(
        self,
        query: &EventQuery<'_>,
        document_id: u32,
    ) -> trc::Result<bool> {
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
            return Ok(false);
        };

        Ok(archive
            .unarchive::<CalendarEventContent>()
            .caused_by(trc::location!())?
            .unfiltered()
            .expand(query.default_tz, self.time_range(), OverlapRule::Jmap)
            .is_some_and(|instances| !instances.is_empty()))
    }
}
