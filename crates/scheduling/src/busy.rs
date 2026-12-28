/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::schedule::merge_intervals;
use calcard::icalendar::{ICalendarComponentType, ICalendarProperty};
use common::{Server, auth::BuildAccessToken};
use groupware::{
    cache::GroupwareCache,
    calendar::{
        CalendarEventContent,
        availability::{
            AvailabilityCalendars, BusyLevel, ComponentBusy, DefaultFreeBusy, RelevantCalendar,
        },
        expand::MAX_UTC_OFFSET,
        identity::ParticipantIdentityAddresses,
    },
};
use store::{InMemoryStore, roaring::RoaringBitmap};
use trc::AddContext;
use types::{
    OverlapRule, TimeRange,
    collection::{Collection, SyncCollection},
    field::CalendarEventField,
};
use utils::text::contains_ignore_case;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Cached,
    Current,
}

pub struct BusyFilter<'x> {
    pub start: i64,
    pub end: i64,
    pub exclude_uids: &'x [&'x str],
    pub book_over: &'x [String],
    pub session_prefix: Option<&'x str>,
    pub freshness: Freshness,
}

pub struct BusyInterval {
    pub start: i64,
    pub end: i64,
    pub tentative: bool,
    pub session: bool,
}

impl BusyFilter<'_> {
    pub async fn account_busy(
        &self,
        server: &Server,
        account_id: u32,
        out: &mut Vec<(i64, i64)>,
        sessions: &mut Vec<i64>,
    ) -> trc::Result<()> {
        let begin = out.len();
        self.collect(server, account_id, |interval| {
            if interval.session {
                sessions.push(interval.start);
            } else {
                out.push((interval.start, interval.end));
            }
        })
        .await?;
        merge_intervals(out, begin);
        Ok(())
    }

    pub async fn collect(
        &self,
        server: &Server,
        account_id: u32,
        mut sink: impl FnMut(BusyInterval) + Send + Sync,
    ) -> trc::Result<()> {
        if self.start >= self.end {
            return Ok(());
        }
        let principal = server
            .access_token(account_id)
            .await
            .caused_by(trc::location!())?
            .build();
        let min_change_id = match (self.freshness, server.in_memory_store()) {
            (Freshness::Cached, _) | (Freshness::Current, InMemoryStore::Local(_)) => 0,
            (Freshness::Current, _) => u64::MAX,
        };
        let window = TimeRange::new(self.start, self.end);
        let candidates = TimeRange::new(
            self.start.saturating_sub(MAX_UTC_OFFSET),
            self.end.saturating_add(MAX_UTC_OFFSET),
        );
        let max_instances = server.core.groupware.max_ical_instances;
        let mut relevant: Vec<(u32, RelevantCalendar)> = Vec::new();
        let mut document_ids = RoaringBitmap::new();
        let mut instances = 0usize;
        let mut components = Vec::new();
        let mut addresses = None;

        for calendar_account_id in principal.all_ids_by_collection(Collection::Calendar) {
            let resources = server
                .fetch_groupware_resources_at(
                    account_id,
                    calendar_account_id,
                    SyncCollection::Calendar,
                    min_change_id,
                )
                .await
                .caused_by(trc::location!())?;
            let default = if principal.is_member(calendar_account_id) {
                DefaultFreeBusy::resolve(server, &principal, calendar_account_id).await?
            } else {
                DefaultFreeBusy::Denied
            };
            let Some(mut calendars) = AvailabilityCalendars::new(
                &resources,
                calendar_account_id,
                &principal,
                &principal,
                default,
            ) else {
                continue;
            };
            let role = calendars.role();

            relevant.clear();
            document_ids.clear();
            for resource in resources.resources.iter() {
                let Some((start, end)) = resource.event_time_range() else {
                    continue;
                };
                if !candidates.overlaps(start, end) {
                    continue;
                }
                if let Some(calendar) = calendars.relevant_calendar(resource.child_names()) {
                    relevant.push((resource.document_id(), calendar));
                    document_ids.insert(resource.document_id());
                }
            }
            if document_ids.is_empty() {
                continue;
            }
            relevant.sort_unstable_by_key(|(document_id, _)| *document_id);
            let identities = match addresses.take() {
                Some(identities) => identities,
                None => server
                    .account_identity_addresses(account_id)
                    .await
                    .caused_by(trc::location!())?,
            };

            server
                .archives(
                    calendar_account_id,
                    Collection::CalendarEvent,
                    CalendarEventField::Content.field(),
                    &document_ids,
                    |document_id, archive| {
                        let Ok(index) = relevant.binary_search_by_key(&document_id, |(id, _)| *id)
                        else {
                            return Ok(true);
                        };
                        let Some((_, calendar)) = relevant.get(index) else {
                            return Ok(true);
                        };
                        let content = archive
                            .unarchive::<CalendarEventContent>()
                            .caused_by(trc::location!())?;
                        let event = &content.unfiltered().event;
                        if !self.exclude_uids.is_empty()
                            && event.uids().any(|uid| self.exclude_uids.contains(&uid))
                        {
                            return Ok(true);
                        }
                        let session = self
                            .session_prefix
                            .is_some_and(|prefix| event.uids().any(|uid| uid.starts_with(prefix)));
                        components.clear();
                        components.extend(event.components.iter().map(|component| {
                            if !self.book_over.is_empty()
                                && component.component_type == ICalendarComponentType::VEvent
                                && component
                                    .property(&ICalendarProperty::Summary)
                                    .and_then(|entry| entry.values.first())
                                    .and_then(|value| value.as_text())
                                    .is_some_and(|summary| self.is_book_over(summary))
                            {
                                return None;
                            }
                            ComponentBusy::parse(component, &identities, role)
                                .filter(|busy| calendar.includes(busy))
                        }));
                        if components.iter().all(Option::is_none) {
                            return Ok(true);
                        }
                        for expansion in content
                            .unfiltered()
                            .expand(calendar.tz, window, OverlapRule::Jmap)
                            .unwrap_or_default()
                        {
                            let Some(Some(busy)) = components.get(expansion.comp_id as usize)
                            else {
                                continue;
                            };
                            if expansion.end <= expansion.start {
                                continue;
                            }
                            instances += 1;
                            if instances > max_instances {
                                return Ok(false);
                            }
                            sink(BusyInterval {
                                start: expansion.start,
                                end: expansion.end,
                                tentative: matches!(busy.busy_level(), BusyLevel::Tentative),
                                session,
                            });
                        }
                        Ok(true)
                    },
                )
                .await
                .caused_by(trc::location!())?;
            addresses = Some(identities);
            if instances > max_instances {
                break;
            }
        }
        Ok(())
    }

    fn is_book_over(&self, summary: &str) -> bool {
        self.book_over
            .iter()
            .any(|pattern| !pattern.is_empty() && contains_ignore_case(summary, pattern))
    }
}
