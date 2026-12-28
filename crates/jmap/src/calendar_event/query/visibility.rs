/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::EventQuery;
use crate::api::metadata::ResourceScope;
use calcard::icalendar::ArchivedICalendar;
use common::{GroupwareResources, storage::batch::MAX_BATCH_DOCUMENTS};
use groupware::calendar::{
    CalendarEventContent, EVENT_HIDE_ATTENDEES, EVENT_PRIVATE, EVENT_SECRET,
    identity::{CalendarAddresses, ParticipantIdentityAddresses},
    instance_filter::{AttendeeSearch, InstanceTextFilter},
};
use jmap_proto::{method::query::Filter, object::calendar_event::CalendarEventFilter};
use store::{
    roaring::RoaringBitmap,
    search::{CalendarSearchField, SearchFilter, SearchQuery},
    write::SearchIndex,
};
use trc::AddContext;
use types::{acl::Acl, collection::Collection, field::CalendarEventField};

pub(super) struct EventScope {
    pub(super) mask: RoaringBitmap,
    pub(super) text: TextVisibility,
    pub(super) hidden_attendees: Option<HiddenAttendees>,
    hidden_metadata: Option<RoaringBitmap>,
    is_shared: bool,
}

impl EventScope {
    pub(super) async fn new(
        query: &EventQuery<'_>,
        filter: &[Filter<CalendarEventFilter>],
        searches_metadata: bool,
    ) -> trc::Result<Self> {
        let EventQuery {
            access_token,
            cache,
            account_id,
            ..
        } = *query;
        let is_member = access_token.is_member(account_id);
        let is_shared = access_token.is_shared(account_id);
        let hides = |searches: fn(&CalendarEventFilter) -> bool| {
            !is_member
                && filter
                    .iter()
                    .any(|cond| matches!(cond, Filter::Property(cond) if searches(cond)))
        };
        let hides_text = hides(CalendarEventFilter::searches_text);
        let [secret_ids, private_ids, hidden_attendee_ids] = if is_shared || hides_text {
            cache.event_ids_with_flag_masks([
                EVENT_SECRET,
                EVENT_PRIVATE | EVENT_SECRET,
                EVENT_HIDE_ATTENDEES,
            ])
        } else {
            std::array::from_fn(|_| RoaringBitmap::new())
        };
        let mask = if is_shared {
            cache.shared_items(access_token, [Acl::ReadItems], true) - secret_ids
        } else {
            cache.document_ids(false).collect()
        };
        let hidden_attendees = if hides(CalendarEventFilter::searches_attendees) {
            HiddenAttendees::load(query, &hidden_attendee_ids).await?
        } else {
            None
        };
        let text = if hides_text {
            TextVisibility::new(
                cache,
                &private_ids,
                hidden_attendees
                    .as_ref()
                    .filter(|_| !query.expand_recurrences)
                    .map(|hidden| &hidden.filtered),
            )
        } else {
            TextVisibility::default()
        };

        Ok(EventScope {
            mask,
            text,
            hidden_attendees,
            hidden_metadata: (is_shared && searches_metadata).then_some(private_ids),
            is_shared,
        })
    }

    pub(super) fn flagged_documents(&self, cache: &GroupwareResources) -> RoaringBitmap {
        self.visible_metadata(
            ResourceScope::Items.flagged_documents(cache, self.is_shared.then_some(&self.mask)),
        )
    }

    pub(super) fn visible_metadata(&self, mut matches: RoaringBitmap) -> RoaringBitmap {
        if let Some(hidden) = &self.hidden_metadata {
            matches -= hidden;
        }
        matches
    }
}

#[derive(Debug, Default)]
pub(super) struct TextVisibility {
    public_ids: Option<RoaringBitmap>,
    attendee_ids: Option<RoaringBitmap>,
}

impl TextVisibility {
    fn new(
        cache: &GroupwareResources,
        private_ids: &RoaringBitmap,
        hidden_attendee_ids: Option<&RoaringBitmap>,
    ) -> Self {
        let private_ids = Some(private_ids).filter(|ids| !ids.is_empty());
        if private_ids.is_none() && hidden_attendee_ids.is_none() {
            return TextVisibility::default();
        }
        let all_ids = cache.document_ids(false).collect::<RoaringBitmap>();

        TextVisibility {
            public_ids: private_ids.map(|hidden_ids| &all_ids - hidden_ids),
            attendee_ids: hidden_attendee_ids.map(|hidden_ids| &all_ids - hidden_ids),
        }
    }

    pub(super) fn push(&self, filters: &mut Vec<SearchFilter>, filter: SearchFilter) {
        match &self.public_ids {
            Some(public_ids) => {
                filters.push(SearchFilter::And);
                filters.push(filter);
                filters.push(SearchFilter::is_in_set(public_ids.clone()));
                filters.push(SearchFilter::End);
            }
            None => filters.push(filter),
        }
    }

    pub(super) fn push_any_field(
        &self,
        filters: &mut Vec<SearchFilter>,
        filter: SearchFilter,
        fields: &[CalendarSearchField],
        visible_attendees: Option<RoaringBitmap>,
    ) {
        let SearchFilter::Text {
            op,
            value,
            language,
            ..
        } = filter
        else {
            return;
        };
        if self.public_ids.is_some() {
            filters.push(SearchFilter::And);
        }
        filters.push(SearchFilter::Or);
        for field in fields
            .iter()
            .filter(|field| **field != CalendarSearchField::Attendee)
        {
            filters.push(SearchFilter::Text {
                field: (*field).into(),
                op,
                value: value.clone(),
                language,
            });
        }
        let attendee = SearchFilter::Text {
            field: CalendarSearchField::Attendee.into(),
            op,
            value,
            language,
        };
        match &self.attendee_ids {
            Some(attendee_ids) => {
                filters.push(SearchFilter::And);
                filters.push(attendee);
                filters.push(SearchFilter::is_in_set(attendee_ids.clone()));
                filters.push(SearchFilter::End);
            }
            None => filters.push(attendee),
        }
        if let Some(visible_attendees) = visible_attendees.filter(|ids| !ids.is_empty()) {
            filters.push(SearchFilter::is_in_set(visible_attendees));
        }
        filters.push(SearchFilter::End);
        if let Some(public_ids) = &self.public_ids {
            filters.push(SearchFilter::is_in_set(public_ids.clone()));
            filters.push(SearchFilter::End);
        }
    }
}

pub(super) struct HiddenAttendees {
    filtered: RoaringBitmap,
    writable: RoaringBitmap,
    identities: CalendarAddresses,
}

impl HiddenAttendees {
    async fn load(query: &EventQuery<'_>, hidden_ids: &RoaringBitmap) -> trc::Result<Option<Self>> {
        if hidden_ids.is_empty() {
            return Ok(None);
        }
        let EventQuery {
            server,
            access_token,
            cache,
            ..
        } = *query;
        let write_all = cache.shared_containers(access_token, [Acl::ModifyItems], true);
        let write_own =
            cache.shared_containers(access_token, [Acl::ModifyItems, Acl::ModifyItemsOwn], true);
        let mut filtered = RoaringBitmap::new();
        let mut writable = RoaringBitmap::new();
        for document_id in hidden_ids {
            let Some(resource) = cache.item_by_id(document_id) else {
                continue;
            };
            let calendar_ids = resource.child_names();
            if !calendar_ids
                .iter()
                .all(|name| write_all.contains(name.parent_id))
            {
                filtered.insert(document_id);
                if calendar_ids
                    .iter()
                    .all(|name| write_own.contains(name.parent_id))
                {
                    writable.insert(document_id);
                }
            }
        }
        if filtered.is_empty() {
            return Ok(None);
        }

        Ok(Some(HiddenAttendees {
            filtered,
            writable,
            identities: server
                .account_identity_addresses(access_token.account_id())
                .await
                .caused_by(trc::location!())?,
        }))
    }

    pub(super) fn search_in(
        &self,
        document_id: u32,
        event: &ArchivedICalendar,
    ) -> AttendeeSearch<'_> {
        if self.filtered.contains(document_id)
            && !(self.writable.contains(document_id)
                && self
                    .identities
                    .archived_event_ownership(event)
                    .may_write_own())
        {
            AttendeeSearch::VisibleTo(&self.identities)
        } else {
            AttendeeSearch::All
        }
    }

    pub(super) async fn visible_matches(
        &self,
        query: &EventQuery<'_>,
        mask: &RoaringBitmap,
        filter: &SearchFilter,
    ) -> trc::Result<RoaringBitmap> {
        let EventQuery {
            server, account_id, ..
        } = *query;
        let mut candidates = &self.filtered & mask;
        let SearchFilter::Text {
            op,
            value,
            language,
            ..
        } = filter
        else {
            return Ok(RoaringBitmap::new());
        };
        if candidates.is_empty() {
            return Ok(candidates);
        }
        let attendee = SearchFilter::Text {
            field: CalendarSearchField::Attendee.into(),
            op: *op,
            value: value.clone(),
            language: *language,
        };
        let mut text_filter = InstanceTextFilter::default();
        text_filter.add(&[CalendarSearchField::Attendee], &attendee);
        candidates = server
            .search_store()
            .filter_account(
                SearchQuery::new(SearchIndex::Calendar)
                    .with_filters(vec![attendee])
                    .with_account_id(account_id)
                    .with_mask(candidates),
            )
            .await?;

        let mut matches = RoaringBitmap::new();
        let mut chunk = Vec::new();
        let mut candidates = candidates.iter();
        loop {
            chunk.clear();
            chunk.extend(candidates.by_ref().take(MAX_BATCH_DOCUMENTS));
            if chunk.is_empty() {
                break;
            }
            server
                .archives(
                    account_id,
                    Collection::CalendarEvent,
                    CalendarEventField::Content.into(),
                    &chunk,
                    |document_id, archive| {
                        let event = &archive
                            .unarchive::<CalendarEventContent>()
                            .caused_by(trc::location!())?
                            .unfiltered()
                            .event;
                        let is_match = match self.search_in(document_id, event) {
                            AttendeeSearch::All => true,
                            attendees => {
                                let filter =
                                    text_filter.for_event(event, query.default_language, attendees);
                                event
                                    .components
                                    .iter()
                                    .filter(|component| {
                                        component.component_type.is_scheduling_object()
                                    })
                                    .any(|component| filter.matches(component))
                            }
                        };
                        if is_match {
                            matches.insert(document_id);
                        }
                        Ok(true)
                    },
                )
                .await?;
        }
        Ok(matches)
    }
}
