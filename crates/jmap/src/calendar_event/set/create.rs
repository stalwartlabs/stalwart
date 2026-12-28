/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    CreatedEvent, EVENT_METADATA_FLAGS, EventFailure, EventSet,
    patch::{EventPatch, EventWrite},
};
use crate::{
    RandomUuid,
    api::metadata::{MetadataAccess, MetadataPatches, NewMetadata, PreparedMetadata},
    blob::embedded::EmbeddedExport,
    calendar_event::{
        EventValue, JSCalendarEntries,
        error::{EventRejection, WriteFailure},
        server_set::{
            BlobProperties, ImportedValues, PENDING_DOCUMENT_ID, ServerSetValues, TrackedValues,
        },
        uid::UidRelease,
        validate::{ParticipantsLimit, SupportedDates},
    },
};
use calcard::{
    icalendar::{ICalendar, object::ObjectKind},
    jscalendar::{JSCALENDAR_VERSION, JSCalendar, JSCalendarProperty},
};
use common::PROD_ID;
use groupware::{
    SizeWriter,
    calendar::{
        CalendarEvent, CalendarEventContent, EVENT_DRAFT, EVENT_HIDE_ATTENDEES,
        EVENT_INVITE_OTHERS, EVENT_INVITE_SELF,
        alarm::alerts::ICalendarDefaultAlerts,
        event::{
            scheduling::GuestView,
            stage::{EventSizeState, PlannedCreate},
            writer::ItipMode,
        },
        identity::ICalendarOrigin,
        index::ICalendarObjectUid,
        privacy::ICalendarPrivacy,
        user::{ICalendarUserData, UserDataView},
    },
    scheduling::itip::{ICalendarItip, OrganizedGuests},
    write::WriteContext,
};
use jmap_tools::{Key, Value};
use std::mem;
use store::write::{Slot, now};
use types::{blob::BlobId, collection::Collection, id::Id};

pub(in crate::calendar_event) enum EventSource<'x> {
    Create,
    Copy(CopiedEvent<'x>),
}

pub(in crate::calendar_event) struct CopiedEvent<'x> {
    pub event: JSCalendar<'x, Id, BlobId>,
    pub flags: u16,
    pub use_default_alerts: bool,
}

struct ClientValues {
    tracked: TrackedValues,
    blob_properties: BlobProperties,
    omits_version: bool,
    omits_prod_id: bool,
    omitted_flags: [bool; 5],
}

const DEFAULTED_FLAGS: [JSCalendarProperty<Id>; 5] = [
    JSCalendarProperty::IsDraft,
    JSCalendarProperty::UseDefaultAlerts,
    JSCalendarProperty::MayInviteSelf,
    JSCalendarProperty::MayInviteOthers,
    JSCalendarProperty::HideAttendees,
];

impl ClientValues {
    fn new(updates: &EventValue<'_>) -> Self {
        let omits_text = |property| {
            !matches!(
                updates.as_object_and_get(&Key::Property(property)),
                Some(Value::Str(_))
            )
        };
        ClientValues {
            tracked: TrackedValues::from_patch(updates),
            blob_properties: BlobProperties::from_patch(updates, |_| true),
            omits_version: omits_text(JSCalendarProperty::Version),
            omits_prod_id: omits_text(JSCalendarProperty::ProdId),
            omitted_flags: DEFAULTED_FLAGS.map(|property| {
                updates
                    .as_object_and_get(&Key::Property(property))
                    .is_none()
            }),
        }
    }

    fn defaults(&self, event: &CalendarEvent, use_default_alerts: bool) -> ServerSetValues {
        let version = self.omits_version.then(|| {
            (
                JSCalendarProperty::Version,
                Value::Str(JSCALENDAR_VERSION.into()),
            )
        });
        let prod_id = self
            .omits_prod_id
            .then(|| (JSCalendarProperty::ProdId, Value::Str(PROD_ID.into())));
        let flags = [
            event.flags & EVENT_DRAFT != 0,
            use_default_alerts,
            event.flags & EVENT_INVITE_SELF != 0,
            event.flags & EVENT_INVITE_OTHERS != 0,
            event.flags & EVENT_HIDE_ATTENDEES != 0,
        ];
        version
            .into_iter()
            .chain(prod_id)
            .chain(
                flags
                    .into_iter()
                    .zip(DEFAULTED_FLAGS)
                    .zip(self.omitted_flags)
                    .filter_map(|((value, property), is_omitted)| {
                        is_omitted.then_some((property, Value::Bool(value)))
                    }),
            )
            .collect()
    }
}

impl EventSet<'_> {
    pub(super) async fn create(
        &mut self,
        mut object: EventValue<'_>,
    ) -> Result<CreatedEvent, WriteFailure> {
        let metadata = self
            .metadata
            .extract(MetadataPatches::for_create(), &mut object)?
            .map(NewMetadata::Create);
        self.insert(EventSource::Create, object, metadata).await
    }

    pub(in crate::calendar_event) async fn insert<'y>(
        &mut self,
        source: EventSource<'y>,
        updates: EventValue<'y>,
        metadata: Option<NewMetadata>,
    ) -> Result<CreatedEvent, WriteFailure> {
        let WriteContext {
            server,
            access_token,
            account_id,
            resources,
            account_info,
        } = self.ctx;
        let client = ClientValues::new(&updates);
        let mut event = CalendarEvent::default();
        let mut content = CalendarEventContent::default();
        let (write, mut group, before) = match source {
            EventSource::Create => (EventWrite::Create, JSCalendar::new_event(), None),
            EventSource::Copy(copied) => {
                event.flags = copied.flags & EVENT_METADATA_FLAGS;
                if copied.use_default_alerts {
                    content
                        .preferences_mut(self.personal_id)
                        .set_use_default_alerts(true)
                        .map_err(EventRejection::from)?;
                }
                let before = TrackedValues::from_event(&copied.event, None);
                (EventWrite::Copy, copied.event, Some(before))
            }
        };
        (EventPatch {
            cache: resources,
            personal_id: self.personal_id,
            write,
            id: None,
            is_origin: None,
        })
        .apply(updates, &mut event, &mut content, &mut group)?;
        self.assert_new_calendars(&event)?;
        let dates = TrackedValues::from_dates(&group);

        let mut ical = server.export_icalendar(access_token, group).await??;
        if !ical.privacy().may_be_set_by(self.viewer()) {
            return Err(EventRejection::PrivacyNotAllowed.into());
        }
        if ical.object_uid().is_none() {
            let uid = RandomUuid::generate().to_string();
            for component in &mut ical.components {
                if component.component_type.is_event_or_todo() {
                    component.add_uid(&uid);
                }
            }
        }
        content.unfiltered_mut().event = ical;
        self.take_personal_data(&event, &mut content).await?;

        let ical = &mut content.unfiltered_mut().event;
        let is_organizer_assigned =
            ical.assign_organizer(account_info.addresses(), OrganizedGuests::All);
        self.assert_may_add_own(&event, ical)?;
        let now = now() as i64;
        ical.add_missing_created(now);
        if ical.is_origin(account_info.addresses()) {
            ical.set_dtstamp(now);
            ical.limit_created(now);
        }
        ical.assert_participants_limit(
            server.core.groupware.max_ical_attendees_per_instance,
            None,
            0,
        )?;
        ical.assert_supported_dates(None)?;
        let uid_releases = self.assert_unique_uid(ical, &event.names, None).await?;
        event.size = self.assert_size(ical, 0)? as u32;
        self.assert_supported_by(ical, event.calendar_ids()).await?;

        let dispatch = self.itip_dispatch(event.flags, ItipMode::Send, GuestView::Full);
        let planned = self
            .stage
            .plan_create(event, content, EventSizeState::Current, 0, dispatch)
            .await
            .map_err(|err| self.write_failure(err, false))?;
        let (event, content) = (&planned.event, &planned.content);

        let mut values = dates
            .with_component(
                content
                    .unfiltered()
                    .event
                    .main_object(ObjectKind::Scheduling),
            )
            .with_origin(
                content
                    .unfiltered()
                    .event
                    .is_origin(account_info.addresses()),
            )
            .server_set(&client.tracked, before.as_ref());
        if write == EventWrite::Create {
            let use_default_alerts = content
                .preferences(self.personal_id)
                .is_some_and(|preferences| preferences.use_default_alerts());
            values.extend(client.defaults(event, use_default_alerts));
        }
        let imported = ImportedValues {
            participants: is_organizer_assigned,
            blob_properties: &client.blob_properties,
            every_blob_property: write == EventWrite::Copy
                && content.unfiltered().event.embedded_size() > 0,
            visible_to: None,
        };
        if imported.is_requested() {
            values.extend(imported.values(
                &content.unfiltered().event,
                account_id,
                PENDING_DOCUMENT_ID,
            ));
        }

        let access = if metadata.is_some() && self.can_add.is_some() {
            MetadataAccess::from_container_acls(
                event
                    .calendar_ids()
                    .map(|calendar_id| resources.container_acl(access_token, calendar_id)),
            )
        } else {
            MetadataAccess::FULL
        };
        let metadata = self
            .metadata
            .prepare_new(server, metadata, access)
            .await??;
        if write == EventWrite::Copy {
            values.extend(self.metadata.metadata().omitted_from_copy(access));
        }
        let slot = self.write_new(planned, metadata, &uid_releases).await?;
        Ok((slot, values))
    }

    async fn write_new(
        &mut self,
        planned: PlannedCreate,
        metadata: Option<PreparedMetadata>,
        uid_releases: &[UidRelease],
    ) -> trc::Result<Slot> {
        let account_id = self.ctx.account_id;
        let slot = self
            .batch
            .reserve_document_id(account_id, Collection::CalendarEvent);
        self.uids.record(
            slot,
            &planned.content.unfiltered().event,
            &planned.event.calendar_ids().collect::<Vec<_>>(),
        );
        let mut notified = self
            .stage
            .notify_created(planned, slot, &mut self.batch)
            .await?;
        self.metadata.write_into(
            metadata,
            slot,
            &mut notified.planned_mut().event,
            &mut self.batch,
        )?;
        if let Some(uid) = notified.planned().content.unfiltered().event.object_uid() {
            for release in uid_releases {
                release.write(&mut self.batch, account_id, uid);
            }
        }
        self.stage.insert(notified, slot, &mut self.batch)?;
        Ok(slot)
    }

    fn assert_new_calendars(&self, event: &CalendarEvent) -> Result<(), EventRejection> {
        let max = self.ctx.server.core.groupware.max_calendars_per_event;
        if event.names.len() > max {
            return Err(EventRejection::TooManyCalendars { max });
        }
        if let Some(calendar_id) = event
            .calendar_ids()
            .find(|calendar_id| !self.ctx.resources.has_container_id(calendar_id))
        {
            return Err(EventRejection::UnknownCalendar(calendar_id));
        }
        if let Some(calendar_id) = event.calendar_ids().find(|calendar_id| {
            !self.may_add_any(*calendar_id) && !self.may_manage_own_items(*calendar_id)
        }) {
            return Err(EventRejection::CalendarForbidden(calendar_id));
        }
        Ok(())
    }

    fn assert_may_add_own(
        &self,
        event: &CalendarEvent,
        ical: &ICalendar,
    ) -> Result<(), EventRejection> {
        match event
            .calendar_ids()
            .find(|calendar_id| !self.may_add_any(*calendar_id))
        {
            Some(calendar_id) if !self.identities.event_ownership(ical).may_write_own() => {
                Err(EventRejection::CalendarForbidden(calendar_id))
            }
            _ => Ok(()),
        }
    }

    async fn take_personal_data(
        &mut self,
        event: &CalendarEvent,
        content: &mut CalendarEventContent,
    ) -> Result<(), EventFailure> {
        let default_alerts = self
            .stage
            .alarms
            .content_alerts(self.personal_id, content, event.calendar_ids())
            .await?;
        let mut ical = mem::take(&mut content.unfiltered_mut().event);
        ical.strip_default_alerts(&default_alerts);
        ical.validate_user_data().map_err(EventRejection::from)?;
        if !self.ctx.is_owner() {
            let mut preferences = ical
                .extract_user_data(self.personal_id)
                .map_err(EventRejection::from)?;
            preferences
                .inherit_default_alerts(content.preferences(self.personal_id))
                .map_err(EventRejection::from)?;
            content.set_preferences(preferences);
            ical.apply_user_data(None, UserDataView::Full);
        }
        content.unfiltered_mut().event = ical;
        Ok(())
    }

    pub(super) fn may_add_any(&self, calendar_id: u32) -> bool {
        self.can_add
            .as_ref()
            .is_none_or(|calendar_ids| calendar_ids.contains(calendar_id))
    }

    pub(super) fn assert_size(
        &self,
        ical: &ICalendar,
        ignored_size: usize,
    ) -> Result<usize, EventRejection> {
        let size = SizeWriter::ical(ical);
        let checked_size = size.saturating_add(ignored_size);
        let max = self.ctx.server.core.groupware.max_ical_size;
        if checked_size > max {
            Err(EventRejection::TooLarge {
                size: checked_size,
                max,
            })
        } else {
            Ok(size)
        }
    }
}
