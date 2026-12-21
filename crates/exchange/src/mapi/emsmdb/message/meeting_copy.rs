/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::groupware_save::event_error;
use crate::mapi::emsmdb::execute::RopError;
use calcard::icalendar::{ICalendar, ICalendarComponentType, ICalendarProperty};
use exchange_proto::{
    convert::ical::{KeptOccurrences, PersonalData},
    mapi::ErrorCode,
};
use groupware::calendar::{
    CalendarEventContent,
    identity::CalendarAddresses,
    user::{ICalendarUserData, UserDataView},
    write::{EventDeletion, EventWriter},
};
use std::borrow::Cow;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, serialize::rkyv_deserialize},
};
use trc::AddContext;
use types::{collection::Collection, field::CalendarEventField};

struct MeetingShape<'x> {
    organizer: Cow<'x, str>,
    has_master: bool,
    recurring: bool,
}

pub(super) struct Replaced {
    pub deletion: EventDeletion,
    pub occurrences: Option<KeptOccurrences>,
}

pub(super) async fn replaced_attendee_item(
    writer: &EventWriter<'_>,
    calendar: u32,
    document_id: u32,
    copy: &ICalendar,
) -> Result<Replaced, RopError> {
    let mut deletion = writer
        .prepare_delete(calendar, document_id)
        .await
        .map_err(event_error)?;
    let read = match deletion.previous() {
        Some(_) => None,
        None => {
            let content = event_content(writer, document_id)
                .await?
                .ok_or(RopError::Code(ErrorCode::DUPLICATE_NAME))?;
            let stored = rkyv_deserialize::<_, ICalendar>(
                &content
                    .unarchive::<CalendarEventContent>()
                    .caused_by(trc::location!())?
                    .data
                    .event,
            )
            .caused_by(trc::location!())?;
            deletion.set_content(content);
            Some(stored)
        }
    };
    let account =
        CalendarAddresses::from_emails(writer.account_info.addresses().iter().map(String::as_str));
    let stored = read
        .as_ref()
        .or(deletion.previous())
        .filter(|stored| MeetingShape::replaces(stored, copy, &account))
        .ok_or(RopError::Code(ErrorCode::DUPLICATE_NAME))?;
    Ok(Replaced {
        occurrences: kept_occurrences(writer, stored),
        deletion,
    })
}

pub(super) async fn deleted_occurrences(
    writer: &EventWriter<'_>,
    document_id: u32,
    deletion: &mut EventDeletion,
) -> trc::Result<Option<KeptOccurrences>> {
    if deletion
        .event()
        .caused_by(trc::location!())?
        .inner
        .schedule_tag
        .is_none()
    {
        return Ok(None);
    }
    if let Some(stored) = deletion.previous() {
        return Ok(kept_occurrences(writer, stored));
    }
    let Some(content) = event_content(writer, document_id).await? else {
        return Ok(None);
    };
    let event = &content
        .unarchive::<CalendarEventContent>()
        .caused_by(trc::location!())?
        .data
        .event;
    let occurrences = if event
        .components
        .iter()
        .any(|component| component.component_type.is_event() && component.is_recurrent())
    {
        let stored = rkyv_deserialize::<_, ICalendar>(event).caused_by(trc::location!())?;
        kept_occurrences(writer, &stored)
    } else {
        None
    };
    deletion.set_content(content);
    Ok(occurrences)
}

async fn event_content(
    writer: &EventWriter<'_>,
    document_id: u32,
) -> trc::Result<Option<Archive<ArchiveBytes>>> {
    writer
        .server
        .store()
        .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
            writer.account_id,
            Collection::CalendarEvent,
            document_id,
            CalendarEventField::Content,
        ))
        .await
        .caused_by(trc::location!())
}

fn kept_occurrences(writer: &EventWriter<'_>, stored: &ICalendar) -> Option<KeptOccurrences> {
    let own_addresses = writer.account_info.addresses();
    if writer.access_token.is_member(writer.account_id) {
        return KeptOccurrences::of(stored, own_addresses, PersonalData::Kept);
    }
    if !stored.components.iter().any(|component| {
        component.component_type == ICalendarComponentType::VEvent && component.is_recurrent()
    }) {
        return None;
    }
    let mut shared = stored.clone();
    shared.apply_user_data(None, UserDataView::Full);
    KeptOccurrences::of(&shared, own_addresses, PersonalData::FromUpload)
}

impl<'x> MeetingShape<'x> {
    fn replaces(stored: &ICalendar, copy: &ICalendar, account: &CalendarAddresses) -> bool {
        match (
            MeetingShape::of(stored, account),
            MeetingShape::of(copy, account),
        ) {
            (Some(stored), Some(copy)) => {
                stored.organizer == copy.organizer
                    && (copy.has_master || !stored.has_master)
                    && (copy.recurring || !stored.recurring)
            }
            _ => false,
        }
    }

    fn of(ical: &'x ICalendar, account: &CalendarAddresses) -> Option<Self> {
        let mut organizer: Option<Cow<'x, str>> = None;
        let mut invites_account = false;
        let mut has_master = false;
        let mut recurring = false;
        for component in ical
            .components
            .iter()
            .filter(|component| component.component_type == ICalendarComponentType::VEvent)
        {
            let is_override = component.is_recurrence_override();
            has_master |= !is_override;
            recurring |= is_override || component.is_recurrent();
            for entry in &component.entries {
                match entry.name {
                    ICalendarProperty::Organizer => {
                        let address = CalendarAddresses::normalize(entry.calendar_address()?);
                        if organizer.as_ref().is_some_and(|known| *known != address) {
                            return None;
                        }
                        organizer = Some(address);
                    }
                    ICalendarProperty::Attendee => {
                        invites_account |= entry
                            .calendar_address()
                            .is_some_and(|address| account.contains(address));
                    }
                    _ => {}
                }
            }
        }
        organizer
            .filter(|organizer| invites_account && !account.contains(organizer))
            .map(|organizer| MeetingShape {
                organizer,
                has_master,
                recurring,
            })
    }
}
