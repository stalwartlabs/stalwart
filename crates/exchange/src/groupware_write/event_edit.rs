/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use calcard::icalendar::ICalendar;
use exchange_proto::convert::ical::{clear_event_draft, is_event_marked_sent};
use groupware::{
    calendar::{
        ArchivedCalendarEvent,
        event::writer::{
            AttendeeLimit, EventWrite, EventWriteError, EventWriteResult, EventWriter, ItipMode,
            StoredEvent, UidChange, UpdateOptions,
        },
        privacy::{EventViewer, ICalendarPrivacy},
    },
    scheduling::ItipMessage,
};
use store::write::Archive;

pub struct EventEdit<'x> {
    writer: &'x EventWriter<'x>,
    stored: StoredEvent,
    attendee_limit: AttendeeLimit,
}

impl<'x> EventEdit<'x> {
    pub async fn open(
        writer: &'x EventWriter<'x>,
        calendar_id: u32,
        document_id: u32,
    ) -> EventWriteResult<Self> {
        let stored = writer
            .prepare_update(calendar_id, document_id, &ICalendar::default())
            .await?;
        Ok(EventEdit {
            writer,
            stored,
            attendee_limit: AttendeeLimit::Organized,
        })
    }

    pub fn with_attendee_limit(mut self, attendee_limit: AttendeeLimit) -> Self {
        self.attendee_limit = attendee_limit;
        self
    }

    pub fn event(&self) -> trc::Result<Archive<&ArchivedCalendarEvent>> {
        self.stored.event()
    }

    pub fn to_ical(&self) -> trc::Result<ICalendar> {
        self.writer.edit_base(&self.stored)
    }

    pub fn is_draft(&self) -> trc::Result<bool> {
        self.stored.is_draft()
    }

    pub async fn commit(self, ical: ICalendar, itip: ItipMode) -> EventWriteResult<EventWrite> {
        self.commit_with(ical, itip, UidChange::Refuse).await
    }

    pub async fn commit_with(
        mut self,
        mut ical: ICalendar,
        mut itip: ItipMode,
        uid_change: UidChange,
    ) -> EventWriteResult<EventWrite> {
        if self.is_draft()? && (itip.sends() || is_event_marked_sent(&ical)) {
            self.stored.release_draft();
            if itip.sends() {
                itip = ItipMode::Send;
            }
        }
        if itip.sends() {
            clear_event_draft(&mut ical);
        }
        let viewer = EventViewer::of(self.writer.ctx.access_token, self.writer.ctx.account_id);
        if !ical.privacy().may_be_set_by(viewer) {
            return Err(EventWriteError::Forbidden);
        }
        self.writer
            .update_with(
                self.stored,
                ical,
                UpdateOptions {
                    uid_change,
                    attendee_limit: self.attendee_limit,
                    dispatch: itip.into(),
                    ..Default::default()
                },
            )
            .await
    }

    pub async fn commit_counter(
        self,
        mut ical: ICalendar,
        counter: ItipMessage<ICalendar>,
    ) -> EventWriteResult<EventWrite> {
        clear_event_draft(&mut ical);
        let viewer = EventViewer::of(self.writer.ctx.access_token, self.writer.ctx.account_id);
        if !ical.privacy().may_be_set_by(viewer) {
            return Err(EventWriteError::Forbidden);
        }
        self.writer
            .update_with(
                self.stored,
                ical,
                UpdateOptions {
                    attendee_limit: self.attendee_limit,
                    dispatch: counter.into(),
                    ..Default::default()
                },
            )
            .await
    }
}
