/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavResourceName, RFC_3986,
    calendar::{
        ArchivedCalendarEvent, ArchivedCalendarEventContent, Calendar, CalendarEvent,
        CalendarEventContent,
        alarm::schedule::EventAlarms,
        event::stage::{Announcement, EventSizeState},
    },
    write::{ItemWrite, StoredItem},
};
use common::{
    Server,
    auth::AccountInfo,
    storage::index::{GroupwareWrite, ObjectIndexBuilder, SplitUpdate},
};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder, now},
};
use trc::AddContext;
use types::collection::Collection;

impl CalendarEvent {
    pub fn update_full(
        self,
        content: CalendarEventContent,
        write: ItemWrite,
        stored: StoredItem<'_, ArchivedCalendarEvent, ArchivedCalendarEventContent>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<String> {
        self.update_announced(
            content,
            write,
            stored,
            Announcement::IfChanged,
            EventSizeState::Outdated,
            batch,
        )
    }

    pub(super) fn update_announced(
        self,
        content: CalendarEventContent,
        write: ItemWrite,
        stored: StoredItem<'_, ArchivedCalendarEvent, ArchivedCalendarEventContent>,
        announcement: Announcement,
        size: EventSizeState,
        batch: &mut BatchBuilder,
    ) -> trc::Result<String> {
        let mut new_event = self;
        new_event.modified = now() as i64;

        let mut update = SplitUpdate::full(stored.item, stored.content, new_event, content, size)?;
        if announcement == Announcement::Always {
            update = update.with_new_etag();
        }
        let etag = update.etag();

        write
            .select(Collection::CalendarEvent, batch)
            .custom(update.into_builder(write.changed_by, write.parent_slot))?
            .commit_point();

        Ok(etag)
    }

    pub fn update_meta(
        self,
        write: ItemWrite,
        event: Archive<&ArchivedCalendarEvent>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<String> {
        let mut new_event = self;
        new_event.modified = now() as i64;

        let update = SplitUpdate::meta_only(event, new_event);
        let etag = update.etag();

        write
            .select(Collection::CalendarEvent, batch)
            .custom(update.into_builder(write.changed_by, write.parent_slot))?
            .commit_point();

        Ok(etag)
    }

    pub fn insert(
        self,
        content: CalendarEventContent,
        write: ItemWrite,
        next_alarms: EventAlarms,
        batch: &mut BatchBuilder,
    ) -> trc::Result<String> {
        self.insert_sized(content, write, next_alarms, EventSizeState::Outdated, batch)
    }

    pub(super) fn insert_sized(
        self,
        content: CalendarEventContent,
        write: ItemWrite,
        next_alarms: EventAlarms,
        size: EventSizeState,
        batch: &mut BatchBuilder,
    ) -> trc::Result<String> {
        let mut event = self;
        let now = now() as i64;
        event.modified = now;
        event.created = now;

        let changes = GroupwareWrite::full(event, content, size)?;
        let etag = format!("\"{}\"", changes.meta().etag);

        write.select(Collection::CalendarEvent, batch).custom(
            ObjectIndexBuilder::<(), _>::new()
                .with_changes(changes)
                .with_changed_by(write.changed_by)
                .with_pending_id_opt(write.parent_slot),
        )?;

        for next_alarm in next_alarms {
            next_alarm.write_task(batch)?;
        }
        batch.commit_point();

        Ok(etag)
    }
}

impl ArchivedCalendarEvent {
    pub async fn webcal_uri(
        &self,
        server: &Server,
        account_info: &AccountInfo,
    ) -> trc::Result<String> {
        for event_name in self.names.iter() {
            if let Some(calendar_) = server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                    account_info.account_id(),
                    Collection::Calendar,
                    event_name.parent_id.to_native(),
                ))
                .await
                .caused_by(trc::location!())?
            {
                let calendar = calendar_
                    .unarchive::<Calendar>()
                    .caused_by(trc::location!())?;
                return Ok(format!(
                    "webcal://{}{}/{}/{}/{}",
                    server.core.network.server_name,
                    DavResourceName::Cal.base_path(),
                    percent_encoding::utf8_percent_encode(account_info.name(), RFC_3986),
                    calendar.name,
                    event_name.name
                ));
            }
        }

        Err(trc::StoreEvent::UnexpectedError
            .into_err()
            .details("Event is not linked to any calendar"))
    }
}
