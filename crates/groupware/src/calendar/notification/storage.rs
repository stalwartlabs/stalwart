/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DestroyArchive,
    calendar::{
        ArchivedCalendarEventNotification, CalendarEventNotification,
        CalendarEventNotificationContent,
    },
    write::ItemWrite,
};
use common::storage::index::{GroupwareWrite, ObjectIndexBuilder, SplitCurrent, SplitUpdate};
use store::write::{Archive, BatchBuilder, now};
use trc::AddContext;
use types::collection::Collection;

impl CalendarEventNotification {
    pub fn update_meta(
        self,
        write: ItemWrite,
        notification: Archive<&ArchivedCalendarEventNotification>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let mut updated = self;
        updated.modified = now() as i64;

        write
            .select(Collection::CalendarEventNotification, batch)
            .custom(
                SplitUpdate::meta_only(notification, updated)
                    .into_builder(write.changed_by, write.parent_slot),
            )?
            .commit_point();

        Ok(())
    }

    pub fn insert(
        self,
        content: CalendarEventNotificationContent,
        write: ItemWrite,
        batch: &mut BatchBuilder,
    ) -> trc::Result<&mut BatchBuilder> {
        let mut event = self;
        let now = now() as i64;
        event.modified = now;
        event.created = now;

        write
            .select(Collection::CalendarEventNotification, batch)
            .custom(
                ObjectIndexBuilder::<(), _>::new()
                    .with_changes(GroupwareWrite::full(event, content, ())?)
                    .with_changed_by(write.changed_by)
                    .with_pending_id_opt(write.parent_slot),
            )
            .map(|batch| batch.commit_point())
    }
}

impl DestroyArchive<Archive<&ArchivedCalendarEventNotification>> {
    pub fn delete(self, write: ItemWrite, batch: &mut BatchBuilder) -> trc::Result<()> {
        write
            .select(Collection::CalendarEventNotification, batch)
            .custom(
                ObjectIndexBuilder::<_, ()>::new()
                    .with_changed_by(write.changed_by)
                    .with_current(SplitCurrent::<ArchivedCalendarEventNotification>::MetaOnly(
                        self.0,
                    )),
            )
            .caused_by(trc::location!())?
            .commit_point();

        Ok(())
    }
}
