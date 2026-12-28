/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#[cfg(feature = "enterprise")]
use crate::archive::GroupwareArchive;
use crate::{
    Disposal,
    calendar::{
        ArchivedCalendarEvent, CalendarEvent, CalendarEventContent, EVENT_HAS_ALARMS,
        alarm::{AlarmTarget, planner::EventAlarmPlanner, schedule::EventAlarmUsers},
    },
    scheduling::{
        ItipMessages,
        recipient::RecipientPolicy,
        sender::{ItipSender, Unanswered},
    },
};
use common::{
    Server,
    auth::{AccountInfo, ChangedBy},
    storage::{
        index::{ObjectIndexBuilder, SplitCurrent, SplitUpdate},
        metadata::ContainerCleanup,
    },
};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder, now},
};
use trc::AddContext;
use types::{
    collection::{Collection, VanishedCollection},
    field::CalendarEventField,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelNotice<'x> {
    Suppress,
    Send {
        addresses: &'x [String],
        skip: &'x [String],
    },
}

pub struct EventDelete<'x> {
    server: &'x Server,
    changed_by: ChangedBy,
    account_id: u32,
    document_id: u32,
    event: Archive<&'x ArchivedCalendarEvent>,
    content: Option<Archive<ArchiveBytes>>,
    cancel: CancelNotice<'x>,
    cleanup: Option<&'x ContainerCleanup>,
    disposal: Disposal,
}

impl<'x> EventDelete<'x> {
    pub fn new(
        server: &'x Server,
        changed_by: ChangedBy,
        account_id: u32,
        document_id: u32,
        event: Archive<&'x ArchivedCalendarEvent>,
    ) -> Self {
        EventDelete {
            server,
            changed_by,
            account_id,
            document_id,
            event,
            content: None,
            cancel: CancelNotice::Suppress,
            cleanup: None,
            disposal: Disposal::Archive,
        }
    }

    pub fn with_content(mut self, content: Option<Archive<ArchiveBytes>>) -> Self {
        self.content = content;
        self
    }

    pub fn with_cancel(mut self, cancel: CancelNotice<'x>) -> Self {
        self.cancel = cancel;
        self
    }

    pub fn with_cleanup(mut self, cleanup: &'x ContainerCleanup) -> Self {
        self.cleanup = Some(cleanup);
        self
    }

    pub fn with_disposal(mut self, disposal: Disposal) -> Self {
        self.disposal = disposal;
        self
    }

    pub async fn remove_from(
        self,
        calendar_ids: &[u32],
        delete_path: Option<String>,
        alarms: &mut EventAlarmPlanner<'_>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let removed = self
            .event
            .inner
            .calendar_ids()
            .filter(|calendar_id| calendar_ids.contains(calendar_id))
            .count();
        if removed == 0 {
            return Ok(());
        }

        if removed < self.event.inner.names.len() {
            self.unlink(calendar_ids, alarms, batch).await?;
        } else {
            self.remove(alarms, batch).await?;
        }

        if let Some(delete_path) = delete_path {
            batch.log_vanished_item(VanishedCollection::Calendar, delete_path);
        }

        batch.commit_point();

        Ok(())
    }

    async fn unlink(
        self,
        calendar_ids: &[u32],
        alarms: &mut EventAlarmPlanner<'_>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let mut new_event = self
            .event
            .deserialize::<CalendarEvent>()
            .caused_by(trc::location!())?;
        new_event
            .names
            .retain(|name| !calendar_ids.contains(&name.parent_id));
        new_event.modified = now() as i64;
        alarms
            .reschedule(
                self.document_id,
                self.event.inner,
                self.content,
                &new_event.calendar_ids().collect::<Vec<_>>(),
                batch,
            )
            .await
            .caused_by(trc::location!())?;
        batch
            .with_account_id(self.account_id)
            .with_collection(Collection::CalendarEvent)
            .with_document(self.document_id)
            .custom(
                SplitUpdate::meta_only(self.event, new_event).into_builder(self.changed_by, None),
            )
            .caused_by(trc::location!())?;

        Ok(())
    }

    pub async fn remove(
        self,
        alarms: &mut EventAlarmPlanner<'_>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let EventDelete {
            server,
            changed_by,
            account_id,
            document_id,
            event,
            content,
            cancel,
            cleanup,
            disposal,
        } = self;
        let retention = disposal.retention(server, Collection::CalendarEvent);

        let has_alarms = event.inner.flags.to_native() & EVENT_HAS_ALARMS != 0;
        let notice = match cancel {
            CancelNotice::Send { addresses, skip }
                if event.inner.schedule_tag.is_some()
                    && event.inner.event_range_end() > now() as i64 =>
            {
                Some((addresses, skip))
            }
            _ => None,
        };

        let content_ = match content {
            Some(content) => Some(content),
            None if notice.is_some() || has_alarms || retention.is_some() => server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                    account_id,
                    Collection::CalendarEvent,
                    document_id,
                    CalendarEventField::Content,
                ))
                .await
                .caused_by(trc::location!())?,
            None => None,
        };

        let content = content_
            .as_ref()
            .map(|content_| content_.to_unarchived::<CalendarEventContent>())
            .transpose()
            .caused_by(trc::location!())?;

        if has_alarms {
            let targets = match &content {
                Some(content) => EventAlarmUsers::targets(account_id, content.inner).collect(),
                None => vec![AlarmTarget::Owner],
            };
            alarms
                .clear(document_id, targets, batch)
                .await
                .caused_by(trc::location!())?;
        }

        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if let (Some(retention), Some(content)) = (retention, &content) {
            server
                .archive_event(batch, account_id, retention, event.inner, content.inner)
                .await
                .caused_by(trc::location!())?;
        }
        // SPDX-SnippetEnd

        let no_cleanup;
        let cleanup = match cleanup {
            Some(cleanup) => cleanup,
            None => {
                no_cleanup = ContainerCleanup::empty(Collection::CalendarEvent);
                &no_cleanup
            }
        };
        server
            .release_or_read(
                cleanup,
                batch,
                changed_by,
                account_id,
                document_id,
                event.inner.metadata_kinds(),
            )
            .await?;
        batch
            .with_account_id(account_id)
            .with_collection(Collection::CalendarEvent)
            .with_document(document_id);

        if let (Some((addresses, skip)), Some(content)) = (notice, content) {
            let content = content
                .deserialize::<CalendarEventContent>()
                .caused_by(trc::location!())?;

            if let Ok(messages) = ItipSender::new(
                addresses,
                RecipientPolicy::new(&server.core.groupware, event.inner.flags.to_native()),
            )
            .cancel(&content.data.event, Unanswered::Ignore)
                && let Some(messages) = ItipMessages::new_except(messages, skip)
            {
                messages.queue(batch).caused_by(trc::location!())?;
            }
        }

        batch
            .custom(
                ObjectIndexBuilder::<_, ()>::new()
                    .with_changed_by(changed_by)
                    .with_current(SplitCurrent::<ArchivedCalendarEvent>::MetaOnly(event)),
            )
            .caused_by(trc::location!())?;

        Ok(())
    }
}

impl<'x> CancelNotice<'x> {
    pub fn new(send_itip: bool, account_info: &'x AccountInfo) -> Self {
        if send_itip {
            CancelNotice::Send {
                addresses: account_info.addresses(),
                skip: &[],
            }
        } else {
            CancelNotice::Suppress
        }
    }
}
