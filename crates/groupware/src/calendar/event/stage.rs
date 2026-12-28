/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    calendar::{
        ArchivedCalendarEvent, ArchivedCalendarEventContent, CalendarEvent, CalendarEventContent,
        alarm::{planner::EventAlarmPlanner, schedule::EventAlarms},
        event::{
            scheduling::{ItipDispatch, Scheduled, ScheduledChange},
            writer::{EventWriteResult, WriteRefusal},
        },
        notification::change::{ChangeNotifier, DirectChange, NotifiedEvent, Refiling},
        privacy::{EventPrivacy, ICalendarPrivacy},
        rights::SHARED_EVENT_FLAGS,
        user::ICalendarUserData,
    },
    scheduling::ItipMessages,
    write::{ItemWrite, StoredItem, WriteContext},
};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use crate::SizeWriter;
// SPDX-SnippetEnd

use calcard::icalendar::ICalendar;
use common::storage::quota::DiskQuotaBudget;
use store::write::{BatchBuilder, Slot};
use trc::AddContext;
use types::collection::VanishedCollection;

type StoredEventVersion<'y> = StoredItem<'y, ArchivedCalendarEvent, ArchivedCalendarEventContent>;

pub struct EventStage<'x> {
    ctx: WriteContext<'x>,
    pub alarms: EventAlarmPlanner<'x>,
    pub notifier: ChangeNotifier<'x>,
    quota: WriteQuota,
}

pub struct EventChange {
    pub previous: Option<ICalendar>,
    pub expansion: Expansion,
    pub announcement: Announcement,
    pub size: EventSizeState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Announcement {
    IfChanged,
    Always,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expansion {
    Keep,
    Rebuild,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventSizeState {
    Current,
    Outdated,
}

#[derive(Debug, Clone, Copy)]
pub enum WriteQuota {
    Tenant,
    Budget(DiskQuotaBudget),
}

pub struct PlannedCreate {
    pub event: CalendarEvent,
    pub content: CalendarEventContent,
    alarms: EventAlarms,
    pub(super) messages: Option<ItipMessages>,
    added_bytes: u64,
    size: EventSizeState,
}

pub struct PlannedUpdate<'y> {
    pub event: CalendarEvent,
    pub content: CalendarEventContent,
    document_id: u32,
    stored: StoredEventVersion<'y>,
    change: EventChange,
    previous_alarms: EventAlarms,
    next_alarms: EventAlarms,
    pub(super) messages: Option<ItipMessages>,
    added_bytes: u64,
}

impl PlannedUpdate<'_> {
    fn changes_shared_data(&self, previous: &ICalendar) -> bool {
        let stored = self.stored.item.inner;
        (self.event.flags ^ stored.flags.to_native()) & SHARED_EVENT_FLAGS != 0
            || !self.content.data.event.has_same_shared_data(previous)
    }
}

impl EventSizeState {
    fn after(self, scheduled: &Scheduled) -> Self {
        if scheduled.changes_content {
            EventSizeState::Outdated
        } else {
            self
        }
    }
}

pub struct Notified<P>(P);

impl<P> Notified<P> {
    pub fn planned(&self) -> &P {
        &self.0
    }

    pub fn planned_mut(&mut self) -> &mut P {
        &mut self.0
    }
}

impl<'x> EventStage<'x> {
    pub fn new(ctx: WriteContext<'x>, quota: WriteQuota) -> Self {
        EventStage {
            alarms: EventAlarmPlanner::new(ctx.server, ctx.account_id)
                .with_resources(ctx.resources.clone()),
            notifier: ChangeNotifier::new(ctx.server, ctx.access_token, ctx.account_id)
                .with_calendars(ctx.resources),
            quota,
            ctx,
        }
    }

    pub async fn plan_create(
        &mut self,
        mut event: CalendarEvent,
        mut content: CalendarEventContent,
        size: EventSizeState,
        freed_bytes: u64,
        dispatch: ItipDispatch<'_>,
    ) -> EventWriteResult<PlannedCreate> {
        self.alarms.expand(&event, &mut content).await?;
        let alarms = self.alarms.planned(&event, &content).await?;
        let scheduled = dispatch.schedule(
            &self.ctx,
            None,
            &mut event,
            &mut content,
            ScheduledChange::Created,
        )?;
        let added_bytes = u64::from(event.size).saturating_sub(freed_bytes);
        self.quota.check(added_bytes)?;
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if self.is_tenant_quota_checked() {
            let size = if event.size > 0 {
                u64::from(event.size)
            } else {
                SizeWriter::ical(&content.data.event) as u64
            };
            self.assert_tenant_quota(size.saturating_sub(freed_bytes))
                .await?;
        }
        // SPDX-SnippetEnd

        Ok(PlannedCreate {
            added_bytes,
            event,
            content,
            alarms,
            size: size.after(&scheduled),
            messages: scheduled.messages,
        })
    }

    pub async fn plan_update<'y>(
        &mut self,
        document_id: u32,
        stored: StoredEventVersion<'y>,
        mut event: CalendarEvent,
        mut content: CalendarEventContent,
        mut change: EventChange,
        dispatch: ItipDispatch<'_>,
    ) -> EventWriteResult<PlannedUpdate<'y>> {
        let stored_event = stored.item.inner;
        let previous_alarms = self.alarms.stored(stored_event, stored.content).await?;
        if change.expansion == Expansion::Rebuild {
            self.alarms
                .expand_changed(&event, &mut content, stored.content)
                .await?;
        }
        let next_alarms = self.alarms.planned(&event, &content).await?;
        let scheduled = dispatch.schedule(
            &self.ctx,
            Some(document_id),
            &mut event,
            &mut content,
            match &change.previous {
                None => ScheduledChange::Personal,
                Some(previous) => ScheduledChange::Updated {
                    previous,
                    previous_end: stored_event.event_range_end(),
                },
            },
        )?;

        change.size = change.size.after(&scheduled);

        let stored_size = u32::from(stored_event.size);
        let added_bytes = u64::from(event.size.saturating_sub(stored_size));
        self.quota.check(added_bytes)?;
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if self.is_tenant_quota_checked() {
            let size = match change.size {
                EventSizeState::Current => u64::from(event.size),
                EventSizeState::Outdated => SizeWriter::ical(&content.data.event) as u64,
            };
            self.assert_tenant_quota(size.saturating_sub(u64::from(stored_size)))
                .await?;
        }
        // SPDX-SnippetEnd

        Ok(PlannedUpdate {
            added_bytes,
            event,
            content,
            document_id,
            stored,
            change,
            previous_alarms,
            next_alarms,
            messages: scheduled.messages,
        })
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    fn is_tenant_quota_checked(&self) -> bool {
        matches!(self.quota, WriteQuota::Tenant)
            && self.ctx.account_info.account().id_tenant.is_some()
    }

    #[cfg(feature = "enterprise")]
    async fn assert_tenant_quota(&self, extra_bytes: u64) -> trc::Result<()> {
        if extra_bytes > 0 {
            self.ctx
                .server
                .has_available_tenant_quota(self.ctx.account_info.account(), extra_bytes)
                .await
        } else {
            Ok(())
        }
    }
    // SPDX-SnippetEnd

    pub async fn notify_created(
        &mut self,
        planned: PlannedCreate,
        document_id: Slot,
        batch: &mut BatchBuilder,
    ) -> trc::Result<Notified<PlannedCreate>> {
        let calendar_ids = planned.event.calendar_ids().collect::<Vec<_>>();
        self.notifier
            .created(
                NotifiedEvent {
                    id: document_id.into(),
                    flags: planned.event.flags,
                    calendar_ids: &calendar_ids,
                },
                &planned.content.data.event,
                batch,
            )
            .await?;
        Ok(Notified(planned))
    }

    pub fn insert(
        &mut self,
        Notified(planned): Notified<PlannedCreate>,
        document_id: Slot,
        batch: &mut BatchBuilder,
    ) -> trc::Result<String> {
        self.quota.reserve(planned.added_bytes);
        let etag = planned
            .event
            .insert_sized(
                planned.content,
                ItemWrite::new(self.ctx.changed_by(), self.ctx.account_id, document_id),
                planned.alarms,
                planned.size,
                batch,
            )
            .caused_by(trc::location!())?;
        if let Some(messages) = planned.messages {
            messages.queue(batch).caused_by(trc::location!())?;
        }
        Ok(etag)
    }

    pub async fn notify_updated<'y>(
        &mut self,
        mut planned: PlannedUpdate<'y>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<Notified<PlannedUpdate<'y>>> {
        let Some(previous) = planned.change.previous.take() else {
            return Ok(Notified(planned));
        };
        let stored = planned.stored.item.inner;
        let current = &planned.content.data.event;
        let kept = planned
            .event
            .unchanged_calendar_ids(stored)
            .collect::<Vec<_>>();
        let current_flags = current.privacy().apply_to_flags(planned.event.flags);
        let previous_flags = stored.flags.to_native();
        let privacy = EventPrivacy::from_flags(previous_flags | current_flags);
        let previous_flags = privacy.apply_to_flags(previous_flags);
        let event = NotifiedEvent {
            id: planned.document_id.into(),
            flags: privacy.apply_to_flags(current_flags),
            calendar_ids: &kept,
        };
        self.notifier
            .refiled(
                event,
                Refiling {
                    previous_flags,
                    left: &planned
                        .event
                        .removed_calendar_ids(stored)
                        .collect::<Vec<_>>(),
                    entered: &planned.event.added_calendar_ids(stored).collect::<Vec<_>>(),
                },
                &previous,
                current,
                batch,
            )
            .await?;
        if !kept.is_empty()
            && self.notifier.may_have_viewers(&event).await?
            && (planned.change.announcement == Announcement::Always
                || planned.changes_shared_data(&previous))
        {
            self.notifier
                .notify(
                    event,
                    DirectChange::Updated {
                        previous,
                        previous_flags,
                        current: current.clone(),
                    },
                    batch,
                )
                .await?;
        }
        Ok(Notified(planned))
    }

    pub async fn update(
        &mut self,
        Notified(planned): Notified<PlannedUpdate<'_>>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<String> {
        self.quota.reserve(planned.added_bytes);
        let document_id = planned.document_id;
        batch.with_account_id(self.ctx.account_id);
        for path in planned
            .event
            .removed_calendar_ids(planned.stored.item.inner)
            .filter_map(|calendar_id| {
                self.ctx
                    .resources
                    .format_resource_path_by_parent(document_id, calendar_id)
            })
        {
            batch.log_vanished_item(VanishedCollection::Calendar, path);
        }

        let etag = planned
            .event
            .update_announced(
                planned.content,
                ItemWrite::new(self.ctx.changed_by(), self.ctx.account_id, document_id),
                planned.stored,
                planned.change.announcement,
                planned.change.size,
                batch,
            )
            .caused_by(trc::location!())?;
        self.alarms
            .replace(
                document_id,
                planned.previous_alarms,
                planned.next_alarms,
                batch,
            )
            .await
            .caused_by(trc::location!())?;
        if let Some(messages) = planned.messages {
            messages.queue(batch).caused_by(trc::location!())?;
        }
        Ok(etag)
    }
}

impl WriteQuota {
    fn check(&self, bytes: u64) -> EventWriteResult<()> {
        match self {
            WriteQuota::Tenant => Ok(()),
            WriteQuota::Budget(budget) => budget
                .check(bytes)
                .map_err(|_| WriteRefusal::OverQuota.into()),
        }
    }

    fn reserve(&mut self, bytes: u64) {
        if let WriteQuota::Budget(budget) = self {
            budget.reserve(bytes);
        }
    }
}
