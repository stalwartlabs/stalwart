/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::calendar::{
    ArchivedCalendarEvent, ArchivedCalendarEventContent, CalendarEvent, CalendarEventContent,
    CalendarEventData, EVENT_HAS_ALARMS,
    alarm::{
        AlarmTarget, CalendarAlarm, EventAlarmData,
        alerts::{DefaultAlerts, DefaultAlertsResolver},
        schedule::{EventAlarmUsers, EventAlarms},
    },
};
use calcard::common::timezone::Tz;
use common::{GroupwareResources, Server, storage::chunk::ArchiveChunk};
use registry::schema::{enums::TaskType, structs::Task};
use std::{cmp::Ordering, sync::Arc};
use store::{
    Deserialize, IterateParams, U64_LEN, ValueKey,
    roaring::RoaringBitmap,
    write::{
        Archive, ArchiveBytes, BatchBuilder, TaskId, TaskQueueClass, ValueClass,
        key::DeserializeBigEndian, now,
    },
};
use trc::AddContext;
use types::{collection::Collection, field::CalendarEventField};

type QueuedTask = (TaskType, u64);

pub struct EventAlarmPlanner<'x> {
    server: &'x Server,
    account_id: u32,
    now: i64,
    tasks: AlarmTasks,
    pub default_alerts: DefaultAlertsResolver,
}

#[derive(Debug, Default)]
pub enum AlarmTasks {
    #[default]
    None,
    Pending(Vec<u64>),
    Loaded(Vec<(u64, Option<QueuedTask>)>),
}

impl AlarmTasks {
    pub fn pending(mut task_ids: Vec<u64>) -> Self {
        task_ids.sort_unstable();
        task_ids.dedup();
        AlarmTasks::Pending(task_ids)
    }

    pub fn for_chunk(
        account_id: u32,
        chunk: &[u32],
        alarm_ids: &RoaringBitmap,
        archives: &ArchiveChunk,
    ) -> trc::Result<Self> {
        let mut task_ids = Vec::new();
        for &document_id in chunk
            .iter()
            .filter(|document_id| alarm_ids.contains(**document_id))
        {
            if let Some(content) = archives.value(document_id) {
                let content = content
                    .unarchive::<CalendarEventContent>()
                    .caused_by(trc::location!())?;
                task_ids.extend(EventAlarmUsers::task_ids(account_id, document_id, content));
            }
        }
        Ok(AlarmTasks::pending(task_ids))
    }

    fn due(&self, task_id: u64) -> Option<Option<QueuedTask>> {
        match self {
            AlarmTasks::Loaded(tasks) => tasks
                .binary_search_by_key(&task_id, |(id, _)| *id)
                .ok()
                .and_then(|idx| tasks.get(idx))
                .map(|(_, due)| *due),
            AlarmTasks::None | AlarmTasks::Pending(_) => None,
        }
    }

    fn is_pending(&self, task_id: u64) -> bool {
        matches!(self, AlarmTasks::Pending(task_ids) if task_ids.binary_search(&task_id).is_ok())
    }
}

impl<'x> EventAlarmPlanner<'x> {
    pub fn new(server: &'x Server, account_id: u32) -> Self {
        EventAlarmPlanner {
            server,
            account_id,
            now: now() as i64,
            tasks: AlarmTasks::None,
            default_alerts: DefaultAlertsResolver::default(),
        }
    }

    pub fn with_resources(mut self, resources: Arc<GroupwareResources>) -> Self {
        self.default_alerts = DefaultAlertsResolver::with_resources(self.account_id, resources);
        self
    }

    pub fn expect_tasks(&mut self, tasks: AlarmTasks) {
        self.tasks = tasks;
    }

    pub fn now(&self) -> i64 {
        self.now
    }

    pub async fn content_alerts(
        &mut self,
        personal_id: u32,
        content: &CalendarEventContent,
        calendar_ids: impl IntoIterator<Item = u32> + Clone,
    ) -> trc::Result<DefaultAlerts> {
        self.default_alerts
            .resolve_for_content(
                self.server,
                self.account_id,
                personal_id,
                content,
                calendar_ids,
            )
            .await
            .caused_by(trc::location!())
    }

    pub async fn expand(
        &mut self,
        event: &CalendarEvent,
        content: &mut CalendarEventContent,
    ) -> trc::Result<()> {
        self.expand_in(content, event.calendar_ids()).await
    }

    pub async fn expand_in(
        &mut self,
        content: &mut CalendarEventContent,
        calendar_ids: impl IntoIterator<Item = u32> + Clone,
    ) -> trc::Result<()> {
        let owner_default_alerts = self
            .content_alerts(self.account_id, content, calendar_ids)
            .await?;
        self.rebuild_expansion(content, &owner_default_alerts);
        Ok(())
    }

    fn rebuild_expansion(
        &self,
        content: &mut CalendarEventContent,
        owner_default_alerts: &DefaultAlerts,
    ) {
        content.data = CalendarEventData::new_with_default_alerts(
            std::mem::take(&mut content.data.event),
            Tz::Floating,
            self.server.core.groupware.max_ical_instances,
            owner_default_alerts,
        );
    }

    pub async fn expand_changed(
        &mut self,
        event: &CalendarEvent,
        content: &mut CalendarEventContent,
        stored: &ArchivedCalendarEventContent,
    ) -> trc::Result<()> {
        let owner_default_alerts = self
            .content_alerts(self.account_id, content, event.calendar_ids())
            .await?;
        if !content
            .data
            .keep_dates(&stored.data.event, &owner_default_alerts)
        {
            self.rebuild_expansion(content, &owner_default_alerts);
        }
        Ok(())
    }

    pub async fn planned(
        &mut self,
        event: &CalendarEvent,
        content: &CalendarEventContent,
    ) -> trc::Result<EventAlarms> {
        self.planned_in(
            content,
            event.flags,
            &event.calendar_ids().collect::<Vec<_>>(),
        )
        .await
    }

    pub async fn planned_in(
        &mut self,
        content: &CalendarEventContent,
        event_flags: u16,
        calendar_ids: &[u32],
    ) -> trc::Result<EventAlarms> {
        self.next_in(
            &EventAlarmUsers::new(self.account_id, content)?.with_event_flags(event_flags),
            &content.data,
            calendar_ids,
        )
        .await
    }

    pub async fn stored(
        &mut self,
        event: &ArchivedCalendarEvent,
        content: &ArchivedCalendarEventContent,
    ) -> trc::Result<EventAlarms> {
        self.next_in(
            &EventAlarmUsers::new(self.account_id, content)?
                .with_event_flags(event.flags.to_native()),
            &content.data,
            &event.calendar_ids().collect::<Vec<_>>(),
        )
        .await
    }

    pub async fn next_in<D: EventAlarmData + Sync>(
        &mut self,
        users: &EventAlarmUsers,
        data: &D,
        calendar_ids: &[u32],
    ) -> trc::Result<EventAlarms> {
        self.next_from(self.now, users, data, calendar_ids)
            .await
            .caused_by(trc::location!())
    }

    pub async fn next_from<D: EventAlarmData + Sync>(
        &mut self,
        start_time: i64,
        users: &EventAlarmUsers,
        data: &D,
        calendar_ids: &[u32],
    ) -> trc::Result<EventAlarms> {
        let server = self.server;
        let account_id = self.account_id;
        let resolver = &mut self.default_alerts;
        if !server.core.groupware.alarms_enabled || users.is_draft || users.is_empty() {
            return Ok(EventAlarms::default());
        }

        let mut alarms = Vec::new();
        let has_stored_alarms = data.has_stored_alarms();
        for user in users.users() {
            let target_id = user.target.account_id(account_id);
            let defaults = if user.uses_defaults {
                if !resolver
                    .is_subscribed(server, account_id, target_id, calendar_ids.iter().copied())
                    .await?
                {
                    continue;
                }
                resolver
                    .resolve(
                        server,
                        account_id,
                        target_id,
                        true,
                        calendar_ids.iter().copied(),
                        users.with_time,
                    )
                    .await?
            } else {
                let defaults = DefaultAlerts::disabled();
                if !user.source(&defaults).may_have_alarms(has_stored_alarms)
                    || !resolver
                        .is_subscribed(server, account_id, target_id, calendar_ids.iter().copied())
                        .await?
                {
                    continue;
                }
                defaults
            };
            let source = user.source(&defaults);
            let default_tz = if data.needs_default_tz(&source) {
                resolver
                    .time_zone(server, account_id, target_id, calendar_ids.iter().copied())
                    .await?
            } else {
                Tz::Floating
            };
            if let Some(alarm) = data.next_alarm_from(start_time, default_tz, &source) {
                alarms.push(alarm.with_target(user.target));
            }
        }

        Ok(EventAlarms(alarms))
    }

    pub async fn replace(
        &mut self,
        document_id: u32,
        previous: EventAlarms,
        next: EventAlarms,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        if previous == next {
            return Ok(());
        }

        let mut previous = previous.0.into_iter().peekable();
        let mut next = next.0.into_iter().peekable();
        loop {
            let (previous_alarm, next_alarm) = match (previous.peek(), next.peek()) {
                (Some(previous_alarm), Some(next_alarm)) => {
                    match previous_alarm.target.cmp(&next_alarm.target) {
                        Ordering::Equal => (previous.next(), next.next()),
                        Ordering::Less => (previous.next(), None),
                        Ordering::Greater => (None, next.next()),
                    }
                }
                (Some(_), None) => (previous.next(), None),
                (None, Some(_)) => (None, next.next()),
                (None, None) => break,
            };
            self.replace_user_alarm(document_id, previous_alarm, next_alarm, batch)
                .await?;
        }

        Ok(())
    }

    pub(super) async fn replace_user_alarm(
        &mut self,
        document_id: u32,
        previous: Option<CalendarAlarm>,
        next: Option<CalendarAlarm>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        if previous == next {
            return Ok(());
        }
        let Some(target) = next
            .as_ref()
            .or(previous.as_ref())
            .map(|alarm| alarm.target)
        else {
            return Ok(());
        };

        let queued_due = self.queued_due(document_id, target).await?.or_else(|| {
            previous.map(|previous| (previous.task_type(), previous.alarm_time as u64))
        });
        batch
            .with_account_id(self.account_id)
            .with_collection(Collection::CalendarEvent)
            .with_document(document_id);
        if let Some((typ, due)) = queued_due {
            batch.clear_document_task(target.task_id(), typ, due);
        }
        if let Some(next) = next {
            next.write_task(batch)?;
        }

        Ok(())
    }

    pub async fn clear<T>(
        &mut self,
        document_id: u32,
        targets: T,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()>
    where
        T: IntoIterator<Item = AlarmTarget> + Send,
        T::IntoIter: Send,
    {
        for target in targets {
            if let Some((typ, due)) = self.queued_due(document_id, target).await? {
                batch
                    .with_account_id(self.account_id)
                    .with_collection(Collection::CalendarEvent)
                    .with_document(document_id)
                    .clear_document_task(target.task_id(), typ, due);
            }
        }

        Ok(())
    }

    pub async fn queued_due(
        &mut self,
        document_id: u32,
        target: AlarmTarget,
    ) -> trc::Result<Option<QueuedTask>> {
        let task_id = target.task_id().resolve(self.account_id, document_id);
        if self.tasks.is_pending(task_id)
            && let AlarmTasks::Pending(task_ids) = std::mem::take(&mut self.tasks)
        {
            self.tasks = AlarmTasks::Loaded(self.server.queued_tasks_due(task_ids).await?);
        }
        if let Some(due) = self.tasks.due(task_id) {
            return Ok(due);
        }
        self.server.queued_task_due(task_id).await
    }

    pub async fn reschedule(
        &mut self,
        document_id: u32,
        event: &ArchivedCalendarEvent,
        content: Option<Archive<ArchiveBytes>>,
        calendar_ids: &[u32],
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        if event.flags.to_native() & EVENT_HAS_ALARMS == 0 {
            return Ok(());
        }
        let content = match content {
            Some(content) => content,
            None => {
                let Some(content) = self
                    .server
                    .store()
                    .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                        self.account_id,
                        Collection::CalendarEvent,
                        document_id,
                        CalendarEventField::Content,
                    ))
                    .await
                    .caused_by(trc::location!())?
                else {
                    return Ok(());
                };
                content
            }
        };
        let content = content
            .unarchive::<CalendarEventContent>()
            .caused_by(trc::location!())?;
        let users = EventAlarmUsers::new(self.account_id, content)?
            .with_event_flags(event.flags.to_native());
        let previous = self
            .next_in(
                &users,
                &content.data,
                &event.calendar_ids().collect::<Vec<_>>(),
            )
            .await?;
        let next = self.next_in(&users, &content.data, calendar_ids).await?;

        self.replace(document_id, previous, next, batch).await
    }
}

trait QueuedAlarmTasks {
    fn queued_task_due(
        &self,
        task_id: u64,
    ) -> impl Future<Output = trc::Result<Option<QueuedTask>>> + Send;

    fn queued_tasks_due(
        &self,
        task_ids: Vec<u64>,
    ) -> impl Future<Output = trc::Result<Vec<(u64, Option<QueuedTask>)>>> + Send;
}

impl QueuedAlarmTasks for Server {
    async fn queued_task_due(&self, task_id: u64) -> trc::Result<Option<QueuedTask>> {
        self.store()
            .get_value::<Task>(ValueKey::from(ValueClass::TaskQueue(
                TaskQueueClass::Task {
                    id: TaskId::Assigned(task_id),
                },
            )))
            .await
            .map(|task| task.map(|task| (task.object_type(), task.due_timestamp())))
            .caused_by(trc::location!())
    }

    async fn queued_tasks_due(
        &self,
        task_ids: Vec<u64>,
    ) -> trc::Result<Vec<(u64, Option<QueuedTask>)>> {
        if let [task_id] = task_ids.as_slice() {
            let due = self.queued_task_due(*task_id).await?;
            return Ok(vec![(*task_id, due)]);
        }
        let mut tasks = task_ids
            .into_iter()
            .map(|task_id| (task_id, None))
            .collect::<Vec<(u64, Option<QueuedTask>)>>();
        let ranges = tasks
            .iter()
            .map(|(task_id, _)| {
                let key = ValueKey::from(ValueClass::TaskQueue(TaskQueueClass::Task {
                    id: TaskId::Assigned(*task_id),
                }));
                IterateParams::new(key.clone(), key)
            })
            .collect();
        self.store()
            .iterate_many(ranges, |key, value| {
                let task_id = key.deserialize_be_u64(key.len() - U64_LEN)?;
                if let Ok(idx) = tasks.binary_search_by_key(&task_id, |(id, _)| *id)
                    && let Some((_, due)) = tasks.get_mut(idx)
                {
                    let task = <Task as Deserialize>::deserialize(value)?;
                    *due = Some((task.object_type(), task.due_timestamp()));
                }
                Ok(true)
            })
            .await
            .caused_by(trc::location!())?;
        Ok(tasks)
    }
}
