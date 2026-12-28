/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::calendar::alarm::{CalendarAlarm, CalendarAlarmType};
use registry::{
    schema::enums::TaskType,
    schema::structs::{Task, TaskCalendarAlarmEmail, TaskCalendarAlarmNotification, TaskStatus},
    types::{ObjectImpl, datetime::UTCDateTime},
};
use store::write::{
    BatchBuilder, Operation, SetValue, TaskId, TaskQueueClass, ValueClass, ValueOp,
};
use types::id::Id;

impl CalendarAlarm {
    pub fn task(&self, account_id: u32) -> Task {
        match &self.typ {
            CalendarAlarmType::Email {
                event_start,
                event_start_tz,
                event_end,
                event_end_tz,
                recurrence_id,
            } => Task::CalendarAlarmEmail(TaskCalendarAlarmEmail {
                account_id: account_id.into(),
                document_id: Id::default(),
                alarm_id: self.alarm_id.to_task_id(),
                event_id: self.event_id.into(),
                event_end: UTCDateTime::from_timestamp(*event_end),
                event_end_tz: (*event_end_tz).into(),
                event_start: UTCDateTime::from_timestamp(*event_start),
                event_start_tz: (*event_start_tz).into(),
                target_account_id: self.target.sharee_id().map(Id::from),
                recurrence_id: *recurrence_id,
                status: TaskStatus::at(self.alarm_time),
            }),
            CalendarAlarmType::Display { recurrence_id } => {
                Task::CalendarAlarmNotification(TaskCalendarAlarmNotification {
                    account_id: account_id.into(),
                    document_id: Id::default(),
                    alarm_id: self.alarm_id.to_task_id(),
                    event_id: self.event_id.into(),
                    recurrence_id: *recurrence_id,
                    target_account_id: self.target.sharee_id().map(Id::from),
                    status: TaskStatus::at(self.alarm_time),
                })
            }
        }
    }

    pub fn build_write_ops(&self, account_id: u32, document_id: u32) -> [Operation; 2] {
        let mut task = self.task(account_id);
        task.set_document_id(Id::from(document_id));
        let id = TaskId::Assigned(self.target.task_id().resolve(account_id, document_id));
        [
            Operation::Value {
                class: ValueClass::TaskQueue(TaskQueueClass::Due {
                    id,
                    typ: task.object_type(),
                    due: self.alarm_time as u64,
                }),
                op: ValueOp::Set(SetValue::Fixed(Vec::new())),
            },
            Operation::Value {
                class: ValueClass::TaskQueue(TaskQueueClass::Task { id }),
                op: ValueOp::Set(SetValue::Fixed(task.to_pickled_vec())),
            },
        ]
    }

    pub fn write_task(&self, batch: &mut BatchBuilder) -> trc::Result<()> {
        let account_id = batch.last_account_id().ok_or_else(|| {
            trc::StoreEvent::UnexpectedError
                .caused_by(trc::location!())
                .ctx(trc::Key::Reason, "No account is set for an alarm task.")
        })?;
        batch.schedule_document_task(self.target.task_id(), self.task(account_id))?;
        Ok(())
    }

    pub fn task_type(&self) -> TaskType {
        match self.typ {
            CalendarAlarmType::Email { .. } => TaskType::CalendarAlarmEmail,
            CalendarAlarmType::Display { .. } => TaskType::CalendarAlarmNotification,
        }
    }
}
