/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::Scheduler;
use common::{Server, network::ServerInstance};
use registry::schema::structs::{Task, TaskBookingMessage, TaskBookingTimeout, TaskPollMessage};
use std::sync::Arc;

#[derive(Debug)]
pub enum TaskOutcome {
    Done(Vec<Task>),
    Obsolete(&'static str),
}

pub trait SchedulingTasks: Sync + Send {
    fn booking_message(
        &self,
        task: &TaskBookingMessage,
        server_instance: Arc<ServerInstance>,
    ) -> impl Future<Output = trc::Result<TaskOutcome>> + Send;

    fn booking_timeout(
        &self,
        task: &TaskBookingTimeout,
        server_instance: Arc<ServerInstance>,
    ) -> impl Future<Output = trc::Result<TaskOutcome>> + Send;

    fn poll_message(
        &self,
        task: &TaskPollMessage,
        server_instance: Arc<ServerInstance>,
    ) -> impl Future<Output = trc::Result<TaskOutcome>> + Send;
}

impl SchedulingTasks for Server {
    async fn booking_message(
        &self,
        task: &TaskBookingMessage,
        _server_instance: Arc<ServerInstance>,
    ) -> trc::Result<TaskOutcome> {
        Scheduler(self).run_booking_reminder(task).await
    }

    async fn booking_timeout(
        &self,
        task: &TaskBookingTimeout,
        _server_instance: Arc<ServerInstance>,
    ) -> trc::Result<TaskOutcome> {
        Scheduler(self).run_booking_timeout(task).await
    }

    async fn poll_message(
        &self,
        task: &TaskPollMessage,
        _server_instance: Arc<ServerInstance>,
    ) -> trc::Result<TaskOutcome> {
        Box::pin(Scheduler(self).run_poll_task(task)).await
    }
}
