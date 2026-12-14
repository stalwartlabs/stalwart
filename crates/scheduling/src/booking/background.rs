/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::push_history;
use super::{
    commit::{BookerDelivery, EmailSite},
    lease::BookingLease,
    notify::{Change, ChangeActor, NoticeContext},
    plan::secs,
};
use crate::{
    Scheduler,
    api::ApiError,
    codes::CodeTarget,
    objects::{Loaded, Saved, Written},
    tasks::TaskOutcome,
};
use common::auth::link_token::LinkToken;
use registry::{
    schema::{
        enums::{BookingActor, BookingHistoryAction, BookingStatus, TaskBookingTimeoutKind},
        prelude::{ObjectType, Property},
        structs::{
            Booking, BookingCancellation, BookingHistoryEntry, BookingPage, BookingProfile,
            PublicOptOut, Task, TaskBookingMessage, TaskBookingTimeout, TaskStatus,
        },
    },
    types::datetime::UTCDateTime,
};
use store::write::now;

pub(super) struct Context {
    pub page: Loaded<BookingPage>,
    pub profile: Loaded<BookingProfile>,
    pub email_site: EmailSite,
}

impl Scheduler<'_> {
    pub(crate) async fn run_booking_timeout(
        &self,
        task: &TaskBookingTimeout,
    ) -> trc::Result<TaskOutcome> {
        let Some(booking) = self.load::<Booking>(task.document_id).await? else {
            return Ok(TaskOutcome::Obsolete("Booking no longer exists"));
        };
        let expected = match task.timeout {
            TaskBookingTimeoutKind::Verification => BookingStatus::AwaitingVerification,
            TaskBookingTimeoutKind::Approval => BookingStatus::AwaitingApproval,
            TaskBookingTimeoutKind::Reschedule => BookingStatus::RescheduleRequested,
        };
        if booking.object.status != expected {
            return Ok(TaskOutcome::Obsolete("Booking status changed"));
        }
        let Some(context) = self.task_context(&booking.object).await? else {
            return Ok(TaskOutcome::Obsolete("Booking page no longer exists"));
        };

        let booking_id = booking.id;
        let mut updated = booking.object.clone();
        let at = UTCDateTime::from_timestamp(now() as i64);
        let change = if task.timeout == TaskBookingTimeoutKind::Reschedule {
            updated.status = BookingStatus::Cancelled;
            updated.cancellation = Some(BookingCancellation {
                at,
                by: BookingActor::System,
                reason: None,
                message: None,
            });
            Change::Cancelled
        } else {
            updated.status = BookingStatus::Expired;
            Change::Expired
        };
        push_history(
            &mut updated.history,
            BookingHistoryEntry {
                at,
                actor: BookingActor::System,
                action: if change == Change::Expired {
                    BookingHistoryAction::Expired
                } else {
                    BookingHistoryAction::Cancelled
                },
                account_id: None,
                note: None,
            },
        );
        let written = if task.timeout != TaskBookingTimeoutKind::Verification {
            updated.purge_at = self.purge_at(&context.page.object, &updated);
            self.save(booking, updated).await?
        } else {
            self.retire_booking(&context.page, booking, updated, at.timestamp())
                .await?
        };
        let Written {
            saved: Saved::Done,
            old: previous,
            new: updated,
        } = written
        else {
            return Err(trc::StoreEvent::AssertValueFailed
                .into_err()
                .details("Booking changed while expiring it")
                .caused_by(trc::location!()));
        };
        trc::event!(
            Scheduling(trc::SchedulingEvent::BookingExpired),
            AccountId = updated.account_id.document_id(),
            Id = booking_id.id(),
        );
        if task.timeout == TaskBookingTimeoutKind::Verification {
            self.clear_code(CodeTarget::Booking(booking_id)).await;
            return Ok(TaskOutcome::Done(Vec::new()));
        }
        let cancel_ics = self
            .cancel_ics(&context.page.object, &context.email_site, &previous)
            .await;
        self.detach_event(
            &context.page,
            &context.email_site,
            &previous,
            booking_id,
            BookerDelivery::Notice,
        )
        .await;
        self.end_room(context.page.id, &previous, booking_id, now() as i64)
            .await;
        let tz = self
            .page_tz(&context.profile.object, &context.page.object)
            .await?;
        let config = &self.core.groupware.scheduling.booking;
        self.notify_change(
            &NoticeContext {
                page: &context.page.object,
                profile: &context.profile.object,
                email_site: &context.email_site,
                booking: &updated,
                tz,
                from_local_part: &config.from_local_part,
                from_name: config.from_name.as_deref(),
            },
            change,
            ChangeActor::System,
            None,
            cancel_ics.as_deref().map(|ics| ("CANCEL", ics)).as_slice(),
        )
        .await;
        Ok(TaskOutcome::Done(Vec::new()))
    }

    pub(crate) async fn run_booking_reminder(
        &self,
        task: &TaskBookingMessage,
    ) -> trc::Result<TaskOutcome> {
        let Some(booking) = self.load::<Booking>(task.document_id).await? else {
            return Ok(TaskOutcome::Obsolete("Booking no longer exists"));
        };
        let Some(context) = self.task_context(&booking.object).await? else {
            return Ok(TaskOutcome::Obsolete("Booking page no longer exists"));
        };
        let booking = self
            .reconcile_booking(
                booking,
                Some(&context.page.object),
                now(),
                BookingLease::Acquire,
            )
            .await?;
        let start = booking.object.start.timestamp();
        if booking.object.status != BookingStatus::Confirmed || start != task.start.timestamp() {
            return Ok(TaskOutcome::Obsolete("Booking changed"));
        }
        if start <= now() as i64 {
            return Ok(TaskOutcome::Obsolete("Booking already started"));
        }
        let page = &context.page.object;
        let Some(reminder) = page
            .reminders
            .values()
            .find(|reminder| reminder.key == task.reminder)
        else {
            return Ok(TaskOutcome::Obsolete("Reminder no longer exists"));
        };
        let due = start - secs(reminder.offset.as_secs());

        let mut opted_out = Vec::new();
        for email in std::iter::once(&booking.object.booker_email)
            .chain(booking.object.guests.iter())
            .chain(reminder.extra_recipients.iter())
        {
            if self.is_opted_out(email).await? {
                opted_out.push(email.clone());
            }
        }
        let manage = self.link_cipher().ok().and_then(|cipher| {
            LinkToken::Manage {
                booking_id: booking.id.id(),
                generation: booking.object.generation,
            }
            .encode(cipher)
        });
        let tz = self.page_tz(&context.profile.object, page).await?;
        let config = &self.core.groupware.scheduling.booking;
        self.send_reminder(
            &NoticeContext {
                page,
                profile: &context.profile.object,
                email_site: &context.email_site,
                booking: &booking.object,
                tz,
                from_local_part: &config.from_local_part,
                from_name: config.from_name.as_deref(),
            },
            reminder,
            manage.as_deref(),
            &opted_out,
        )
        .await;

        let current = now() as i64;
        let next = page
            .reminders
            .values()
            .map(|reminder| (start - secs(reminder.offset.as_secs()), reminder))
            .filter(|(next_due, _)| *next_due > due && *next_due > current)
            .min_by_key(|(next_due, _)| *next_due)
            .map(|(next_due, reminder)| {
                Task::BookingMessage(TaskBookingMessage {
                    reminder: reminder.key.clone(),
                    start: booking.object.start,
                    account_id: task.account_id,
                    document_id: task.document_id,
                    status: TaskStatus::at(next_due),
                })
            });
        Ok(TaskOutcome::Done(next.into_iter().collect()))
    }

    pub(super) async fn task_context(&self, booking: &Booking) -> trc::Result<Option<Context>> {
        let Some(page_id) = booking.page_id else {
            return Ok(None);
        };
        let Some(page) = self.load::<BookingPage>(page_id).await? else {
            return Ok(None);
        };
        let Some(profile) = self.profile_of_account(page.object.account_id).await? else {
            return Ok(None);
        };
        let email_site = match self.email_site_of(&profile.object).await {
            Ok(email_site) => email_site,
            Err(ApiError::Server(err)) => return Err(err),
            Err(_) => return Ok(None),
        };
        Ok(Some(Context {
            page,
            profile,
            email_site,
        }))
    }

    async fn is_opted_out(&self, email: &str) -> trc::Result<bool> {
        let Some(id) = self
            .registry()
            .primary_key(
                ObjectType::PublicOptOut.into(),
                Property::Email,
                email.to_ascii_lowercase().into_bytes(),
            )
            .await?
        else {
            return Ok(false);
        };
        Ok(self
            .load::<PublicOptOut>(id.id())
            .await?
            .is_some_and(|opt_out| opt_out.object.bookings))
    }
}
