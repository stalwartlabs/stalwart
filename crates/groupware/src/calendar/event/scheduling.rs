/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    calendar::{
        CalendarEvent, CalendarEventContent,
        event::writer::{
            EventWriteError, EventWriteResult, ItipMode, SchedulingPrecondition, WriteRefusal,
        },
        identity::ICalendarOrigin,
    },
    scheduling::{
        ItipError, ItipMessage, ItipMessages,
        itip::ICalendarItip,
        recipient::RecipientPolicy,
        send_status::ItipSendStatus,
        sender::{AnnouncedUpdates, ItipSender},
    },
    write::WriteContext,
};
use calcard::icalendar::ICalendar;
use compact_str::ToCompactString;

pub enum ItipDispatch<'y> {
    Except {
        mode: ItipMode,
        skip: &'y [String],
        guests: GuestView,
    },
    Counter(ItipMessages),
    Strict {
        mode: ItipMode,
        guests: GuestView,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestView {
    Full,
    Filtered,
}

pub(super) enum ScheduledChange<'y> {
    Created,
    Personal,
    Updated {
        previous: &'y ICalendar,
        previous_end: i64,
    },
}

pub(super) struct Scheduled {
    pub(super) messages: Option<ItipMessages>,
    pub(super) changes_content: bool,
}

impl From<ItipMode> for ItipDispatch<'_> {
    fn from(mode: ItipMode) -> Self {
        ItipDispatch::Except {
            mode,
            skip: &[],
            guests: GuestView::Full,
        }
    }
}

impl From<ItipMessage<ICalendar>> for ItipDispatch<'_> {
    fn from(counter: ItipMessage<ICalendar>) -> Self {
        ItipDispatch::Counter(ItipMessages::new(vec![counter]))
    }
}

impl Default for ItipDispatch<'_> {
    fn default() -> Self {
        ItipDispatch::from(ItipMode::default())
    }
}

impl ItipDispatch<'_> {
    pub fn sends_itip(&self) -> bool {
        matches!(self, ItipDispatch::Except { mode, .. } if mode.sends())
    }

    pub(super) fn filter_guests(&mut self) {
        if let ItipDispatch::Except { guests, .. } | ItipDispatch::Strict { guests, .. } = self {
            *guests = GuestView::Filtered;
        }
    }

    pub(super) fn schedule(
        self,
        ctx: &WriteContext<'_>,
        document_id: Option<u32>,
        event: &mut CalendarEvent,
        content: &mut CalendarEventContent,
        change: ScheduledChange<'_>,
    ) -> EventWriteResult<Scheduled> {
        if let ScheduledChange::Updated { .. } = &change
            && let Some(schedule_tag) = &mut event.schedule_tag
        {
            *schedule_tag += 1;
        }
        let range_end = content.data.event_range_end();
        let ical = &mut content.data.event;
        let (mode, skip, is_strict, guests) = match self {
            ItipDispatch::Except { mode, skip, guests } => (mode, skip, false, guests),
            ItipDispatch::Strict { mode, guests } => (mode, &[] as &[String], true, guests),
            ItipDispatch::Counter(counter) => {
                return Ok(Scheduled {
                    messages: Some(counter),
                    changes_content: ical.strip_force_send(),
                });
            }
        };
        let (previous, range_end) = match change {
            ScheduledChange::Created => (None, range_end),
            ScheduledChange::Updated {
                previous,
                previous_end,
            } => (Some(previous), range_end.max(previous_end)),
            ScheduledChange::Personal => {
                return Ok(Scheduled {
                    messages: None,
                    changes_content: ical.strip_force_send(),
                });
            }
        };
        let status = if mode.sends() {
            ItipSendStatus::resolve(ctx.server, ctx.access_token, ctx.account_info, range_end)
        } else {
            ItipSendStatus::NotRequested
        };
        let log_unsent = |reason: trc::Value| {
            trc::event!(
                Calendar(trc::CalendarEvent::ItipMessageError),
                AccountId = ctx.account_id,
                DocumentId = document_id,
                Reason = reason,
            );
        };
        if !status.is_send() {
            if let Some(reason) = status.reason() {
                if is_strict && status.is_denied() {
                    return Err(WriteRefusal::SchedulingDenied(reason).into());
                }
                log_unsent(reason.into());
            }
            return Ok(Scheduled {
                messages: None,
                changes_content: ical.strip_force_send(),
            });
        }

        let addresses = ctx.account_info.addresses();
        if is_strict && let Some(address) = ical.unreachable_recipient(addresses) {
            return Err(WriteRefusal::UnreachableRecipient(address.to_string()).into());
        }
        let sender = ItipSender::new(
            addresses,
            RecipientPolicy::new(&ctx.server.core.groupware, event.flags),
        )
        .with_updates(if is_strict {
            AnnouncedUpdates::EverySequence
        } else {
            AnnouncedUpdates::SchedulingProperties
        });
        let mut result = match (previous, event.schedule_tag) {
            (Some(previous), Some(_)) => sender.update(ical, previous),
            (Some(previous), None) => sender.unscheduled_update(ical, previous),
            (None, _) => match sender.create(ical) {
                Err(ItipError::NotOrganizer) if is_strict => sender.attendee_create(ical),
                result => result,
            },
        };
        let is_filtered = guests == GuestView::Filtered;
        if let (ItipMode::SendToChanged, Some(previous)) = (mode, previous)
            && (event.schedule_tag.is_some() || !is_filtered)
        {
            result = result.and_then(|messages| sender.retain_changed(messages, previous, ical));
        }

        let mut changes_content = !matches!(result, Err(ItipError::NoSchedulingInfo));
        let messages = match result {
            Ok(messages) => {
                let recipients = messages
                    .iter()
                    .map(|message| message.to.len())
                    .sum::<usize>();
                if recipients >= ctx.server.core.groupware.itip_outbound_max_recipients {
                    return Err(EventWriteError::TooManyRecipients);
                }
                let is_organizer = messages
                    .last()
                    .is_some_and(|message| message.from_organizer);
                if event.schedule_tag.is_none() && (is_organizer || !is_filtered) {
                    event.schedule_tag = Some(1);
                }
                ItipMessages::new_except(messages, skip)
            }
            Err(err) => {
                if (!is_strict || err.is_jmap_error())
                    && let Some(precondition) = SchedulingPrecondition::of(&err)
                {
                    return Err(EventWriteError::Scheduling(precondition, err));
                }
                let is_nothing_to_send = matches!(err, ItipError::NothingToSend);
                if !(is_strict && mode == ItipMode::SendToChanged && is_nothing_to_send) {
                    log_unsent(err.to_compact_string().into());
                }
                if !matches!(err, ItipError::NoSchedulingInfo) {
                    ical.strip_force_send();
                }
                if event.schedule_tag.is_none()
                    && is_filtered
                    && is_nothing_to_send
                    && ical.is_origin(addresses)
                {
                    event.schedule_tag = Some(1);
                }
                None
            }
        };
        if !is_strict {
            changes_content |= ical.set_unreachable_status(addresses);
        }

        Ok(Scheduled {
            messages,
            changes_content,
        })
    }
}
