/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{EventFailure, EventSet};
use crate::calendar_event::error::EventRejection;
use groupware::calendar::{
    EVENT_DRAFT,
    event::{
        scheduling::{GuestView, ItipDispatch},
        writer::{EventWriteError, ItipMode, WriteRefusal},
    },
};
use jmap_proto::error::set::SetError;

impl EventSet<'_> {
    pub(super) fn itip_dispatch(
        &self,
        event_flags: u16,
        mode: ItipMode,
        guests: GuestView,
    ) -> ItipDispatch<'static> {
        ItipDispatch::Strict {
            mode: if self.send_scheduling_messages && event_flags & EVENT_DRAFT == 0 {
                mode
            } else {
                ItipMode::Suppress
            },
            guests,
        }
    }

    pub(super) fn write_failure(
        &self,
        err: EventWriteError,
        hides_participants: bool,
    ) -> EventFailure {
        match err {
            EventWriteError::Store(err) => err.into(),
            EventWriteError::Refused(WriteRefusal::OverQuota) => SetError::over_quota().into(),
            EventWriteError::Refused(WriteRefusal::SchedulingDenied(reason)) => {
                EventRejection::SchedulingDenied(reason).into()
            }
            EventWriteError::Refused(WriteRefusal::UnreachableRecipient(address)) => {
                EventRejection::UnreachableRecipient(
                    (!hides_participants || self.identities.contains(&address)).then_some(address),
                )
                .into()
            }
            EventWriteError::TooManyRecipients => EventRejection::TooManyRecipients.into(),
            EventWriteError::Scheduling(_, err) => {
                EventRejection::Scheduling(if hides_participants {
                    "The scheduling messages could not be built.".into()
                } else {
                    err.to_string().into()
                })
                .into()
            }
            err => trc::StoreEvent::UnexpectedError
                .into_err()
                .reason(format_args!("{err:?}"))
                .caused_by(trc::location!())
                .into(),
        }
    }
}
