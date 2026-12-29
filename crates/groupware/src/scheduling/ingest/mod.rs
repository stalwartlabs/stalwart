/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod ingestor;
pub(super) mod merge;
mod stored;

pub(super) use stored::StoredEventCopy;

use crate::{
    calendar::CalendarEventContent,
    is_same_mailbox,
    scheduling::{
        ItipError, ItipMessage, inbound::merge::ICalendarMerge, ingest::ingestor::ItipIngestor,
    },
    strip_mailto_scheme,
};
use calcard::icalendar::{
    ArchivedICalendarProperty, ICalendar, ICalendarMethod, ICalendarParameterName,
};
use common::{Server, auth::AccountInfo};
use std::{ops::RangeInclusive, time::Duration};
use store::{
    ValueKey,
    rand::{self, RngExt},
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{collection::Collection, field::CalendarEventField};

const MAX_WRITE_ATTEMPTS: usize = 3;

const WRITE_RETRY_BACKOFF_MS: RangeInclusive<u64> = 1..=15;

pub(super) struct WriteAttempts(usize);

impl WriteAttempts {
    pub(super) fn new() -> Self {
        WriteAttempts(1)
    }

    pub(super) async fn retries(&mut self, err: &trc::Error) -> bool {
        if !err.is_assertion_failure() || self.0 >= MAX_WRITE_ATTEMPTS {
            return false;
        }
        self.0 += 1;
        let backoff = rand::rng().random_range(WRITE_RETRY_BACKOFF_MS);
        tokio::time::sleep(Duration::from_millis(backoff)).await;
        true
    }
}

#[cfg(stalwart_tests)]
pub static ITIP_MERGE_BARRIER: std::sync::Mutex<Option<std::sync::Arc<tokio::sync::Barrier>>> =
    std::sync::Mutex::new(None);

pub enum ItipIngestError {
    Message(ItipError),
    Internal(trc::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItipOrigin {
    Submission,
    Delivery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItipAutoAdd {
    Policy,
    Consented,
}

pub trait ItipIngest: Sync + Send {
    fn itip_ingest(
        &self,
        account_info: &AccountInfo,
        sender: &str,
        origin: ItipOrigin,
        recipient: &str,
        itip_message: &str,
    ) -> impl Future<Output = Result<Option<ItipMessage<ICalendar>>, ItipIngestError>> + Send {
        self.itip_ingest_with(
            account_info,
            sender,
            origin,
            recipient,
            itip_message,
            ItipAutoAdd::Policy,
        )
    }

    fn itip_ingest_with(
        &self,
        account_info: &AccountInfo,
        sender: &str,
        origin: ItipOrigin,
        recipient: &str,
        itip_message: &str,
        auto_add: ItipAutoAdd,
    ) -> impl Future<Output = Result<Option<ItipMessage<ICalendar>>, ItipIngestError>> + Send;

    fn itip_updates_known_event(
        &self,
        account_id: u32,
        sender: &str,
        recipient: &str,
        itip_message: &str,
    ) -> impl Future<Output = trc::Result<bool>> + Send;
}

impl ItipIngest for Server {
    async fn itip_updates_known_event(
        &self,
        account_id: u32,
        sender: &str,
        recipient: &str,
        itip_message: &str,
    ) -> trc::Result<bool> {
        let Ok(itip) = ICalendar::parse(itip_message) else {
            return Ok(false);
        };
        let from_organizer = match itip.itip_method() {
            Ok(ICalendarMethod::Request | ICalendarMethod::Cancel) => true,
            Ok(ICalendarMethod::Reply | ICalendarMethod::Counter | ICalendarMethod::Refresh) => {
                false
            }
            _ => return Ok(false),
        };
        let Some(uid) = itip.uids().next() else {
            return Ok(false);
        };
        let Some(document_id) = self
            .document_ids_matching(
                account_id,
                Collection::CalendarEvent,
                CalendarEventField::Uid,
                uid.as_bytes(),
            )
            .await
            .caused_by(trc::location!())?
            .iter()
            .next()
        else {
            return Ok(false);
        };
        let Some(content) = self
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                account_id,
                Collection::CalendarEvent,
                document_id,
                CalendarEventField::Content,
            ))
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(false);
        };
        let content = content
            .unarchive::<CalendarEventContent>()
            .caused_by(trc::location!())?;

        let organizer_address = if from_organizer { sender } else { recipient };
        let mut organizer_matches = None;
        let mut sender_is_attendee = false;
        let mut delegated_by_recipient = false;
        for entry in content
            .data
            .event
            .components
            .iter()
            .filter(|component| component.component_type.is_scheduling_object())
            .flat_map(|component| component.entries.iter())
        {
            let is_organizer = match entry.name {
                ArchivedICalendarProperty::Organizer => true,
                ArchivedICalendarProperty::Attendee => false,
                _ => continue,
            };
            let Some(address) = entry
                .values
                .first()
                .and_then(|value| value.as_text())
                .map(strip_mailto_scheme)
            else {
                continue;
            };
            if is_organizer {
                let matches = is_same_mailbox(address, organizer_address);
                if from_organizer && !matches {
                    return Ok(false);
                }
                organizer_matches = Some(organizer_matches.unwrap_or(true) && matches);
            } else if !from_organizer && is_same_mailbox(address, sender) {
                sender_is_attendee = true;
                delegated_by_recipient |= entry
                    .parameters(&ICalendarParameterName::DelegatedFrom)
                    .filter_map(|value| value.as_text())
                    .any(|value| is_same_mailbox(strip_mailto_scheme(value), recipient));
            }
        }

        let organizer_matches = organizer_matches == Some(true);
        Ok(if from_organizer {
            organizer_matches
        } else {
            sender_is_attendee && (organizer_matches || delegated_by_recipient)
        })
    }

    async fn itip_ingest_with(
        &self,
        account_info: &AccountInfo,
        sender: &str,
        origin: ItipOrigin,
        recipient: &str,
        itip_message: &str,
        auto_add: ItipAutoAdd,
    ) -> Result<Option<ItipMessage<ICalendar>>, ItipIngestError> {
        ItipIngestor {
            server: self,
            account_info,
            sender,
            origin,
            recipient,
            itip_message,
            auto_add,
        }
        .ingest()
        .await
    }
}

impl From<ItipError> for ItipIngestError {
    fn from(err: ItipError) -> Self {
        ItipIngestError::Message(err)
    }
}

impl From<trc::Error> for ItipIngestError {
    fn from(err: trc::Error) -> Self {
        match err.event_type() {
            trc::EventType::Limit(trc::LimitEvent::Quota) => {
                ItipIngestError::Message(ItipError::QuotaExceeded)
            }
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            trc::EventType::Limit(trc::LimitEvent::TenantQuota) => {
                ItipIngestError::Message(ItipError::QuotaExceeded)
            }
            // SPDX-SnippetEnd
            _ => ItipIngestError::Internal(err),
        }
    }
}
