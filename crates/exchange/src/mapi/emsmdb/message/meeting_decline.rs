/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::save::meeting_message;
use crate::{
    groupware_write::{
        MeetingError, MeetingReply, MeetingResponse, UnchangedReply, respond_to_meeting, uid_events,
    },
    identity::DirectoryRef,
    mapi::emsmdb::resolve::bag_principal,
};
use common::{Server, auth::AccessToken};
use exchange_proto::{
    convert::{
        ical::{
            MeetingMessage, ParticipationError, RecurrenceId, meeting_instance,
            meeting_instance_date, meeting_uid,
        },
        model::{MessageContent, PropBag},
    },
    ids::entryid::EntryId,
    mapi::prop::{OwnedPropValue, PropKeyRef, PropTag, PropType, tags},
};
use groupware::{
    cache::GroupwareCache,
    calendar::event::writer::{EventWriteError, EventWriter, ItipMode},
    write::WriteContext,
};
use jiff::civil::Date;
use trc::AddContext;
use types::collection::SyncCollection;

const ADDRESS_TYPE_SMTP: &str = "SMTP";

#[derive(Debug)]
pub(super) enum Representing {
    Mailbox,
    Principal(DirectoryRef),
    Smtp(String),
    Unknown,
}

#[derive(Debug)]
pub(super) struct DeclinedMeeting {
    uid: String,
    instance: Option<RecurrenceId>,
    occurrence_date: Option<Date>,
    representing: Representing,
}

struct PersonTags {
    address_type: PropTag,
    email: PropTag,
    entry_id: PropTag,
    smtp: PropTag,
}

const SENT_REPRESENTING: PersonTags = PersonTags {
    address_type: tags::SENT_REPRESENTING_ADDRESS_TYPE,
    email: tags::SENT_REPRESENTING_EMAIL_ADDRESS,
    entry_id: tags::SENT_REPRESENTING_ENTRY_ID,
    smtp: tags::SENT_REPRESENTING_SMTP_ADDRESS,
};
const SENDER: PersonTags = PersonTags {
    address_type: tags::SENDER_ADDRESS_TYPE,
    email: tags::SENDER_EMAIL_ADDRESS,
    entry_id: tags::SENDER_ENTRY_ID,
    smtp: tags::SENDER_SMTP_ADDRESS,
};

impl Representing {
    pub(super) fn of(props: &PropBag) -> Self {
        Self::person(props, &SENT_REPRESENTING)
    }

    pub(super) fn sender_of(props: &PropBag) -> Self {
        Self::person(props, &SENDER)
    }

    fn person(props: &PropBag, person: &PersonTags) -> Self {
        if let Some(principal) =
            bag_principal(props, person.address_type, person.email, person.entry_id)
        {
            return Representing::Principal(principal);
        }
        let unicode = |tag: PropTag| match props.get(PropKeyRef::Tag(tag.id()), PropType::Unicode) {
            Some(OwnedPropValue::Unicode(value)) => Some(&value[..]),
            _ => None,
        };
        let smtp = unicode(person.smtp).or_else(|| {
            unicode(person.address_type)
                .filter(|kind| kind.eq_ignore_ascii_case(ADDRESS_TYPE_SMTP))
                .and_then(|_| unicode(person.email))
        });
        if let Some(smtp) = smtp {
            Representing::Smtp(smtp.to_owned())
        } else if let Some(smtp) = one_off_smtp(props, person.entry_id) {
            Representing::Smtp(smtp)
        } else if [person.entry_id, person.email]
            .into_iter()
            .any(|tag| props.get_any(PropKeyRef::Tag(tag.id())).is_some())
        {
            Representing::Unknown
        } else {
            Representing::Mailbox
        }
    }

    pub(super) fn is_owner(&self, account_id: u32, addresses: &[String]) -> bool {
        match self {
            Representing::Mailbox => true,
            Representing::Principal(DirectoryRef::Account(id)) => *id == account_id,
            Representing::Smtp(smtp) => addresses
                .iter()
                .any(|address| address.eq_ignore_ascii_case(smtp)),
            Representing::Principal(_) | Representing::Unknown => false,
        }
    }
}

fn one_off_smtp(props: &PropBag, entry_id: PropTag) -> Option<String> {
    let Some(OwnedPropValue::Binary(bytes)) =
        props.get(PropKeyRef::Tag(entry_id.id()), PropType::Binary)
    else {
        return None;
    };
    match EntryId::decode(bytes).ok()? {
        EntryId::OneOff(id) if id.address_type.eq_ignore_ascii_case(ADDRESS_TYPE_SMTP) => {
            Some(id.email.into_owned())
        }
        _ => None,
    }
}

impl DeclinedMeeting {
    pub(super) fn of(content: &MessageContent) -> Option<Self> {
        if meeting_message(content)? != MeetingMessage::Declined {
            return None;
        }
        Some(DeclinedMeeting {
            uid: meeting_uid(&content.props)?.into_owned(),
            instance: meeting_instance(&content.props).ok().flatten(),
            occurrence_date: meeting_instance_date(&content.props),
            representing: Representing::of(&content.props),
        })
    }

    pub(super) async fn apply(
        self,
        server: &Server,
        access_token: &AccessToken,
        account_id: u32,
    ) -> trc::Result<()> {
        match self.representing {
            Representing::Mailbox | Representing::Smtp(_) => {}
            Representing::Principal(DirectoryRef::Account(id)) if id == account_id => {}
            Representing::Principal(_) | Representing::Unknown => return Ok(()),
        }
        let resources = server
            .fetch_groupware_resources(account_id, account_id, SyncCollection::Calendar)
            .await
            .caused_by(trc::location!())?;
        let mut candidates = uid_events(&resources, &self.uid).peekable();
        if candidates.peek().is_none() {
            return Ok(());
        }
        let account_info = server
            .account_info(account_id)
            .await
            .caused_by(trc::location!())?;
        if !self
            .representing
            .is_owner(account_id, account_info.addresses())
        {
            return Ok(());
        }
        let writer = EventWriter::new(WriteContext {
            server,
            access_token,
            account_id,
            resources: &resources,
            account_info: &account_info,
        });
        for (calendar_id, document_id) in candidates {
            let response = MeetingResponse {
                calendar_id,
                document_id,
                instance: self.instance,
                occurrence_date: self.occurrence_date,
                reply: MeetingReply::Decline,
                note: "",
                itip: ItipMode::Suppress,
                unchanged: UnchangedReply::Ignore,
                proposal: None,
            };
            match respond_to_meeting(&writer, response)
                .await
                .caused_by(trc::location!())?
            {
                Err(
                    MeetingError::Participation(
                        ParticipationError::Organizer | ParticipationError::NotAttendee,
                    )
                    | MeetingError::Write(EventWriteError::NotFound),
                ) => {}
                Ok(_) => return Ok(()),
                Err(err) => {
                    trc::event!(
                        Calendar(trc::CalendarEvent::ItipMessageError),
                        AccountId = account_id,
                        DocumentId = document_id,
                        Details = "MAPI declined meeting not applied to the calendar",
                        Reason = format!("{err:?}"),
                    );
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}
