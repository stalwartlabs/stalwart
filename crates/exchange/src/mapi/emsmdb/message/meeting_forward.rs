/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{event_files::file_data, meeting_decline::Representing, save::meeting_message};
use crate::{
    folders::SpecialFolder,
    identity::DirectoryRef,
    mapi::emsmdb::{
        access::RopWrite,
        execute::{RopContext, RopError},
        folder::stored_mailbox,
        state::MessageObject,
    },
};
use calcard::icalendar::ICalendar;
use common::Server;
use exchange_proto::{
    convert::{
        ical::{
            MeetingMessage, event_text, forwarded_event, invited_address, meeting_instance,
            meeting_instance_date, meeting_occurrence, meeting_uid, request,
        },
        mime::mime_tag,
        model::{Attachment, MessageContent, PropBag},
    },
    mapi::prop::{PropKeyRef, PropTag, tags},
};
use trc::AddContext;

const CALENDAR_TYPE: &str = "text/calendar";
const SENT_REPRESENTING: [PropTag; 6] = [
    tags::SENT_REPRESENTING_ENTRY_ID,
    tags::SENT_REPRESENTING_NAME,
    tags::SENT_REPRESENTING_SEARCH_KEY,
    tags::SENT_REPRESENTING_ADDRESS_TYPE,
    tags::SENT_REPRESENTING_EMAIL_ADDRESS,
    tags::SENT_REPRESENTING_SMTP_ADDRESS,
];

impl Representing {
    fn forwarded(props: &PropBag, account_id: u32, addresses: &[String]) -> Option<Self> {
        let representing = Representing::of(props);
        (!representing.is_owner(account_id, addresses)
            && Representing::sender_of(props).is_owner(account_id, addresses))
        .then_some(representing)
    }

    async fn is_address(&self, server: &Server, address: &str) -> trc::Result<bool> {
        Ok(match self {
            Representing::Smtp(smtp) => smtp.eq_ignore_ascii_case(address),
            Representing::Principal(DirectoryRef::Account(id)) => {
                server
                    .account_id_from_email(address, true)
                    .await
                    .caused_by(trc::location!())?
                    == Some(*id)
            }
            Representing::Principal(_) | Representing::Mailbox | Representing::Unknown => false,
        })
    }
}

pub(super) fn prepare_forward(content: &mut MessageContent) {
    for tag in SENT_REPRESENTING {
        content.props.remove_any(PropKeyRef::Tag(tag.id()));
    }
    if let Some(uid) = meeting_uid(&content.props) {
        content
            .attachments
            .retain(|attachment| !repeats_meeting(attachment, &uid));
    }
}

fn repeats_meeting(attachment: &Attachment, uid: &str) -> bool {
    let tag = mime_tag(&attachment.props);
    let media_type = tag
        .split_once(';')
        .map_or(tag, |(media_type, _)| media_type);
    media_type.trim().eq_ignore_ascii_case(CALENDAR_TYPE)
        && file_data(attachment)
            .and_then(|data| ICalendar::parse(String::from_utf8_lossy(data)).ok())
            .is_some_and(|ical| {
                let mut objects = ical
                    .components
                    .iter()
                    .filter(|component| component.component_type.is_calendar_object())
                    .peekable();
                objects.peek().is_some()
                    && objects.all(|object| {
                        object
                            .uid()
                            .is_some_and(|other| other.eq_ignore_ascii_case(uid))
                    })
            })
}

impl RopContext<'_, '_> {
    pub(super) async fn meeting_forward(
        &mut self,
        content: &MessageContent,
        account_id: u32,
    ) -> Result<Option<String>, RopError> {
        if meeting_message(content) != Some(MeetingMessage::Request) {
            return Ok(None);
        }
        let server = self.request.server;
        let account_info = server
            .account_info(account_id)
            .await
            .caused_by(trc::location!())?;
        let addresses = account_info.addresses();
        let Some(representing) = Representing::forwarded(&content.props, account_id, addresses)
        else {
            return Ok(None);
        };
        let Some(uid) = meeting_uid(&content.props) else {
            return Ok(None);
        };
        let Some(event) = self.uid_event(account_id, &uid).await? else {
            return Ok(None);
        };
        let Some(organizer) = event_text(&event).and_then(|text| text.organizer) else {
            return Ok(None);
        };
        if invited_address(&event, addresses).is_none()
            || !representing.is_address(server, organizer.address).await?
        {
            return Ok(None);
        }
        let instance = match meeting_instance_date(&content.props) {
            Some(date) => match meeting_occurrence(&event, date) {
                Some(instance) => Some(instance),
                None => return Ok(None),
            },
            None => match meeting_instance(&content.props) {
                Ok(instance) => instance,
                Err(_) => return Ok(None),
            },
        };
        let Ok(forwarded) = forwarded_event(&event, instance) else {
            return Ok(None);
        };
        let mut forwarded = forwarded.into_owned();
        Ok(request(&mut forwarded, Some(organizer)).then(|| forwarded.to_string()))
    }

    pub(super) async fn sent_forward(
        &mut self,
        message: &MessageObject,
        container: u32,
    ) -> Result<Option<String>, RopError> {
        let content = self.staged_message(message)?.content.clone();
        if meeting_message(&content) != Some(MeetingMessage::Request)
            || matches!(
                Representing::sender_of(&content.props),
                Representing::Mailbox
            )
        {
            return Ok(None);
        }
        let account_id = message.mailbox_id;
        if !RopWrite::MemberOnly.admits(self.logon_access(account_id)) {
            return Ok(None);
        }
        let sent_items = self
            .folder_tree(account_id)
            .await?
            .special(SpecialFolder::SentItems)
            .and_then(|entry| stored_mailbox(entry.node));
        if sent_items != Some(container) {
            return Ok(None);
        }
        Box::pin(self.meeting_forward(&content, account_id)).await
    }
}
