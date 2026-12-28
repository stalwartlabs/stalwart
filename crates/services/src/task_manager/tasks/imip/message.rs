/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::task_manager::tasks::{SmtpRejection, imip::template::RenderedBody};
use common::{
    Server,
    auth::AccountInfo,
    network::{ServerInstance, stream::NullIo},
};
use mail_builder::{
    MessageBuilder,
    headers::{HeaderType, address::Address, content_type::ContentType},
    mime::{BodyPart, MimePart},
};
use smtp::{
    core::{Session, SessionData, State},
    inbound::data::MessageOrigin,
};
use smtp_proto::{MailFrom, RcptTo};
use std::{sync::Arc, time::Duration};

pub(super) struct ImipMessage<'x> {
    pub from: &'x str,
    pub from_name: Option<&'x str>,
    pub to: &'x str,
    pub message_id: String,
    pub subject: &'x str,
    pub body: &'x RenderedBody,
    pub method: &'x str,
    pub ical: &'x str,
    pub logo: Option<MimePart<'x>>,
}

pub(super) struct ImipSubmission {
    pub server: Server,
    pub server_instance: Arc<ServerInstance>,
    pub sender_info: AccountInfo,
    pub from: String,
    pub to: String,
    pub message: Vec<u8>,
}

impl ImipMessage<'_> {
    pub fn build(self) -> Vec<u8> {
        let alternatives = MimePart::new(
            ContentType::new("multipart/alternative"),
            BodyPart::Multipart(vec![
                MimePart::new(
                    ContentType::new("text/plain"),
                    BodyPart::Text(self.body.text.as_str().into()),
                ),
                MimePart::new(
                    ContentType::new("text/html"),
                    BodyPart::Text(self.body.html.as_str().into()),
                ),
                MimePart::new(
                    ContentType::new("text/calendar")
                        .attribute("method", self.method)
                        .attribute("charset", "utf-8"),
                    BodyPart::Text(self.ical.into()),
                ),
            ]),
        );

        MessageBuilder::new()
            .from(Address::new_address(self.from_name, self.from))
            .to(self.to)
            .header("Auto-Submitted", HeaderType::Text("auto-generated".into()))
            .header("Reply-To", HeaderType::Text(self.from.into()))
            .message_id(self.message_id)
            .subject(self.subject)
            .body(MimePart::new(
                ContentType::new("multipart/mixed"),
                BodyPart::Multipart(vec![
                    MimePart::new(
                        ContentType::new("multipart/related"),
                        BodyPart::Multipart([alternatives].into_iter().chain(self.logo).collect()),
                    ),
                    MimePart::new(
                        ContentType::new("application/ics").attribute("name", "event.ics"),
                        BodyPart::Text(self.ical.into()),
                    )
                    .attachment("event.ics"),
                ]),
            ))
            .write_to_vec()
            .unwrap_or_default()
    }
}

impl ImipSubmission {
    pub async fn submit(self) -> Result<u64, SmtpRejection> {
        let mut session = Session::<NullIo>::local(
            self.server,
            self.server_instance,
            SessionData::local(self.sender_info, None, vec![], vec![], 0),
        );

        let _ = session
            .handle_mail_from(MailFrom {
                address: self.from.as_str().into(),
                ..Default::default()
            })
            .await;
        if let Some(error) = session.has_failed() {
            return Err(SmtpRejection::new("MAIL-FROM", &error));
        }

        session.params.rcpt_errors_wait = Duration::from_secs(0);
        let _ = session
            .handle_rcpt_to(RcptTo {
                address: self.to.as_str().into(),
                ..Default::default()
            })
            .await;
        if let Some(error) = session.has_failed() {
            return Err(SmtpRejection::new("RCPT-TO", &error));
        }

        session.data.message = self.message;
        let response = session.queue_message(MessageOrigin::Internal).await;
        if let State::Accepted(queue_id) = session.state {
            Ok(queue_id)
        } else {
            Err(SmtpRejection::new("DATA", &response.reason()))
        }
    }
}
