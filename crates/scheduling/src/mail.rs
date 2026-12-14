/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{Scheduler, event::utc};
use calcard::common::timezone::Tz;
use common::{
    brand::{BrandScope, email::logo_part},
    config::groupware::CalendarTemplateVariable as V,
    i18n::{self, Locale},
};
use groupware::scheduling::{
    ItipTime, ItipTimeKind, ItipValue,
    format::{DateStyle, TextFormatter},
};
use mail_builder::{
    MessageBuilder,
    headers::{HeaderType, address::Address, content_type::ContentType},
    mime::{BodyPart, MimePart},
};
use mail_parser::decoders::html::html_to_text;
use smtp::reporting::send::{MtaReportSend, SignAs};
use std::borrow::Cow;
use store::write::now;
use trc::AddContext;
use utils::template::Variables;

pub(crate) struct Notice {
    pub locale: &'static Locale,
    pub subject: String,
    pub header: Option<String>,
    pub color: Option<&'static str>,
    pub event_title: Option<String>,
    pub event_description: Option<String>,
    pub quote: Option<String>,
    pub code: Option<String>,
    pub note: Option<String>,
    pub details: Vec<Detail>,
    pub action: Option<(&'static str, String)>,
    pub actions: Vec<(&'static str, String)>,
    pub footer: Option<&'static str>,
}

pub(crate) struct Detail {
    pub key: Cow<'static, str>,
    pub value: String,
    pub link: Option<String>,
}

pub(crate) struct Envelope<'x> {
    pub brand_account: u32,
    pub from_local_part: &'x str,
    pub from_name: Option<&'x str>,
    pub sender_name: Option<&'x str>,
    pub domain: &'x str,
    pub to: &'x str,
    pub reply_to: Option<&'x str>,
    pub ics: Option<(&'static str, &'x str)>,
    pub ics_placement: IcsPlacement,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum IcsPlacement {
    Inline,
    Attachment,
}

impl Notice {
    pub fn new(language: &str, subject: String) -> Self {
        Notice {
            locale: i18n::locale_or_default(language),
            subject,
            header: None,
            color: None,
            event_title: None,
            event_description: None,
            quote: None,
            code: None,
            note: None,
            details: Vec::new(),
            action: None,
            actions: Vec::new(),
            footer: None,
        }
    }

    pub fn detail(
        &mut self,
        key: impl Into<Cow<'static, str>>,
        value: impl Into<String>,
    ) -> &mut Self {
        let value = value.into();
        if !value.is_empty() {
            self.details.push(Detail {
                key: key.into(),
                value,
                link: None,
            });
        }
        self
    }

    pub fn detail_link(
        &mut self,
        key: impl Into<Cow<'static, str>>,
        value: String,
        link: String,
    ) -> &mut Self {
        self.details.push(Detail {
            key: key.into(),
            value,
            link: Some(link),
        });
        self
    }
}

impl Scheduler<'_> {
    pub(crate) async fn send_notice(&self, envelope: Envelope<'_>, notice: &Notice) {
        if let Err(err) = self.send_notice_inner(envelope, notice).await {
            trc::error!(err.caused_by(trc::location!()));
        }
    }

    async fn send_notice_inner<'x>(
        &self,
        envelope: Envelope<'x>,
        notice: &Notice,
    ) -> trc::Result<()> {
        let locale = notice.locale;
        let brand = self
            .brand(BrandScope::Account(envelope.brand_account))
            .await
            .caused_by(trc::location!())?;
        let email = brand.email(locale.name).await;
        let logo_cid = format!("logo.{}@{}", now(), envelope.domain);
        let logo_url = format!("cid:{logo_cid}");

        let html = {
            let mut variables = Variables::new();
            email.insert_variables(&mut variables);
            variables.insert_single(V::PageTitle, notice.subject.as_str());
            variables.insert_single(V::Lang, locale.name);
            variables.insert_single(V::Dir, locale.direction);
            variables.insert_single(V::LogoCid, logo_url.as_str());
            if let Some(header) = &notice.header {
                variables.insert_single(V::Header, header.as_str());
            }
            if let Some(color) = notice.color {
                variables.insert_single(V::Color, color);
            }
            if let Some(title) = &notice.event_title {
                variables.insert_single(V::EventTitle, title.as_str());
            }
            if let Some(description) = &notice.event_description {
                variables.insert_single(V::EventDescription, description.as_str());
            }
            if let Some(quote) = &notice.quote {
                variables.insert_single(V::Quote, quote.as_str());
            }
            if let Some(code) = &notice.code {
                variables.insert_single(V::Code, code.as_str());
            }
            if let Some(note) = &notice.note {
                variables.insert_single(V::Note, note.as_str());
            }
            if !notice.details.is_empty() {
                variables.insert_block(
                    V::EventDetails,
                    notice.details.iter().map(|detail| {
                        let mut row = vec![
                            (V::Key, detail.key.as_ref()),
                            (V::Value, detail.value.as_str()),
                        ];
                        if let Some(link) = &detail.link {
                            row.push((V::Link, link.as_str()));
                        }
                        row
                    }),
                );
            }
            if let Some((name, url)) = &notice.action {
                variables.insert_single(V::ActionName, *name);
                variables.insert_single(V::ActionUrl, url.as_str());
            }
            if !notice.actions.is_empty() {
                variables.insert_block(
                    V::Actions,
                    notice
                        .actions
                        .iter()
                        .map(|(label, url)| [(V::Label, *label), (V::Url, url.as_str())]),
                );
            }
            if let Some(footer) = notice.footer {
                variables.insert_block(V::Footer, [[(V::Key, ""), (V::Value, footer)]]);
            }
            self.core
                .groupware
                .scheduling
                .notice_template
                .eval(&variables)
        };
        let mut text = html_to_text(&html);
        let links = notice
            .action
            .iter()
            .chain(&notice.actions)
            .map(|(label, url)| (*label, url.as_str()))
            .chain(notice.details.iter().filter_map(|detail| {
                detail
                    .link
                    .as_deref()
                    .map(|link| (detail.key.as_ref(), link))
            }));
        for (label, url) in links {
            text.push('\n');
            text.push_str(label);
            text.push_str(": ");
            text.push_str(url);
        }

        let from = format!("{}@{}", envelope.from_local_part, envelope.domain);
        let owner_name;
        let from_name = match envelope
            .from_name
            .filter(|name| !name.is_empty())
            .or_else(|| brand.texts(locale.name).display_name)
            .or(envelope.sender_name.filter(|name| !name.is_empty()))
        {
            Some(name) => Some(name),
            None => {
                owner_name = self
                    .account_display_name(envelope.brand_account)
                    .await
                    .caused_by(trc::location!())?;
                Some(owner_name.as_str()).filter(|name| !name.is_empty())
            }
        };
        let calendar_part = |(method, ics): (&'static str, &'x str)| {
            MimePart::new(
                ContentType::new("text/calendar")
                    .attribute("method", method)
                    .attribute("charset", "utf-8"),
                BodyPart::Text(ics.into()),
            )
        };
        let (inline, attached) = match envelope.ics_placement {
            IcsPlacement::Inline => (envelope.ics, None),
            IcsPlacement::Attachment => (None, envelope.ics),
        };
        let alternative = MimePart::new(
            ContentType::new("multipart/alternative"),
            BodyPart::Multipart(
                [
                    MimePart::new(ContentType::new("text/plain"), BodyPart::Text(text.into())),
                    MimePart::new(ContentType::new("text/html"), BodyPart::Text(html.into())),
                ]
                .into_iter()
                .chain(inline.map(calendar_part))
                .collect(),
            ),
        );
        let related = MimePart::new(
            ContentType::new("multipart/related"),
            BodyPart::Multipart(
                [alternative]
                    .into_iter()
                    .chain(logo_part(&email.logo, &logo_cid))
                    .collect(),
            ),
        );
        let body = match attached {
            Some(ics) => MimePart::new(
                ContentType::new("multipart/mixed"),
                BodyPart::Multipart(vec![related, calendar_part(ics).attachment("invite.ics")]),
            ),
            None => related,
        };
        let mut builder = MessageBuilder::new()
            .from(Address::new_address(from_name, from.as_str()))
            .to(envelope.to)
            .header("Auto-Submitted", HeaderType::Text("auto-generated".into()))
            .message_id(self.core.network.message_id())
            .subject(notice.subject.as_str())
            .body(body);
        if let Some(reply_to) = envelope.reply_to {
            builder = builder.reply_to(reply_to);
        }
        let message = builder.write_to_vec().unwrap_or_default();

        let sender = self
            .try_account(envelope.brand_account)
            .await
            .caused_by(trc::location!())?;
        self.send_autogenerated(
            from.as_str(),
            [envelope.to].into_iter(),
            message,
            Some(SignAs {
                config: &self.core.smtp.mail_auth.dkim.sign,
                authenticated_as: sender.as_ref().map_or("", |sender| sender.name()),
            }),
            0,
        )
        .await;
        Ok(())
    }
}

pub(crate) fn format_time(language: &str, tz: Tz, timestamp: i64) -> String {
    match TextFormatter::new(language) {
        Ok(formatter) => formatter.field_to_string(
            &ItipValue::Time(ItipTime {
                start: timestamp,
                tz_id: tz.as_id(),
                kind: ItipTimeKind::DateTime,
            }),
            DateStyle::Long,
        ),
        Err(_) => utc(timestamp),
    }
}

pub(crate) fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(
        values
            .iter()
            .fold(template.len(), |len, (_, value)| len + value.len()),
    );
    let mut rest = template;
    while let Some((head, tail)) = rest.split_once('{') {
        out.push_str(head);
        match values.iter().find_map(|(name, value)| {
            name.strip_prefix('{')
                .and_then(|name| tail.strip_prefix(name))
                .map(|after| (*value, after))
        }) {
            Some((value, after)) => {
                out.push_str(value);
                rest = after;
            }
            None => {
                out.push('{');
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/scheduling/src/mail/tests.rs"]
mod tests;
