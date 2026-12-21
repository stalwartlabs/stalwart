/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::task_manager::{
    outcome::{Failure, Outcome, RetryClass},
    tasks::{SmtpRejection, append_error, logo_part},
};
use calcard::icalendar::{
    ICalendar, ICalendarMethod, ICalendarParameterName, ICalendarParticipationStatus,
    ICalendarProperty,
};
use common::{
    Server,
    auth::AccountInfo,
    brand::{BrandScope, email::EmailBrand},
    config::groupware::CalendarTemplateVariable,
    i18n::{Locale, find_locale},
    network::{ServerInstance, stream::NullIo},
};
use groupware::{
    calendar::itip::ItipIngest,
    scheduling::{
        Email, ItipSummary, ItipValue,
        format::{DateStyle, TextFormatter, hyperlink},
    },
};
use mail_builder::{
    MessageBuilder,
    headers::{HeaderType, address::Address, content_type::ContentType},
    mime::{BodyPart, MimePart},
};
use mail_parser::decoders::html::html_to_text;
use memchr::memchr2_iter;
use registry::{
    schema::structs::{Task, TaskCalendarItipContents, TaskCalendarItipMessage},
    types::{EnumImpl, list::List, map::Map},
};
use smtp::{
    core::{Session, SessionData},
    inbound::data::MessageOrigin,
};
use smtp_proto::{MailFrom, RcptTo};
use std::{collections::hash_map::Entry, ptr, sync::Arc, time::Duration};
use store::{
    ahash::{AHashMap, AHashSet},
    write::now,
};
use trc::AddContext;
use utils::template::{Template, Variable, Variables};

pub(crate) trait SendImipTask: Sync + Send {
    fn send_imip(
        &self,
        task: &TaskCalendarItipMessage,
        server_instance: Arc<ServerInstance>,
    ) -> impl Future<Output = Outcome> + Send;
}

impl SendImipTask for Server {
    async fn send_imip(
        &self,
        task: &TaskCalendarItipMessage,
        server_instance: Arc<ServerInstance>,
    ) -> Outcome {
        match send_imip(self, task, server_instance).await {
            Ok(outcome) => outcome,
            Err(err) => {
                let result = Outcome::error(&err);
                trc::error!(
                    err.account_id(task.account_id.document_id())
                        .document_id(task.document_id.document_id())
                        .caused_by(trc::location!())
                        .details("Failed to send iMIP message")
                );
                result
            }
        }
    }
}

async fn send_imip(
    server: &Server,
    imip: &TaskCalendarItipMessage,
    server_instance: Arc<ServerInstance>,
) -> trc::Result<Outcome> {
    // Obtain iMIP payload
    let account_id = imip.account_id.document_id();
    let document_id = imip.document_id.document_id();
    let Some(account) = server
        .try_account(account_id)
        .await
        .caused_by(trc::location!())?
    else {
        return Ok(Outcome::Obsolete("Account no longer exists"));
    };

    let sender_domain = imip
        .messages
        .iter()
        .next()
        .and_then(|msg| msg.from.rsplit('@').next())
        .unwrap_or("localhost");
    let logo_cid = format!("logo.{}@{sender_domain}", now());

    let account_info = server
        .build_account_info(account)
        .await
        .caused_by(trc::location!())?;
    let language = account_info.locale().as_str();
    let default_formatter = TextFormatter::new(language)?;
    let default_locale = default_formatter.locale;
    let mut pending = List::default();
    let mut errors = String::new();

    for itip_message in imip.messages.iter() {
        let Ok(summary) = serde_json::from_str::<ItipSummary>(&itip_message.summary) else {
            return Ok(Outcome::fatal("Failed to parse iMIP message summary."));
        };
        let mut retry_to = Vec::new();

        let organizer_info = match server
            .account_id_from_email(itip_message.from.as_str(), true)
            .await
        {
            Ok(Some(sender_id)) if sender_id != account_id => {
                match server.account_info(sender_id).await {
                    Ok(info) => Some(info),
                    Err(err) => {
                        trc::error!(
                            err.account_id(account_id)
                                .document_id(document_id)
                                .caused_by(trc::location!())
                                .details("Failed to load organizer account for iMIP sender")
                        );
                        None
                    }
                }
            }
            Ok(_) => None,
            Err(err) => {
                trc::error!(
                    err.account_id(account_id)
                        .document_id(document_id)
                        .caused_by(trc::location!())
                        .details("Failed to resolve organizer account for iMIP sender")
                );
                None
            }
        };
        let sender_info = organizer_info.as_ref().unwrap_or(&account_info);
        let from = itip_message.from.as_str();
        let from_name = itip_message.from_name.as_deref().or_else(|| {
            sender_info
                .addresses()
                .first()
                .filter(|primary| primary.eq_ignore_ascii_case(from))
                .map(|_| sender_info.description().unwrap_or(sender_info.name()))
        });
        let resolved_brand = server
            .brand(BrandScope::Account(sender_info.account().account_id()))
            .await
            .caused_by(trc::location!())?;
        let recipient_locales =
            RecipientLocales::parse(itip_message.i_calendar_data.as_str(), default_locale);

        for (locale, language) in std::iter::once((default_locale, language)).chain(
            recipient_locales
                .locales
                .iter()
                .map(|locale| (*locale, locale.name)),
        ) {
            if !itip_message
                .to
                .iter()
                .any(|recipient| ptr::eq(recipient_locales.get(recipient, default_locale), locale))
            {
                continue;
            }
            let group_formatter;
            let formatter = if ptr::eq(locale, default_locale) {
                &default_formatter
            } else {
                group_formatter = TextFormatter::new(locale.name)?;
                &group_formatter
            };
            let brand = resolved_brand.email(language).await;
            let logo = logo_part(&brand.logo, &logo_cid);
            let mut template = ItipTemplate::new(
                server,
                formatter,
                itip_message.from.as_str(),
                &summary,
                &logo_cid,
                &brand,
            );
            let mut shared_body = None;

            for recipient in itip_message.to.iter() {
                if !ptr::eq(recipient_locales.get(recipient, default_locale), locale) {
                    continue;
                }

                // Build template
                let personal_body;
                let body = if template.set_recipient(
                    server,
                    account_id,
                    document_id,
                    recipient.as_str(),
                    recipient_locales.wants_rsvp(recipient.as_str()),
                ) {
                    personal_body = template.render();
                    &personal_body
                } else {
                    &*shared_body.get_or_insert_with(|| template.render())
                };

                // Build message
                let message = MessageBuilder::new()
                    .from(Address::new_address(from_name, from))
                    .to(recipient.as_str())
                    .header("Auto-Submitted", HeaderType::Text("auto-generated".into()))
                    .header(
                        "Reply-To",
                        HeaderType::Text(itip_message.from.as_str().into()),
                    )
                    .message_id(server.core.network.message_id())
                    .subject(template.subject.as_str())
                    .body(MimePart::new(
                        ContentType::new("multipart/mixed"),
                        BodyPart::Multipart(vec![
                            MimePart::new(
                                ContentType::new("multipart/related"),
                                BodyPart::Multipart(
                                    [MimePart::new(
                                        ContentType::new("multipart/alternative"),
                                        BodyPart::Multipart(vec![
                                            MimePart::new(
                                                ContentType::new("text/plain"),
                                                BodyPart::Text(body.text.as_str().into()),
                                            ),
                                            MimePart::new(
                                                ContentType::new("text/html"),
                                                BodyPart::Text(body.html.as_str().into()),
                                            ),
                                            MimePart::new(
                                                ContentType::new("text/calendar")
                                                    .attribute("method", summary.method())
                                                    .attribute("charset", "utf-8"),
                                                BodyPart::Text(
                                                    itip_message.i_calendar_data.as_str().into(),
                                                ),
                                            ),
                                        ]),
                                    )]
                                    .into_iter()
                                    .chain(logo.clone())
                                    .collect(),
                                ),
                            ),
                            MimePart::new(
                                ContentType::new("application/ics").attribute("name", "event.ics"),
                                BodyPart::Text(itip_message.i_calendar_data.as_str().into()),
                            )
                            .attachment("event.ics"),
                        ]),
                    ))
                    .write_to_vec()
                    .unwrap_or_default();

                // Send message
                let server_ = server.clone();
                let server_instance = server_instance.clone();
                let sender_info = sender_info.clone();
                let from = itip_message.from.to_string();
                let to = recipient.to_string();
                let result = tokio::spawn(async move {
                    let mut session = Session::<NullIo>::local(
                        server_,
                        server_instance,
                        SessionData::local(sender_info, None, vec![], vec![], 0),
                    );

                    // MAIL FROM
                    let _ = session
                        .handle_mail_from(MailFrom {
                            address: from.as_str().into(),
                            ..Default::default()
                        })
                        .await;
                    if let Some(error) = session.has_failed() {
                        let rejection = SmtpRejection::new("MAIL-FROM", &error);
                        trc::event!(
                            Calendar(trc::CalendarEvent::ItipMessageError),
                            AccountId = account_id,
                            DocumentId = document_id,
                            From = from,
                            To = to,
                            Reason = rejection.reason.clone(),
                        );
                        return Err(rejection);
                    }

                    // RCPT TO
                    session.params.rcpt_errors_wait = Duration::from_secs(0);
                    let _ = session
                        .handle_rcpt_to(RcptTo {
                            address: to.as_str().into(),
                            ..Default::default()
                        })
                        .await;
                    if let Some(error) = session.has_failed() {
                        let rejection = SmtpRejection::new("RCPT-TO", &error);
                        trc::event!(
                            Calendar(trc::CalendarEvent::ItipMessageError),
                            AccountId = account_id,
                            DocumentId = document_id,
                            From = from,
                            To = to,
                            Reason = rejection.reason.clone(),
                        );
                        return Err(rejection);
                    }

                    // DATA
                    session.data.message = message;
                    let response = session.queue_message(MessageOrigin::Internal).await;
                    if let smtp::core::State::Accepted(queue_id) = session.state {
                        trc::event!(
                            Calendar(trc::CalendarEvent::ItipMessageSent),
                            From = from,
                            To = to,
                            AccountId = account_id,
                            DocumentId = document_id,
                            QueueId = queue_id,
                        );
                        Ok(())
                    } else {
                        let rejection = SmtpRejection::new(
                            "DATA",
                            std::str::from_utf8(&response).unwrap_or_default(),
                        );
                        trc::event!(
                            Calendar(trc::CalendarEvent::ItipMessageError),
                            From = from,
                            To = to,
                            AccountId = account_id,
                            DocumentId = document_id,
                            Reason = rejection.reason.clone(),
                        );
                        Err(rejection)
                    }
                })
                .await
                .map_err(|_| {
                    trc::Error::new(trc::EventType::Server(trc::ServerEvent::ThreadError))
                        .caused_by(trc::location!())
                })?;

                if let Err(rejection) = result
                    && rejection.is_temporary
                {
                    append_error(
                        &mut errors,
                        format_args!("{recipient}: {}", rejection.reason),
                    );
                    retry_to.push(recipient.clone());
                }
            }
        }

        if !retry_to.is_empty() {
            pending.push(TaskCalendarItipContents {
                from: itip_message.from.clone(),
                from_name: itip_message.from_name.clone(),
                to: Map::new(retry_to),
                is_from_organizer: itip_message.is_from_organizer,
                i_calendar_data: itip_message.i_calendar_data.clone(),
                summary: itip_message.summary.clone(),
            });
        }
    }

    if pending.is_empty() {
        Ok(Outcome::done())
    } else {
        Ok(Outcome::Partial {
            remaining: Box::new(Task::CalendarItipMessage(TaskCalendarItipMessage {
                messages: pending,
                account_id: imip.account_id,
                document_id: imip.document_id,
                status: imip.status.clone(),
            })),
            failure: Failure::new(RetryClass::Transient, errors),
        })
    }
}

pub struct Details {
    pub subject: String,
    pub body: String,
}

pub struct RenderedBody {
    pub html: String,
    pub text: String,
}

pub struct ItipTemplate<'x> {
    template: &'x Template<CalendarTemplateVariable>,
    locale: &'static Locale,
    variables: Variables<CalendarTemplateVariable, String>,
    has_rsvp: bool,
    recurring: bool,
    rsvp_links: Vec<(&'static str, String)>,
    pub subject: String,
}

#[allow(clippy::too_many_arguments)]
pub async fn build_itip_template(
    server: &Server,
    account_info: &AccountInfo,
    account_id: u32,
    document_id: u32,
    from: &str,
    to: &str,
    summary: &ItipSummary,
    logo_cid: &str,
) -> trc::Result<Details> {
    let language = account_info.locale().as_str();
    let formatter = TextFormatter::new(language)?;
    let brand = server
        .brand(BrandScope::Account(account_id))
        .await
        .caused_by(trc::location!())?;
    let brand = brand.email(language).await;
    let mut template = ItipTemplate::new(server, &formatter, from, summary, logo_cid, &brand);
    template.set_recipient(server, account_id, document_id, to, true);
    Ok(Details {
        body: template.template.eval(&template.variables),
        subject: template.subject,
    })
}

impl<'x> ItipTemplate<'x> {
    pub fn new(
        server: &'x Server,
        formatter: &TextFormatter,
        from: &str,
        summary: &ItipSummary,
        logo_cid: &str,
        brand: &EmailBrand<'_>,
    ) -> Self {
        let template = &server.core.groupware.itip_template;
        let locale = formatter.locale;

        let mut variables = Variables::new();
        brand.insert_variables(&mut variables);
        let mut subject;
        let (fields, old_fields) = match summary {
            ItipSummary::Invite(fields) => {
                subject = format!("{}: ", locale.calendar_invitation);

                (fields, None)
            }
            ItipSummary::Update {
                method: ICalendarMethod::Counter,
                current,
                previous,
            } => {
                subject = format!("{}: ", locale.calendar_new_time_proposed);
                variables.insert_single(
                    CalendarTemplateVariable::Header,
                    locale.calendar_participant_proposed.replace("$name", from),
                );
                variables.insert_single(CalendarTemplateVariable::Color, "warning".to_string());
                (current, Some(previous))
            }
            ItipSummary::Update {
                current, previous, ..
            } => {
                subject = format!("{}: ", locale.calendar_updated_invitation);
                variables.insert_single(
                    CalendarTemplateVariable::Header,
                    locale.calendar_event_updated.to_string(),
                );
                variables.insert_single(CalendarTemplateVariable::Color, "info".to_string());
                (current, Some(previous))
            }
            ItipSummary::Cancel(fields) => {
                subject = format!("{}: ", locale.calendar_cancelled);
                variables.insert_single(
                    CalendarTemplateVariable::Header,
                    locale.calendar_event_cancelled.to_string(),
                );
                variables.insert_single(CalendarTemplateVariable::Color, "danger".to_string());
                (fields, None)
            }
            ItipSummary::Rsvp { part_stat, current } => {
                let (color, value) = match part_stat {
                    ICalendarParticipationStatus::Accepted => {
                        subject = format!("{}: ", locale.calendar_accepted);

                        (
                            "info",
                            locale.calendar_participant_accepted.replace("$name", from),
                        )
                    }
                    ICalendarParticipationStatus::Declined => {
                        subject = format!("{}: ", locale.calendar_declined);
                        (
                            "danger",
                            locale.calendar_participant_declined.replace("$name", from),
                        )
                    }
                    ICalendarParticipationStatus::Tentative => {
                        subject = format!("{}: ", locale.calendar_tentative);
                        (
                            "warning",
                            locale.calendar_participant_tentative.replace("$name", from),
                        )
                    }
                    ICalendarParticipationStatus::Delegated => {
                        subject = format!("{}: ", locale.calendar_delegated);
                        (
                            "warning",
                            locale.calendar_participant_delegated.replace("$name", from),
                        )
                    }
                    _ => {
                        subject = format!("{}: ", locale.calendar_reply);
                        (
                            "info",
                            locale.calendar_participant_reply.replace("$name", from),
                        )
                    }
                };

                variables.insert_single(CalendarTemplateVariable::Header, value);
                variables.insert_single(CalendarTemplateVariable::Color, color.to_string());

                (current, None)
            }
        };

        let mut when_detail: Option<(usize, &ItipValue)> = None;
        let mut details: Vec<AHashMap<CalendarTemplateVariable, String>> = Vec::with_capacity(4);
        for field in [
            ICalendarProperty::Summary,
            ICalendarProperty::Description,
            ICalendarProperty::Dtstart,
            ICalendarProperty::Rrule,
            ICalendarProperty::Location,
            ICalendarProperty::Conference,
            ICalendarProperty::Comment,
        ] {
            let mut old_entries = old_fields.into_iter().flatten().filter(|e| e.name == field);

            for entry in fields.iter().filter(|e| e.name == field) {
                let field_name = match &field {
                    ICalendarProperty::Summary => locale.calendar_summary,
                    ICalendarProperty::Description => locale.calendar_description,
                    ICalendarProperty::Dtstart | ICalendarProperty::Rrule => locale.calendar_when,
                    ICalendarProperty::Location => locale.calendar_location,
                    ICalendarProperty::Conference => locale.calendar_conference,
                    ICalendarProperty::Comment => locale.calendar_comment,
                    _ => continue,
                };
                let value = formatter.field_to_string(&entry.value, DateStyle::Long);

                let old_entry = old_entries.next();

                match &field {
                    ICalendarProperty::Summary => {
                        subject.push_str(&value);
                    }
                    ICalendarProperty::Dtstart if when_detail.is_none() => {
                        subject.push_str(" @ ");
                        subject.push_str(&value);
                    }
                    ICalendarProperty::Rrule if when_detail.is_none() => {
                        subject.push_str(" @ ");
                        subject.push_str(&value);
                    }
                    _ => (),
                }

                if let ICalendarProperty::Summary | ICalendarProperty::Description = &field {
                    let variable = if matches!(field, ICalendarProperty::Summary) {
                        CalendarTemplateVariable::EventTitle
                    } else {
                        CalendarTemplateVariable::EventDescription
                    };

                    if old_entry.is_none() {
                        variables.insert_single(variable, value);
                        continue;
                    }
                    variables.insert_single(variable, value.clone());
                }

                if matches!(field, ICalendarProperty::Rrule)
                    && let Some((index, start_value)) = when_detail
                    && let Some(detail) = details.get_mut(index)
                {
                    if let Some(when_value) = detail.get_mut(&CalendarTemplateVariable::Value) {
                        when_value.push_str(", ");
                        when_value.push_str(&value);
                    }

                    if let Some(old_entry) = old_entry {
                        detail.insert(
                            CalendarTemplateVariable::Changed,
                            locale.calendar_changed.to_string(),
                        );
                        let old_value = detail
                            .entry(CalendarTemplateVariable::OldValue)
                            .or_insert_with(|| {
                                formatter.field_to_string(start_value, DateStyle::Short)
                            });
                        old_value.push_str(", ");
                        old_value.push_str(
                            &formatter.field_to_string(&old_entry.value, DateStyle::Short),
                        );
                    }

                    continue;
                }

                let mut detail = AHashMap::with_capacity(4);
                detail.insert(CalendarTemplateVariable::Key, field_name.to_string());
                if matches!(field, ICalendarProperty::Conference)
                    && let Some(link) = hyperlink(&value)
                {
                    detail.insert(CalendarTemplateVariable::Link, link.to_string());
                }
                detail.insert(CalendarTemplateVariable::Value, value);
                if let Some(old_entry) = old_entry {
                    detail.insert(
                        CalendarTemplateVariable::Changed,
                        locale.calendar_changed.to_string(),
                    );
                    detail.insert(
                        CalendarTemplateVariable::OldValue,
                        formatter.field_to_string(&old_entry.value, DateStyle::Short),
                    );
                }
                if matches!(field, ICalendarProperty::Dtstart) && when_detail.is_none() {
                    when_detail = Some((details.len(), &entry.value));
                }
                details.push(detail);
            }
        }
        if !details.is_empty() {
            variables.items.insert(
                CalendarTemplateVariable::EventDetails,
                Variable::Block(details),
            );
        }
        variables.insert_single(CalendarTemplateVariable::PageTitle, subject.clone());
        variables.insert_single(CalendarTemplateVariable::Lang, locale.name.to_string());
        variables.insert_single(CalendarTemplateVariable::Dir, locale.direction.to_string());
        variables.insert_single(CalendarTemplateVariable::LogoCid, format!("cid:{logo_cid}"));

        if let Some(guests) = fields
            .iter()
            .find(|e| e.name == ICalendarProperty::Attendee)
            && let ItipValue::Participants(guests) = &guests.value
        {
            variables.insert_single(
                CalendarTemplateVariable::AttendeesTitle,
                locale.calendar_attendees.to_string(),
            );
            variables.insert_block(
                CalendarTemplateVariable::Attendees,
                guests.iter().map(|guest| {
                    [
                        (
                            CalendarTemplateVariable::Key,
                            if guest.is_organizer {
                                if let Some(name) = guest.name.as_ref() {
                                    format!("{name} - {}", locale.calendar_organizer)
                                } else {
                                    locale.calendar_organizer.to_string()
                                }
                            } else {
                                guest.name.as_deref().unwrap_or_default().to_string()
                            },
                        ),
                        (CalendarTemplateVariable::Value, guest.email.to_string()),
                    ]
                }),
            );
        }

        // Add footer
        variables.insert_block(
            CalendarTemplateVariable::Footer,
            [
                [(
                    CalendarTemplateVariable::Key,
                    locale.calendar_imip_footer_1.to_string(),
                )],
                [(
                    CalendarTemplateVariable::Key,
                    locale.calendar_imip_footer_2.to_string(),
                )],
            ],
        );

        ItipTemplate {
            template,
            locale,
            variables,
            has_rsvp: match summary {
                ItipSummary::Invite(_) => true,
                ItipSummary::Update { method, .. } => *method != ICalendarMethod::Counter,
                ItipSummary::Cancel(_) | ItipSummary::Rsvp { .. } => false,
            },
            recurring: fields.iter().any(|e| e.name == ICalendarProperty::Rrule),
            rsvp_links: Vec::new(),
            subject,
        }
    }

    pub fn set_recipient(
        &mut self,
        server: &Server,
        account_id: u32,
        document_id: u32,
        to: &str,
        wants_rsvp: bool,
    ) -> bool {
        let locale = self.locale;
        let variables = &mut self.variables;
        variables.items.remove(&CalendarTemplateVariable::Rsvp);
        variables.items.remove(&CalendarTemplateVariable::Actions);
        self.rsvp_links.clear();

        if self.has_rsvp
            && wants_rsvp
            && let Some(rsvp_url) = server.http_rsvp_url(account_id, document_id, to)
        {
            let reply_as = if self.recurring {
                locale.calendar_reply_as
            } else {
                locale.calendar_reply_as_event
            };
            variables.insert_single(
                CalendarTemplateVariable::Rsvp,
                reply_as.replace("$name", to),
            );
            self.rsvp_links.extend(
                [
                    (ICalendarParticipationStatus::Accepted, locale.calendar_yes),
                    (ICalendarParticipationStatus::Declined, locale.calendar_no),
                    (
                        ICalendarParticipationStatus::Tentative,
                        locale.calendar_maybe,
                    ),
                ]
                .into_iter()
                .map(|(status, title)| (title, rsvp_url.url(&status))),
            );
            variables.insert_block(
                CalendarTemplateVariable::Actions,
                self.rsvp_links
                    .iter()
                    .zip(["info", "danger", "warning"])
                    .map(|((title, url), color)| {
                        [
                            (CalendarTemplateVariable::ActionName, title.to_string()),
                            (CalendarTemplateVariable::ActionUrl, url.clone()),
                            (CalendarTemplateVariable::Color, color.to_string()),
                        ]
                    }),
            );
            true
        } else {
            false
        }
    }

    pub fn render(&self) -> RenderedBody {
        let html = self.template.eval(&self.variables);
        let mut text = html_to_text(&html);
        for (title, url) in &self.rsvp_links {
            text.push('\n');
            text.push_str(title);
            text.push_str(": ");
            text.push_str(url);
        }
        RenderedBody { text, html }
    }
}

#[derive(Default)]
struct RecipientLocales {
    by_address: AHashMap<String, &'static Locale>,
    locales: Vec<&'static Locale>,
    no_rsvp: AHashSet<String>,
}

impl RecipientLocales {
    fn parse(ical: &str, default: &'static Locale) -> Self {
        let mut result = RecipientLocales::default();
        let has_language = has_language_parameter(ical.as_bytes());
        if !has_language && !has_parameter(ical.as_bytes(), RSVP_FALSE_PARAMETER) {
            return result;
        }
        let Ok(ical) = ICalendar::parse(ical) else {
            return result;
        };
        for entry in ical
            .components
            .iter()
            .flat_map(|component| component.entries.iter())
            .filter(|entry| entry.name == ICalendarProperty::Attendee)
        {
            let Some(email) = entry
                .values
                .first()
                .and_then(|value| value.as_text())
                .and_then(|address| Email::new(address, &[]))
            else {
                continue;
            };
            if entry
                .parameter(&ICalendarParameterName::Rsvp)
                .and_then(|value| value.as_bool())
                == Some(false)
            {
                result.no_rsvp.insert(email.email.clone());
            }
            let Some(locale) = entry
                .parameter(&ICalendarParameterName::Language)
                .and_then(|value| value.as_text())
                .and_then(find_locale)
                .filter(|_| has_language)
            else {
                continue;
            };
            let Entry::Vacant(vacant) = result.by_address.entry(email.email) else {
                continue;
            };
            vacant.insert(locale);
            if !ptr::eq(locale, default)
                && !result.locales.iter().any(|known| ptr::eq(*known, locale))
            {
                result.locales.push(locale);
            }
        }
        result
    }

    fn get(&self, address: &str, default: &'static Locale) -> &'static Locale {
        self.by_address.get(address).copied().unwrap_or(default)
    }

    fn wants_rsvp(&self, address: &str) -> bool {
        !self.no_rsvp.contains(address)
    }
}

const LANGUAGE_PARAMETER: &[u8] = b"language=";
const RSVP_FALSE_PARAMETER: &[u8] = b"rsvp=false";

fn has_language_parameter(data: &[u8]) -> bool {
    has_parameter(data, LANGUAGE_PARAMETER)
}

fn has_parameter(data: &[u8], pattern: &[u8]) -> bool {
    let Some(&first) = pattern.first() else {
        return false;
    };
    memchr2_iter(first.to_ascii_uppercase(), first, data).any(|pos| {
        data.get(pos..)
            .is_some_and(|candidate| starts_with_unfolded(candidate, pattern))
    })
}

fn starts_with_unfolded(mut data: &[u8], pattern: &[u8]) -> bool {
    for expected in pattern {
        match skip_folds(data).split_first() {
            Some((ch, rest)) if ch.to_ascii_lowercase() == *expected => data = rest,
            _ => return false,
        }
    }
    true
}

fn skip_folds(mut data: &[u8]) -> &[u8] {
    loop {
        match data.strip_prefix(b"\r").unwrap_or(data) {
            [b'\n', b' ' | b'\t', rest @ ..] => data = rest,
            _ => return data,
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/services/src/task_manager/tasks/imip/tests.rs"]
mod tests;
