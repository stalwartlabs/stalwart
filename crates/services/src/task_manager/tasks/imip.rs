/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod locales;
mod message;
pub mod template;

use crate::task_manager::{
    outcome::{ErrorClass, Failure, Outcome, RetryClass},
    tasks::{
        append_error,
        imip::{
            locales::RecipientLocales,
            message::{ImipMessage, ImipSubmission},
            template::ItipTemplate,
        },
        logo_part,
    },
};
use common::{Server, auth::AccountInfo, brand::BrandScope, network::ServerInstance};
use groupware::scheduling::{ItipSummary, format::TextFormatter, rsvp::RsvpPage};
use registry::{
    schema::structs::{Task, TaskCalendarItipContents, TaskCalendarItipMessage},
    types::{EnumImpl, list::List, map::Map},
};
use std::{iter, ptr, sync::Arc};
use store::write::now;
use trc::AddContext;

pub(crate) trait SendImipTask: Sync + Send {
    fn send_imip(
        &self,
        task: &TaskCalendarItipMessage,
        server_instance: Arc<ServerInstance>,
    ) -> impl Future<Output = Outcome> + Send;
}

struct ImipSender<'x> {
    server: &'x Server,
    server_instance: Arc<ServerInstance>,
    task: &'x TaskCalendarItipMessage,
    account_id: u32,
    document_id: u32,
    account_info: AccountInfo,
    formatter: TextFormatter,
    logo_cid: String,
}

struct ImipProgress {
    unsent: List<TaskCalendarItipContents>,
    errors: String,
    retry_class: RetryClass,
    has_failed: bool,
}

impl SendImipTask for Server {
    async fn send_imip(
        &self,
        task: &TaskCalendarItipMessage,
        server_instance: Arc<ServerInstance>,
    ) -> Outcome {
        match ImipSender::open(self, task, server_instance).await {
            Ok(Some(sender)) => sender.send_all().await,
            Ok(None) => Outcome::Obsolete("Account no longer exists"),
            Err(err) => {
                let outcome = Outcome::error(&err);
                trc::error!(
                    err.account_id(task.account_id.document_id())
                        .document_id(task.document_id.document_id())
                        .caused_by(trc::location!())
                        .details("Failed to send iMIP message")
                );
                outcome
            }
        }
    }
}

impl<'x> ImipSender<'x> {
    async fn open(
        server: &'x Server,
        task: &'x TaskCalendarItipMessage,
        server_instance: Arc<ServerInstance>,
    ) -> trc::Result<Option<Self>> {
        let account_id = task.account_id.document_id();
        let Some(account) = server
            .try_account(account_id)
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(None);
        };
        let account_info = server
            .build_account_info(account)
            .await
            .caused_by(trc::location!())?;
        let formatter = TextFormatter::new(account_info.locale().as_str())?;
        let sender_domain = task
            .messages
            .iter()
            .next()
            .and_then(|message| message.from.rsplit('@').next())
            .unwrap_or("localhost");

        Ok(Some(ImipSender {
            logo_cid: format!("logo.{}@{sender_domain}", now()),
            document_id: task.document_id.document_id(),
            server,
            server_instance,
            task,
            account_id,
            account_info,
            formatter,
        }))
    }

    async fn send_all(self) -> Outcome {
        let mut progress = ImipProgress {
            unsent: List::default(),
            errors: String::new(),
            retry_class: RetryClass::Transient,
            has_failed: false,
        };
        for contents in self.task.messages.iter() {
            let Ok(summary) = serde_json::from_str::<ItipSummary>(&contents.summary) else {
                let reason = "Failed to parse iMIP message summary.";
                trc::event!(
                    Calendar(trc::CalendarEvent::ItipMessageError),
                    AccountId = self.account_id,
                    DocumentId = self.document_id,
                    From = contents.from.clone(),
                    Reason = reason,
                );
                progress.fail(reason);
                continue;
            };

            let mut is_unsent = vec![true; contents.to.len()];
            if let Err(err) = self
                .send(contents, &summary, &mut is_unsent, &mut progress)
                .await
            {
                match ErrorClass::of(&err) {
                    ErrorClass::Retry(class) => progress.retry(class, &err.to_string()),
                    ErrorClass::Fatal => {
                        progress.fail(&err.to_string());
                        is_unsent.fill(false);
                    }
                }
                trc::error!(
                    err.account_id(self.account_id)
                        .document_id(self.document_id)
                        .caused_by(trc::location!())
                        .details("Failed to send iMIP message")
                );
            }
            progress.keep_unsent(contents, &is_unsent);
        }
        progress.into_outcome(self.task)
    }

    async fn send(
        &self,
        contents: &TaskCalendarItipContents,
        summary: &ItipSummary,
        is_unsent: &mut [bool],
        progress: &mut ImipProgress,
    ) -> trc::Result<()> {
        let server = self.server;
        let from = contents.from.as_str();
        let ical = contents.i_calendar_data.as_str();
        let organizer_info = self.organizer_info(from).await;
        let sender_info = organizer_info.as_ref().unwrap_or(&self.account_info);
        let from_name = contents.from_name.as_deref().or_else(|| {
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
        let default_locale = self.formatter.locale;
        let recipient_locales = RecipientLocales::parse(ical, default_locale);

        for (locale, language) in iter::once((default_locale, self.account_info.locale().as_str()))
            .chain(
                recipient_locales
                    .locales
                    .iter()
                    .map(|locale| (*locale, locale.name)),
            )
        {
            let is_in_group =
                |recipient: &str| ptr::eq(recipient_locales.get(recipient, default_locale), locale);
            if !contents.to.iter().any(|recipient| is_in_group(recipient)) {
                continue;
            }
            let group_formatter;
            let formatter = if ptr::eq(locale, default_locale) {
                &self.formatter
            } else {
                group_formatter = TextFormatter::new(locale.name)?;
                &group_formatter
            };
            let brand = resolved_brand.email(language).await;
            let logo = logo_part(&brand.logo, &self.logo_cid);
            let mut template =
                ItipTemplate::new(server, formatter, from, summary, &self.logo_cid, &brand);
            let mut shared_body = None;

            for (recipient, is_unsent) in contents.to.iter().zip(is_unsent.iter_mut()) {
                if !is_in_group(recipient) {
                    continue;
                }

                let rsvp_url =
                    if template.accepts_reply() && recipient_locales.wants_rsvp(recipient) {
                        server.http_rsvp_url(self.account_id, self.document_id, recipient)
                    } else {
                        None
                    };
                let personal_body;
                let body = if template.set_recipient(recipient, rsvp_url.as_ref()) {
                    personal_body = template.render();
                    &personal_body
                } else {
                    &*shared_body.get_or_insert_with(|| template.render())
                };
                let message = ImipMessage {
                    from,
                    from_name,
                    to: recipient,
                    message_id: server.core.network.message_id(),
                    subject: &template.subject,
                    body,
                    method: summary.method(),
                    ical,
                    logo: logo.clone(),
                }
                .build();

                let submission = ImipSubmission {
                    server: server.clone(),
                    server_instance: self.server_instance.clone(),
                    sender_info: sender_info.clone(),
                    from: from.to_string(),
                    to: recipient.to_string(),
                    message,
                };
                match tokio::spawn(submission.submit()).await {
                    Ok(Ok(queue_id)) => {
                        trc::event!(
                            Calendar(trc::CalendarEvent::ItipMessageSent),
                            From = from.to_string(),
                            To = recipient.to_string(),
                            AccountId = self.account_id,
                            DocumentId = self.document_id,
                            QueueId = queue_id,
                        );
                        *is_unsent = false;
                    }
                    Ok(Err(rejection)) => {
                        *is_unsent = rejection.is_temporary;
                        if rejection.is_temporary {
                            append_error(
                                &mut progress.errors,
                                format_args!("{recipient}: {}", rejection.reason),
                            );
                        }
                        trc::event!(
                            Calendar(trc::CalendarEvent::ItipMessageError),
                            From = from.to_string(),
                            To = recipient.to_string(),
                            AccountId = self.account_id,
                            DocumentId = self.document_id,
                            Reason = rejection.reason,
                        );
                    }
                    Err(_) => {
                        append_error(
                            &mut progress.errors,
                            format_args!("{recipient}: The SMTP session ended unexpectedly"),
                        );
                        trc::error!(
                            trc::Error::new(trc::EventType::Server(trc::ServerEvent::ThreadError))
                                .account_id(self.account_id)
                                .document_id(self.document_id)
                                .caused_by(trc::location!())
                                .details("Failed to send iMIP message")
                        );
                    }
                }
            }
        }

        Ok(())
    }

    async fn organizer_info(&self, from: &str) -> Option<AccountInfo> {
        let (err, details) = match self.server.account_id_from_email(from, true).await {
            Ok(Some(sender_id)) if sender_id != self.account_id => {
                match self.server.account_info(sender_id).await {
                    Ok(info) => return Some(info),
                    Err(err) => (err, "Failed to load organizer account for iMIP sender"),
                }
            }
            Ok(_) => return None,
            Err(err) => (err, "Failed to resolve organizer account for iMIP sender"),
        };
        trc::error!(
            err.account_id(self.account_id)
                .document_id(self.document_id)
                .caused_by(trc::location!())
                .details(details)
        );
        None
    }
}

impl ImipProgress {
    fn retry(&mut self, class: RetryClass, reason: &str) {
        if self.retry_class == RetryClass::Transient {
            self.retry_class = class;
        }
        append_error(&mut self.errors, format_args!("{reason}"));
    }

    fn fail(&mut self, reason: &str) {
        self.has_failed = true;
        append_error(&mut self.errors, format_args!("{reason}"));
    }

    fn keep_unsent(&mut self, contents: &TaskCalendarItipContents, is_unsent: &[bool]) {
        let to = contents
            .to
            .iter()
            .zip(is_unsent)
            .filter(|(_, is_unsent)| **is_unsent)
            .map(|(recipient, _)| recipient.clone())
            .collect::<Vec<_>>();
        if !to.is_empty() {
            self.unsent.push(TaskCalendarItipContents {
                from: contents.from.clone(),
                from_name: contents.from_name.clone(),
                to: Map::new(to),
                is_from_organizer: contents.is_from_organizer,
                i_calendar_data: contents.i_calendar_data.clone(),
                summary: contents.summary.clone(),
            });
        }
    }

    fn into_outcome(self, task: &TaskCalendarItipMessage) -> Outcome {
        if !self.unsent.is_empty() {
            Outcome::Partial {
                remaining: Box::new(Task::CalendarItipMessage(TaskCalendarItipMessage {
                    messages: self.unsent,
                    account_id: task.account_id,
                    document_id: task.document_id,
                    status: task.status.clone(),
                })),
                failure: Failure::new(self.retry_class, self.errors),
            }
        } else if self.has_failed {
            Outcome::fatal(self.errors)
        } else {
            Outcome::done()
        }
    }
}
