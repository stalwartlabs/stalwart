/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    finalize::{Choice, format_when},
    grid::{Availability, GridLayout},
    has_answered, is_counted, option_span,
};
use crate::{
    Scheduler,
    booking::commit::EmailSite,
    codes::tagged_key,
    mail::{Envelope, IcsPlacement, Notice, fill, format_time},
    objects::Loaded,
};
use calcard::common::timezone::Tz;
use common::{
    KV_SCHEDULING,
    i18n::{self, Locale},
};
use groupware::scheduling::{
    ItipTime, ItipTimeKind, ItipValue,
    format::{DateStyle, TextFormatter},
};
use registry::{
    schema::{
        enums::{PollAnswer, PollNotifyMode, TaskPollAction},
        prelude::{ObjectType, Property},
        structs::{
            Poll, PollKind, PollOptionTime, PollResponse, PublicOptOut, Task, TaskPollMessage,
            TaskStatus,
        },
    },
    types::{EnumImpl, datetime::UTCDateTime},
};
use std::borrow::Cow;
use store::{dispatch::lookup::KeyValue, write::BatchBuilder};
use trc::AddContext;
use types::id::Id;

const TAG_DIGEST: u8 = b'n';
const MAX_COMMENT_EXCERPT: usize = 500;

pub(crate) struct PollMail {
    pub site: EmailSite,
    pub organizer_name: String,
    pub organizer_email: Option<String>,
    pub owner_language: &'static str,
    pub tz: Tz,
}

pub(crate) struct Links {
    personal: Option<(&'static str, String)>,
    prefs: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StatusNotice {
    Closed,
    Cancelled,
    Reopened,
}

impl StatusNotice {
    pub(crate) fn subject_and_header(
        self,
        locale: &'static Locale,
    ) -> (&'static str, &'static str) {
        match self {
            StatusNotice::Closed => (
                locale.scheduling_poll_closed_subject,
                locale.scheduling_poll_closed_header,
            ),
            StatusNotice::Cancelled => (
                locale.scheduling_poll_cancelled_subject,
                locale.scheduling_poll_cancelled_header,
            ),
            StatusNotice::Reopened => (
                locale.scheduling_poll_reopened_subject,
                locale.scheduling_poll_reopened_header,
            ),
        }
    }

    pub(crate) fn color(self) -> &'static str {
        match self {
            StatusNotice::Reopened => "info",
            StatusNotice::Closed | StatusNotice::Cancelled => "warning",
        }
    }
}

impl PollMail {
    pub fn poll_url(&self, poll: &Poll) -> String {
        self.site.site.poll_url(&self.site.base_url, poll)
    }

    pub fn personal_url(&self, poll: &Poll, token: &str) -> String {
        format!("{}/poll/{}#t={token}", self.site.base_url, poll.link_id)
    }

    fn notice(
        &self,
        poll: &Poll,
        locale: &'static Locale,
        subject: &str,
        header: &'static str,
        links: Links,
    ) -> Notice {
        let mut notice = Notice::new(
            locale.name,
            fill(subject, &[("{title}", poll.title.as_str())]),
        );
        notice.header = Some(header.to_string());
        notice.color = Some("info");
        notice.event_title = Some(poll.title.clone());
        notice.event_description = poll.description.clone();
        if let Some(deadline) = poll.deadline {
            notice.detail(
                locale.scheduling_label_deadline,
                format_time(locale.name, self.tz, deadline.timestamp()),
            );
        }
        notice.action = links.personal;
        if let Some(token) = links.prefs {
            notice.actions.push((
                locale.scheduling_poll_preferences_action,
                self.prefs_url(&token),
            ));
        }
        notice.footer = Some(locale.scheduling_poll_footer);
        notice
    }

    fn describe(&self, notice: &mut Notice, poll: &Poll, locale: &'static Locale) {
        if let Some(location) = poll.location.as_deref() {
            notice.detail(locale.scheduling_label_location, location);
        }
        let PollKind::Times(times) = &poll.kind else {
            return;
        };
        let mut choices = times.options.values().map(|option| {
            let (start, duration) = option_span(&option.when);
            Choice {
                start,
                duration,
                all_day: matches!(option.when, PollOptionTime::AllDay(_)),
            }
        });
        let Some(first) = choices.next() else {
            return;
        };
        let (first, last) = choices.fold((first, first), |(first, last), choice| {
            let begins = choice.begins(self.tz);
            (
                if begins < first.begins(self.tz) {
                    choice
                } else {
                    first
                },
                if begins > last.begins(self.tz) {
                    choice
                } else {
                    last
                },
            )
        });
        let value = match times.options.len() {
            1 => format_when(locale, self.tz, first),
            count => match TextFormatter::new(locale.name) {
                Ok(formatter) => {
                    let mut value = formatter.count(
                        &locale.scheduling_poll_option_count,
                        u64::try_from(count).unwrap_or(u64::MAX),
                    );
                    let first = format_day(&formatter, self.tz, first);
                    let last = format_day(&formatter, self.tz, last);
                    value.push_str(", ");
                    value.push_str(&first);
                    if last != first {
                        value.push_str(" \u{2013} ");
                        value.push_str(&last);
                    }
                    value
                }
                Err(_) => format_when(locale, self.tz, first),
            },
        };
        notice.detail(locale.scheduling_label_options, value);
    }

    fn prefs_url(&self, token: &str) -> String {
        format!("{}/poll/u#{token}", self.site.base_url)
    }

    pub fn envelope<'x>(
        &'x self,
        poll: &Poll,
        to: &'x str,
        from: (&'x str, Option<&'x str>),
    ) -> Envelope<'x> {
        Envelope {
            brand_account: poll.account_id.document_id(),
            from_local_part: from.0,
            from_name: from.1,
            sender_name: Some(self.organizer_name.as_str()),
            domain: &self.site.site.domain_name,
            to,
            reply_to: self.organizer_email.as_deref(),
            ics: None,
            ics_placement: IcsPlacement::Attachment,
        }
    }
}

impl Scheduler<'_> {
    pub(crate) async fn poll_mail(&self, poll: &Poll) -> trc::Result<Option<PollMail>> {
        let owner = poll.account_id.document_id();
        let Some((base_url, site)) = self.email_site(poll.domain_id.document_id()).await? else {
            return Ok(None);
        };
        let info = self.account_info(owner).await?;
        Ok(Some(PollMail {
            site: EmailSite {
                base_url,
                site,
                calendar_id: None,
            },
            organizer_name: self.account_display_name(owner).await?,
            organizer_email: info.addresses().first().cloned(),
            owner_language: i18n::locale_or_default(info.locale().as_str()).name,
            tz: self.poll_tz(poll).await?,
        }))
    }

    pub(crate) fn response_locale(
        &self,
        poll: &Poll,
        mail: &PollMail,
        response: &PollResponse,
    ) -> &'static Locale {
        i18n::locale_or_default(
            response
                .locale
                .or(poll.language)
                .map_or(mail.owner_language, |locale| locale.as_str()),
        )
    }

    pub(crate) async fn response_address(
        &self,
        response: &PollResponse,
    ) -> trc::Result<Option<String>> {
        if let Some(email) = &response.email {
            return Ok(Some(email.clone()));
        }
        match response.principal_id {
            Some(account_id) => Ok(self
                .account_info(account_id.document_id())
                .await?
                .addresses()
                .first()
                .cloned()),
            None => Ok(None),
        }
    }

    pub(crate) async fn poll_opted_out(&self, email: &str) -> trc::Result<bool> {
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
            .is_some_and(|opt_out| opt_out.object.polls))
    }

    pub(crate) async fn send_poll(
        &self,
        poll: &Poll,
        mail: &PollMail,
        to: &str,
        notice: &Notice,
        ics: Option<(&'static str, &str)>,
    ) {
        let config = &self.core.groupware.scheduling.poll;
        let mut envelope = mail.envelope(
            poll,
            to,
            (config.from_local_part.as_str(), config.from_name.as_deref()),
        );
        envelope.ics = ics;
        self.send_notice(envelope, notice).await;
    }

    fn personal_links(
        &self,
        poll_id: Id,
        poll: &Poll,
        mail: &PollMail,
        locale: &'static Locale,
        response_id: Id,
        response: &PollResponse,
    ) -> Links {
        Links {
            personal: self
                .edit_token(poll_id, response_id, response.generation)
                .map(|token| {
                    (
                        locale.scheduling_poll_open_action,
                        mail.personal_url(poll, &token),
                    )
                }),
            prefs: self.prefs_token(poll_id, response_id, response.generation),
        }
    }

    pub(crate) async fn send_poll_code(
        &self,
        poll: &Loaded<Poll>,
        mail: &PollMail,
        response: &PollResponse,
        code: &str,
    ) {
        let Some(email) = response
            .pending_email
            .as_deref()
            .or(response.email.as_deref())
        else {
            return;
        };
        let locale = self.response_locale(&poll.object, mail, response);
        let minutes = (self.core.groupware.scheduling.poll.code_expiry / 60)
            .max(1)
            .to_string();
        let mut notice = Notice::new(
            locale.name,
            fill(locale.scheduling_poll_code_subject, &[("{code}", code)]),
        );
        notice.header = Some(locale.scheduling_poll_code_header.to_string());
        notice.color = Some("info");
        notice.event_title = Some(poll.object.title.clone());
        notice.code = Some(code.to_string());
        notice.note = Some(fill(
            locale.scheduling_poll_code_text,
            &[("{minutes}", minutes.as_str())],
        ));
        notice.footer = Some(locale.scheduling_poll_footer);
        self.send_poll(&poll.object, mail, email, &notice, None)
            .await;
    }

    pub(crate) async fn send_poll_edit_link(
        &self,
        poll: &Loaded<Poll>,
        mail: &PollMail,
        response_id: Id,
        response: &PollResponse,
    ) {
        let Some(email) = response.email.as_deref() else {
            return;
        };
        let locale = self.response_locale(&poll.object, mail, response);
        let links = self.personal_links(poll.id, &poll.object, mail, locale, response_id, response);
        let answered = has_answered(response.status);
        let mut notice = mail.notice(
            &poll.object,
            locale,
            locale.scheduling_poll_edit_subject,
            if answered {
                locale.scheduling_poll_edit_header
            } else {
                locale.scheduling_poll_invite_header
            },
            links,
        );
        if answered {
            notice.note = Some(locale.scheduling_poll_edit_text.to_string());
        } else {
            mail.describe(&mut notice, &poll.object, locale);
            notice.note = Some(locale.scheduling_poll_personal_note.to_string());
        }
        self.send_poll(&poll.object, mail, email, &notice, None)
            .await;
    }

    pub(crate) async fn send_poll_invitation(
        &self,
        poll_id: Id,
        poll: &Poll,
        mail: &PollMail,
        response_id: Id,
        response: &PollResponse,
    ) -> trc::Result<bool> {
        let Some(email) = self.response_address(response).await? else {
            return Ok(false);
        };
        if self.poll_opted_out(&email).await? {
            return Ok(false);
        }
        let locale = self.response_locale(poll, mail, response);
        let links = self.personal_links(poll_id, poll, mail, locale, response_id, response);
        let name = mail.organizer_name.as_str();
        let mut notice = mail.notice(
            poll,
            locale,
            &fill(locale.scheduling_poll_invite_subject, &[("{name}", name)]),
            locale.scheduling_poll_invite_header,
            links,
        );
        greet(&mut notice, locale, response);
        mail.describe(&mut notice, poll, locale);
        notice.note = Some(format!(
            "{} {}",
            fill(locale.scheduling_poll_invite_text, &[("{name}", name)]),
            locale.scheduling_poll_personal_note
        ));
        self.send_poll(poll, mail, &email, &notice, None).await;
        self.mark_contacted(response_id).await;
        Ok(true)
    }

    pub(crate) async fn send_poll_reminder(
        &self,
        poll_id: Id,
        poll: &Poll,
        mail: &PollMail,
        response_id: Id,
        response: &PollResponse,
    ) -> trc::Result<bool> {
        if !response.wants_reminders
            || has_answered(response.status)
            || !is_counted(response.status)
        {
            return Ok(false);
        }
        let Some(email) = self.response_address(response).await? else {
            return Ok(false);
        };
        if self.poll_opted_out(&email).await? {
            return Ok(false);
        }
        let locale = self.response_locale(poll, mail, response);
        let links = self.personal_links(poll_id, poll, mail, locale, response_id, response);
        let mut notice = mail.notice(
            poll,
            locale,
            locale.scheduling_poll_reminder_subject,
            locale.scheduling_poll_reminder_header,
            links,
        );
        greet(&mut notice, locale, response);
        mail.describe(&mut notice, poll, locale);
        notice.note = Some(locale.scheduling_poll_personal_note.to_string());
        self.send_poll(poll, mail, &email, &notice, None).await;
        self.mark_contacted(response_id).await;
        Ok(true)
    }

    pub(crate) async fn notify_poll_status(
        &self,
        poll_id: Id,
        poll: &Poll,
        mail: &PollMail,
        kind: StatusNotice,
        responses: &[Loaded<PollResponse>],
        skip: &[String],
    ) -> trc::Result<usize> {
        let mut sent = 0;
        for response in responses {
            let object = &response.object;
            if !is_counted(object.status) || !object.wants_final {
                continue;
            }
            let Some(email) = self.response_address(object).await? else {
                continue;
            };
            if skip.iter().any(|skip| skip.eq_ignore_ascii_case(&email))
                || self.poll_opted_out(&email).await?
            {
                continue;
            }
            let locale = self.response_locale(poll, mail, object);
            let (subject, header) = kind.subject_and_header(locale);
            let links = self.personal_links(poll_id, poll, mail, locale, response.id, object);
            let mut notice = mail.notice(poll, locale, subject, header, links);
            notice.color = Some(kind.color());
            notice.quote = poll.status_message.clone();
            self.send_poll(poll, mail, &email, &notice, None).await;
            sent += 1;
        }
        Ok(sent)
    }

    pub(crate) async fn notify_organizers_closed(&self, poll_id: Id, poll: &Poll) {
        let Some(mail) = self.poll_mail_or_log(poll_id, poll).await else {
            return;
        };
        self.notify_organizers(poll_id, poll, &mail, |locale| {
            let mut notice = Notice::new(
                locale.name,
                fill(
                    locale.scheduling_poll_closed_subject,
                    &[("{title}", poll.title.as_str())],
                ),
            );
            notice.header = Some(locale.scheduling_poll_closed_header.to_string());
            notice
        })
        .await;
    }

    pub(crate) async fn organizer_recipients(
        &self,
        poll: &Poll,
    ) -> trc::Result<Vec<(String, &'static Locale)>> {
        let mut recipients = Vec::with_capacity(poll.co_host_ids.len() + 1);
        for account_id in std::iter::once(&poll.account_id).chain(poll.co_host_ids.iter()) {
            let info = self.account_info(account_id.document_id()).await?;
            if let Some(email) = info.addresses().first() {
                recipients.push((
                    email.clone(),
                    i18n::locale_or_default(info.locale().as_str()),
                ));
            }
        }
        Ok(recipients)
    }

    pub(crate) async fn notify_vote(
        &self,
        poll: &Loaded<Poll>,
        response_id: Id,
        response: &PollResponse,
        previous_update: Option<UTCDateTime>,
        now: u64,
    ) {
        trc::event!(
            Scheduling(trc::SchedulingEvent::PollResponse),
            AccountId = poll.object.account_id.document_id(),
            Id = poll.id.id(),
            DocumentId = response_id.id(),
        );
        if notifies_each_vote(&poll.object, response) {
            let task = Task::PollMessage(TaskPollMessage {
                action: TaskPollAction::VoteNotice,
                account_id: poll.object.account_id,
                document_id: response_id,
                status: TaskStatus::at(vote_notice_due(
                    response
                        .updated_at
                        .unwrap_or_else(|| UTCDateTime::from_timestamp(now.cast_signed())),
                )),
            });
            let mut batch = BatchBuilder::new();
            match previous_update {
                Some(previous) => {
                    batch.reschedule_task(task, vote_notice_due(previous).cast_unsigned())
                }
                None => batch.schedule_task(task),
            };
            if let Err(err) = self.commit_batch(batch).await {
                trc::error!(err.id(response_id.id()).caused_by(trc::location!()));
            }
        }
        self.queue_digest(poll, now).await;
    }

    pub(crate) async fn send_vote_notice(
        &self,
        poll_id: Id,
        poll: &Poll,
        response: &PollResponse,
    ) -> trc::Result<()> {
        let Some(mail) = self.poll_mail(poll).await? else {
            return Ok(());
        };
        let name = match response.name.as_deref().filter(|name| !name.is_empty()) {
            Some(name) => Some(Cow::Borrowed(name)),
            None => self.response_address(response).await?.map(Cow::Owned),
        };
        let max_grid_range = self.core.groupware.scheduling.poll.max_grid_range;
        self.notify_organizers(poll_id, poll, &mail, |locale| {
            let mut notice = Notice::new(
                locale.name,
                fill(
                    locale.scheduling_poll_vote_subject,
                    &[("{title}", poll.title.as_str())],
                ),
            );
            notice.header = Some(match name.as_deref() {
                Some(name) => fill(locale.scheduling_poll_vote_header, &[("{name}", name)]),
                None => locale.scheduling_poll_vote_header_someone.to_string(),
            });
            vote_answers(&mut notice, locale, mail.tz, poll, response, max_grid_range);
            notice
        })
        .await;
        Ok(())
    }

    pub(crate) async fn notify_comment(
        &self,
        poll: &Loaded<Poll>,
        author: &str,
        text: &str,
        now: u64,
    ) {
        if poll.object.notify_comments
            && let Some(mail) = self.poll_mail_or_log(poll.id, &poll.object).await
        {
            let excerpt = comment_excerpt(text);
            self.notify_organizers(poll.id, &poll.object, &mail, |locale| {
                let mut notice = Notice::new(
                    locale.name,
                    fill(
                        locale.scheduling_poll_comment_subject,
                        &[("{title}", poll.object.title.as_str())],
                    ),
                );
                notice.header = Some(fill(
                    locale.scheduling_poll_comment_header,
                    &[("{name}", author)],
                ));
                notice.quote = Some(excerpt.to_string());
                notice
            })
            .await;
        }
        self.queue_digest(poll, now).await;
    }

    async fn notify_organizers(
        &self,
        poll_id: Id,
        poll: &Poll,
        mail: &PollMail,
        compose: impl Fn(&'static Locale) -> Notice,
    ) {
        let recipients = match self.organizer_recipients(poll).await {
            Ok(recipients) => recipients,
            Err(err) => {
                trc::error!(err.id(poll_id.id()).caused_by(trc::location!()));
                return;
            }
        };
        let url = mail.poll_url(poll);
        for (email, locale) in recipients {
            let mut notice = compose(locale);
            notice.color = Some("info");
            notice.event_title = Some(poll.title.clone());
            notice.action = Some((locale.scheduling_poll_open_action, url.clone()));
            notice.footer = Some(locale.scheduling_poll_footer);
            self.send_poll(poll, mail, &email, &notice, None).await;
        }
    }

    pub(crate) async fn poll_mail_or_log(&self, poll_id: Id, poll: &Poll) -> Option<PollMail> {
        self.poll_mail(poll).await.unwrap_or_else(|err| {
            trc::error!(err.id(poll_id.id()).caused_by(trc::location!()));
            None
        })
    }

    async fn queue_digest(&self, poll: &Loaded<Poll>, now: u64) {
        let interval = self.core.groupware.scheduling.poll.follow_interval.max(60);
        let result = async {
            let first = self
                .in_memory_store()
                .key_incr(
                    KeyValue::with_prefix(KV_SCHEDULING, tagged_key(TAG_DIGEST, poll.id), 1)
                        .expires(interval),
                )
                .await
                .caused_by(trc::location!())?;
            if first == 1 {
                let mut batch = BatchBuilder::new();
                batch.schedule_task(Task::PollMessage(TaskPollMessage {
                    action: TaskPollAction::Digest,
                    account_id: poll.object.account_id,
                    document_id: poll.id,
                    status: TaskStatus::at(
                        i64::try_from(now.saturating_add(interval)).unwrap_or(i64::MAX),
                    ),
                }));
                self.commit_batch(batch).await.caused_by(trc::location!())?;
            }
            trc::Result::Ok(())
        }
        .await;
        if let Err(err) = result {
            trc::error!(err.id(poll.id.id()).caused_by(trc::location!()));
        }
    }

    pub(crate) async fn send_poll_digest(
        &self,
        poll_id: Id,
        poll: &Poll,
        since: i64,
    ) -> trc::Result<()> {
        let responses = self.poll_responses(poll_id).await?;
        let mut names = String::new();
        for name in responses
            .iter()
            .filter(|response| {
                has_answered(response.object.status)
                    && response
                        .object
                        .updated_at
                        .is_some_and(|at| at.timestamp() > since)
            })
            .filter_map(|response| response.object.name.as_deref())
        {
            if !names.is_empty() {
                names.push_str(", ");
            }
            names.push_str(name);
        }
        let comments = poll
            .comments
            .values()
            .filter(|comment| comment.created_at.timestamp() > since)
            .count();
        if names.is_empty() && comments == 0 {
            return Ok(());
        }
        let Some(mail) = self.poll_mail(poll).await? else {
            return Ok(());
        };
        let organizers = if poll.notify_votes == PollNotifyMode::Digest {
            self.organizer_recipients(poll).await?
        } else {
            Vec::new()
        };
        let comment_count = comments.to_string();
        let title = [("{title}", poll.title.as_str())];
        for response in &responses {
            let object = &response.object;
            if !object.follow_votes || !has_answered(object.status) {
                continue;
            }
            let email = match self.response_address(object).await {
                Ok(Some(email)) => email,
                Ok(None) => continue,
                Err(err) => {
                    trc::error!(err.id(response.id.id()).caused_by(trc::location!()));
                    continue;
                }
            };
            match self.poll_opted_out(&email).await {
                Ok(false) => {}
                Ok(true) => continue,
                Err(err) => {
                    trc::error!(err.id(response.id.id()).caused_by(trc::location!()));
                    continue;
                }
            }
            let locale = self.response_locale(poll, &mail, object);
            let links = self.personal_links(poll_id, poll, &mail, locale, response.id, object);
            let mut notice = mail.notice(
                poll,
                locale,
                locale.scheduling_poll_vote_subject,
                locale.scheduling_poll_digest_header,
                links,
            );
            digest_details(&mut notice, locale, &names, comments, &comment_count);
            self.send_poll(poll, &mail, &email, &notice, None).await;
        }
        if !organizers.is_empty() {
            let url = mail.poll_url(poll);
            for (email, locale) in organizers {
                let mut notice = Notice::new(
                    locale.name,
                    fill(locale.scheduling_poll_vote_subject, &title),
                );
                notice.header = Some(locale.scheduling_poll_digest_header.to_string());
                notice.color = Some("info");
                notice.event_title = Some(poll.title.clone());
                digest_details(&mut notice, locale, &names, comments, &comment_count);
                notice.action = Some((locale.scheduling_poll_open_action, url.clone()));
                notice.footer = Some(locale.scheduling_poll_footer);
                self.send_poll(poll, &mail, &email, &notice, None).await;
            }
        }
        Ok(())
    }

    async fn mark_contacted(&self, response_id: Id) {
        if let Err(err) = self
            .in_memory_store()
            .key_set(
                KeyValue::with_prefix(
                    KV_SCHEDULING,
                    tagged_key(TAG_CONTACTED, response_id),
                    vec![1],
                )
                .expires(CONTACT_FLOOR),
            )
            .await
        {
            trc::error!(err.caused_by(trc::location!()));
        }
    }

    pub(crate) async fn recently_contacted(&self, response_id: Id) -> trc::Result<bool> {
        self.in_memory_store()
            .key_exists(
                KeyValue::<()>::build_key(KV_SCHEDULING, tagged_key(TAG_CONTACTED, response_id))
                    .as_slice(),
            )
            .await
            .caused_by(trc::location!())
    }
}

pub(crate) const TAG_CONTACTED: u8 = b'R';
pub(crate) const CONTACT_FLOOR: u64 = 3600;

pub(crate) fn notifies_each_vote(poll: &Poll, response: &PollResponse) -> bool {
    poll.notify_votes == PollNotifyMode::Each
        && response.principal_id.is_none_or(|principal| {
            principal != poll.account_id && !poll.co_host_ids.contains(&principal)
        })
}

#[cfg(not(stalwart_tests))]
const VOTE_NOTICE_DELAY: i64 = 300;
#[cfg(stalwart_tests)]
const VOTE_NOTICE_DELAY: i64 = 2;

fn vote_notice_due(updated_at: UTCDateTime) -> i64 {
    updated_at.timestamp().saturating_add(VOTE_NOTICE_DELAY)
}

fn vote_answers(
    notice: &mut Notice,
    locale: &'static Locale,
    tz: Tz,
    poll: &Poll,
    response: &PollResponse,
    max_grid_range: u64,
) {
    let times = match &poll.kind {
        PollKind::Times(times) => times,
        PollKind::Grid(grid) => {
            if response.availability_revision == poll.option_revision
                && let Some(layout) = GridLayout::new(grid, max_grid_range)
                && let Some(availability) = response
                    .availability
                    .as_deref()
                    .and_then(|encoded| Availability::decode(&layout, encoded))
                && let Ok(formatter) = TextFormatter::new(locale.name)
            {
                let (yes, if_need_be) = availability.answer_counts();
                for (label, count) in [
                    (locale.scheduling_label_yes, yes),
                    (locale.scheduling_label_if_need_be, if_need_be),
                ] {
                    if count > 0 {
                        notice.detail(
                            label,
                            formatter.count(&locale.scheduling_poll_slot_count, count),
                        );
                    }
                }
            }
            return;
        }
    };
    for (key, option) in times.options.iter() {
        let label = match response
            .votes
            .get(key)
            .filter(|vote| vote.revision == option.revision)
            .map(|vote| vote.answer)
        {
            Some(PollAnswer::Yes) => locale.scheduling_label_yes,
            Some(PollAnswer::IfNeedBe) => locale.scheduling_label_if_need_be,
            _ => continue,
        };
        let (start, duration) = option_span(&option.when);
        notice.detail(
            label,
            format_when(
                locale,
                tz,
                Choice {
                    start,
                    duration,
                    all_day: matches!(option.when, PollOptionTime::AllDay(_)),
                },
            ),
        );
    }
}

fn format_day(formatter: &TextFormatter, tz: Tz, choice: Choice) -> String {
    formatter.field_to_string(
        &ItipValue::Time(ItipTime {
            start: choice.start,
            tz_id: if choice.all_day { Tz::UTC } else { tz }.as_id(),
            kind: ItipTimeKind::Date,
        }),
        DateStyle::Long,
    )
}

fn comment_excerpt(text: &str) -> Cow<'_, str> {
    match text.get(..text.floor_char_boundary(MAX_COMMENT_EXCERPT)) {
        Some(excerpt) if excerpt.len() < text.len() => Cow::Owned(format!("{excerpt}\u{2026}")),
        _ => Cow::Borrowed(text),
    }
}

fn greet(notice: &mut Notice, locale: &'static Locale, response: &PollResponse) {
    if let Some(name) = response.name.as_deref().filter(|name| !name.is_empty()) {
        notice.header = Some(fill(
            locale.scheduling_poll_invite_greeting,
            &[("{name}", name)],
        ));
    }
}

fn digest_details(
    notice: &mut Notice,
    locale: &'static Locale,
    names: &str,
    comments: usize,
    comment_count: &str,
) {
    notice.detail(locale.scheduling_label_answered, names);
    if comments > 0 {
        notice.detail(locale.scheduling_label_comments, comment_count);
    }
}
