/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{commit::EmailSite, page::location_key, view::location_text};
use crate::{
    Scheduler,
    mail::{Envelope, IcsPlacement, Notice, fill, format_time},
};
use calcard::common::timezone::Tz;
use common::i18n::{self, Locale};
use groupware::calendar::working_hours::ResolveTz;
use registry::{
    schema::{
        enums::{
            BookingActor, BookingCancelReason, BookingInvitationMode, BookingRecipient,
            BookingStatus,
        },
        structs::{Booking, BookingKind, BookingPage, BookingProfile, BookingReminder},
    },
    types::EnumImpl,
};
use std::{borrow::Cow, mem};
use types::id::Id;

const WEBUI_PREFIXES: [&str; 2] = ["account", "admin"];

pub(crate) struct NoticeContext<'x> {
    pub page: &'x BookingPage,
    pub profile: &'x BookingProfile,
    pub email_site: &'x EmailSite,
    pub booking: &'x Booking,
    pub tz: Tz,
    pub from_local_part: &'x str,
    pub from_name: Option<&'x str>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    Rescheduled { previous_start: i64 },
    Cancelled,
    Expired,
    Declined,
    RescheduleRequested,
}

#[derive(Clone, Copy)]
pub(crate) enum ChangeActor {
    Booker,
    Account(u32),
    System,
}

struct Host {
    account_id: u32,
    name: String,
    email: Option<String>,
    language: &'static str,
}

impl NoticeContext<'_> {
    fn booker_locale(&self) -> &'static Locale {
        i18n::locale_or_default(
            self.booking
                .locale
                .map_or("en-US", |locale| locale.as_str()),
        )
    }

    fn booker_tz(&self) -> Tz {
        match self.booking.time_zone {
            Some(time_zone) => time_zone.resolve_tz(),
            None => self.tz,
        }
    }

    fn location(&self) -> Option<String> {
        let choice = self.booking.location.as_ref()?;
        self.page
            .locations
            .values()
            .find(|location| location_key(location) == choice.key)
            .and_then(|location| location_text(location, choice.value.as_deref()).1)
    }

    fn page_url(&self) -> String {
        format!(
            "{}{}",
            self.email_site.base_url,
            self.email_site.site.page_path(
                self.profile.slug.as_deref().unwrap_or_default(),
                &self.page.slug
            )
        )
    }

    fn envelope<'y>(&'y self, to: &'y str, reply_to: Option<&'y str>) -> Envelope<'y> {
        Envelope {
            brand_account: self.page.account_id.document_id(),
            from_local_part: self.from_local_part,
            from_name: self.from_name,
            sender_name: self.profile.display_name.as_deref(),
            domain: &self.email_site.site.domain_name,
            to,
            reply_to,
            ics: None,
            ics_placement: match self.page.confirmation.invitation_mode {
                BookingInvitationMode::Invitation => IcsPlacement::Inline,
                BookingInvitationMode::Email => IcsPlacement::Attachment,
            },
        }
    }

    fn guests_by_notice(&self) -> bool {
        matches!(
            self.page.confirmation.invitation_mode,
            BookingInvitationMode::Email
        )
    }
}

fn ics_mails<'x>(
    ics: &'x [(&'static str, &'x str)],
) -> impl Iterator<Item = Option<(&'static str, &'x str)>> {
    ics.iter()
        .copied()
        .map(Some)
        .chain(ics.is_empty().then_some(None))
}

impl Scheduler<'_> {
    pub(crate) async fn notify_booked(
        &self,
        ctx: &NoticeContext<'_>,
        booking_id: Id,
        manage: Option<&str>,
        booker_ics: Option<String>,
    ) {
        let booking = ctx.booking;
        let hosts = match self.booking_hosts(ctx).await {
            Ok(hosts) => hosts,
            Err(err) => {
                trc::error!(err.caused_by(trc::location!()));
                return;
            }
        };
        let host_names = join_names(&hosts);
        let reply_to = self.reply_to(ctx, &hosts);
        let locale = ctx.booker_locale();
        let title = ctx.page.name.as_str();
        let confirmed = booking.status == BookingStatus::Confirmed;

        let mut notice = if confirmed {
            let mut notice = Notice::new(
                locale.name,
                fill(
                    locale.scheduling_booking_confirmed_subject,
                    &[("{title}", title)],
                ),
            );
            notice.header = Some(if booking.source == BookingActor::Booker {
                locale.scheduling_booking_confirmed_header.to_string()
            } else {
                fill(
                    locale.scheduling_booking_booked_for_you_header,
                    &[("{name}", host_names.as_str())],
                )
            });
            notice.color = Some("info");
            notice
        } else {
            let mut notice = Notice::new(
                locale.name,
                fill(
                    locale.scheduling_booking_requested_subject,
                    &[("{title}", title)],
                ),
            );
            notice.header = Some(locale.scheduling_booking_requested_header.to_string());
            notice.color = Some("warning");
            notice.note = Some(fill(
                locale.scheduling_booking_requested_text,
                &[("{name}", host_names.as_str())],
            ));
            notice
        };
        notice.event_title = Some(title.to_string());
        self.booker_details(ctx, locale, &host_names, &mut notice);
        notice.footer = Some(locale.scheduling_booking_footer);
        if let Some(manage) = manage {
            notice.action = Some((
                locale.scheduling_booking_manage_action,
                manage_url(&ctx.email_site.base_url, manage),
            ));
        }
        let ics = booker_ics
            .as_deref()
            .filter(|_| confirmed)
            .map(|ics| ("REQUEST", ics));
        let mut envelope = ctx.envelope(&booking.booker_email, reply_to.as_deref());
        envelope.ics = ics;
        self.send_notice(envelope, &notice).await;

        if ics.is_some() && !booking.guests.is_empty() && ctx.guests_by_notice() {
            notice.action = None;
            for guest in booking.guests.iter() {
                let mut envelope = ctx.envelope(guest, reply_to.as_deref());
                envelope.ics = ics;
                self.send_notice(envelope, &notice).await;
            }
        }

        self.notify_hosts(ctx, booking_id, &hosts, confirmed).await;
    }

    pub(crate) async fn notify_booked_hosts(&self, ctx: &NoticeContext<'_>, booking_id: Id) {
        match self.booking_hosts(ctx).await {
            Ok(hosts) => {
                let confirmed = ctx.booking.status == BookingStatus::Confirmed;
                self.notify_hosts(ctx, booking_id, &hosts, confirmed).await;
            }
            Err(err) => {
                trc::error!(err.caused_by(trc::location!()));
            }
        }
    }

    pub(crate) async fn notify_change(
        &self,
        ctx: &NoticeContext<'_>,
        change: Change,
        actor: ChangeActor,
        manage: Option<&str>,
        ics: &[(&'static str, &str)],
    ) {
        let booking = ctx.booking;
        let hosts = match self.booking_hosts(ctx).await {
            Ok(hosts) => hosts,
            Err(err) => {
                trc::error!(err.caused_by(trc::location!()));
                return;
            }
        };
        let host_names = join_names(&hosts);
        let reply_to = self.reply_to(ctx, &hosts);
        let title = ctx.page.name.as_str();
        let reason = booking
            .cancellation
            .as_ref()
            .and_then(|cancellation| cancellation.reason);
        let message = match change {
            Change::Declined | Change::RescheduleRequested => booking.host_message.clone(),
            _ => booking
                .cancellation
                .as_ref()
                .and_then(|cancellation| cancellation.message.clone())
                .or_else(|| booking.reschedule_reason.clone()),
        };

        let (quote, note) = match actor {
            ChangeActor::Booker => (None, message),
            ChangeActor::Account(_) | ChangeActor::System => (message, None),
        };

        let locale = ctx.booker_locale();
        let (subject, header, color) = match change {
            Change::Rescheduled { .. } => (
                locale.scheduling_booking_rescheduled_subject,
                locale.scheduling_booking_rescheduled_header,
                "info",
            ),
            Change::Cancelled => (
                locale.scheduling_booking_cancelled_subject,
                locale.scheduling_booking_cancelled_header,
                "danger",
            ),
            Change::Expired => (
                locale.scheduling_booking_expired_subject,
                locale.scheduling_booking_expired_header,
                "warning",
            ),
            Change::Declined => (
                locale.scheduling_booking_declined_subject,
                locale.scheduling_booking_declined_header,
                "danger",
            ),
            Change::RescheduleRequested => (
                locale.scheduling_booking_reschedule_request_subject,
                locale.scheduling_booking_reschedule_request_header,
                "warning",
            ),
        };
        let mut notice = Notice::new(locale.name, fill(subject, &[("{title}", title)]));
        notice.header = Some(fill(header, &[("{name}", host_names.as_str())]));
        notice.color = Some(color);
        notice.event_title = Some(title.to_string());
        notice.quote = quote.clone();
        self.change_details(ctx, locale, ctx.booker_tz(), change, &mut notice);
        notice.detail(locale.scheduling_label_with, host_names.as_str());
        if let Some(reason) = reason {
            notice.detail(locale.scheduling_label_reason, reason_label(locale, reason));
        }
        if let Some(note) = &note {
            notice.detail(locale.scheduling_label_note, note.as_str());
        }
        notice.footer = Some(locale.scheduling_booking_footer);
        match (change, manage) {
            (Change::Rescheduled { .. }, Some(manage)) => {
                notice.action = Some((
                    locale.scheduling_booking_manage_action,
                    manage_url(&ctx.email_site.base_url, manage),
                ));
            }
            (Change::RescheduleRequested, Some(manage)) => {
                notice.action = Some((
                    locale.scheduling_booking_reschedule_action,
                    manage_url(&ctx.email_site.base_url, manage),
                ));
            }
            _ => {
                notice.action = Some((locale.scheduling_booking_book_again_action, ctx.page_url()));
            }
        }
        for part in ics_mails(ics) {
            let mut envelope = ctx.envelope(&booking.booker_email, reply_to.as_deref());
            envelope.ics = part;
            self.send_notice(envelope, &notice).await;
        }
        if !ics.is_empty() && !booking.guests.is_empty() && ctx.guests_by_notice() {
            notice.quote = None;
            notice
                .details
                .retain(|detail| detail.key != locale.scheduling_label_note);
            notice.action = None;
            for guest in booking.guests.iter() {
                for part in ics_mails(ics) {
                    let mut envelope = ctx.envelope(guest, reply_to.as_deref());
                    envelope.ics = part;
                    self.send_notice(envelope, &notice).await;
                }
            }
        }
        let host_texts: fn(&Locale) -> (&'static str, &'static str) = match (change, actor) {
            (Change::Rescheduled { .. }, _) => |locale| {
                (
                    locale.scheduling_host_rescheduled_subject,
                    locale.scheduling_host_rescheduled_header,
                )
            },
            (Change::Cancelled, ChangeActor::System) => |locale| {
                (
                    locale.scheduling_booking_cancelled_subject,
                    locale.scheduling_host_reschedule_expired_header,
                )
            },
            (Change::Cancelled, _) => |locale| {
                (
                    locale.scheduling_host_cancelled_subject,
                    locale.scheduling_host_cancelled_header,
                )
            },
            (Change::Expired, _) => |locale| {
                (
                    locale.scheduling_host_expired_subject,
                    locale.scheduling_host_expired_header,
                )
            },
            (Change::Declined | Change::RescheduleRequested, _) => return,
        };
        let actor_id = match actor {
            ChangeActor::Account(account_id) => Some(account_id),
            ChangeActor::Booker | ChangeActor::System => None,
        };
        let name = match (change, actor_id) {
            (Change::Rescheduled { .. } | Change::Cancelled, Some(account_id)) => {
                match hosts.iter().find(|host| host.account_id == account_id) {
                    Some(host) => Cow::Borrowed(host.name.as_str()),
                    None => match self.account_display_name(account_id).await {
                        Ok(name) => Cow::Owned(name),
                        Err(err) => {
                            trc::error!(err.caused_by(trc::location!()));
                            return;
                        }
                    },
                }
            }
            _ => Cow::Borrowed(booking.booker_name.as_str()),
        };

        let owner_language = match self.account_info(ctx.page.account_id.document_id()).await {
            Ok(info) => info.locale().as_str(),
            Err(err) => {
                trc::error!(err.caused_by(trc::location!()));
                return;
            }
        };
        for (email, language) in host_recipients(ctx, &hosts, owner_language, actor_id) {
            let locale = i18n::locale_or_default(language);
            let (subject, header) = host_texts(locale);
            let mut notice = Notice::new(
                locale.name,
                fill(subject, &[("{title}", title), ("{name}", name.as_ref())]),
            );
            notice.header = Some(header.to_string());
            notice.color = Some(color);
            notice.event_title = Some(title.to_string());
            notice.quote = quote.clone();
            self.change_details(ctx, locale, ctx.tz, change, &mut notice);
            notice
                .detail(
                    locale.scheduling_label_booked_by,
                    booking.booker_name.as_str(),
                )
                .detail(locale.scheduling_label_email, booking.booker_email.as_str());
            if let Some(reason) = reason {
                notice.detail(locale.scheduling_label_reason, reason_label(locale, reason));
            }
            if let Some(note) = &note {
                notice.detail(locale.scheduling_label_note, note.as_str());
            }
            notice.footer = Some(locale.scheduling_host_footer);
            self.send_notice(
                ctx.envelope(email, Some(booking.booker_email.as_str())),
                &notice,
            )
            .await;
        }
    }

    fn change_details(
        &self,
        ctx: &NoticeContext<'_>,
        locale: &'static Locale,
        tz: Tz,
        change: Change,
        notice: &mut Notice,
    ) {
        let when = format_time(locale.name, tz, ctx.booking.start.timestamp());
        match change {
            Change::Rescheduled { previous_start } => {
                notice.detail(locale.scheduling_label_when, when).detail(
                    locale.scheduling_label_previously,
                    format_time(locale.name, tz, previous_start),
                );
            }
            Change::Cancelled | Change::Expired | Change::Declined => {
                notice.detail(locale.scheduling_label_when, when);
            }
            Change::RescheduleRequested => {
                notice.detail(locale.scheduling_label_current_time, when);
                let suggested = &ctx.booking.suggested_times;
                let mut label = if suggested.len() > 1 {
                    locale.scheduling_label_suggested_times
                } else {
                    locale.scheduling_label_suggested
                };
                for time in suggested.values() {
                    notice.detail(
                        mem::take(&mut label),
                        format_time(locale.name, tz, time.start.timestamp()),
                    );
                }
                notice.note = Some(locale.scheduling_booking_reschedule_note.to_string());
            }
        }
    }

    pub(crate) async fn send_reminder(
        &self,
        ctx: &NoticeContext<'_>,
        reminder: &BookingReminder,
        manage: Option<&str>,
        opted_out: &[String],
    ) {
        let booking = ctx.booking;
        let hosts = match self.booking_hosts(ctx).await {
            Ok(hosts) => hosts,
            Err(err) => {
                trc::error!(err.caused_by(trc::location!()));
                return;
            }
        };
        let host_names = join_names(&hosts);
        let wants = |recipient| reminder.recipients.iter().any(|r| *r == recipient);
        let skip = |email: &str| opted_out.iter().any(|o| o.eq_ignore_ascii_case(email));
        let mut booker_side: Vec<&str> = Vec::new();
        if wants(BookingRecipient::Booker) && booking.email_reminders {
            booker_side.push(booking.booker_email.as_str());
        }
        if wants(BookingRecipient::Guests) {
            booker_side.extend(booking.guests.iter().map(String::as_str));
        }
        booker_side.extend(reminder.extra_recipients.iter().map(String::as_str));
        let locale = ctx.booker_locale();
        let reply_to = self.reply_to(ctx, &hosts);
        let conference = booking.conference.as_ref();
        for (index, email) in booker_side.into_iter().enumerate() {
            if skip(email) {
                continue;
            }
            let mut notice = self.reminder_notice(
                ctx,
                reminder,
                locale,
                ctx.booker_tz(),
                &host_names,
                conference.and_then(|conference| conference.join_url.as_deref()),
            );
            if index == 0
                && email == booking.booker_email
                && let Some(manage) = manage
            {
                notice.action = Some((
                    locale.scheduling_booking_manage_action,
                    manage_url(&ctx.email_site.base_url, manage),
                ));
            }
            notice.footer = Some(locale.scheduling_booking_footer);
            self.send_notice(ctx.envelope(email, reply_to.as_deref()), &notice)
                .await;
        }
        if wants(BookingRecipient::Hosts) {
            for host in &hosts {
                let Some(email) = host.email.as_deref() else {
                    continue;
                };
                let locale = i18n::locale_or_default(host.language);
                let mut notice = self.reminder_notice(
                    ctx,
                    reminder,
                    locale,
                    ctx.tz,
                    &host_names,
                    conference.and_then(|conference| conference.host_url.as_deref()),
                );
                notice
                    .detail(
                        locale.scheduling_label_booked_by,
                        booking.booker_name.as_str(),
                    )
                    .detail(locale.scheduling_label_email, booking.booker_email.as_str());
                notice.footer = Some(locale.scheduling_host_footer);
                self.send_notice(
                    ctx.envelope(email, Some(booking.booker_email.as_str())),
                    &notice,
                )
                .await;
            }
        }
    }

    fn reminder_notice(
        &self,
        ctx: &NoticeContext<'_>,
        reminder: &BookingReminder,
        locale: &'static Locale,
        tz: Tz,
        host_names: &str,
        join_url: Option<&str>,
    ) -> Notice {
        let title = ctx.page.name.as_str();
        let subject = match reminder.subject.as_deref().filter(|s| !s.is_empty()) {
            Some(subject) => subject.to_string(),
            None => fill(
                locale.scheduling_booking_reminder_subject,
                &[("{title}", title)],
            ),
        };
        let mut notice = Notice::new(locale.name, subject);
        notice.header = Some(locale.scheduling_booking_reminder_header.to_string());
        notice.color = Some("info");
        notice.event_title = Some(title.to_string());
        notice.note = reminder.message.clone();
        notice
            .detail(
                locale.scheduling_label_when,
                format_time(locale.name, tz, ctx.booking.start.timestamp()),
            )
            .detail(locale.scheduling_label_with, host_names)
            .detail(
                locale.scheduling_label_location,
                ctx.location().unwrap_or_default(),
            );
        if let Some(join_url) = join_url {
            notice.detail_link(
                locale.scheduling_label_join,
                join_url.to_string(),
                join_url.to_string(),
            );
        }
        notice
    }

    pub(crate) async fn send_verification(
        &self,
        ctx: &NoticeContext<'_>,
        code: Option<&str>,
        link_token: Option<&str>,
    ) {
        let locale = ctx.booker_locale();
        let title = ctx.page.name.as_str();
        let mut notice = match (code, link_token) {
            (Some(code), _) => {
                let minutes = (self.core.groupware.scheduling.booking.code_expiry / 60)
                    .max(1)
                    .to_string();
                let mut notice = Notice::new(
                    locale.name,
                    fill(locale.scheduling_booking_code_subject, &[("{code}", code)]),
                );
                notice.header = Some(locale.scheduling_booking_code_header.to_string());
                notice.code = Some(code.to_string());
                notice.note = Some(fill(
                    locale.scheduling_booking_code_text,
                    &[("{minutes}", minutes.as_str())],
                ));
                notice
            }
            (None, Some(token)) => {
                let mut notice = Notice::new(
                    locale.name,
                    fill(
                        locale.scheduling_booking_link_subject,
                        &[("{title}", title)],
                    ),
                );
                notice.header = Some(locale.scheduling_booking_link_header.to_string());
                notice.note = Some(locale.scheduling_booking_link_text.to_string());
                notice.action = Some((
                    locale.scheduling_booking_link_action,
                    format!("{}/book/v#{token}", ctx.email_site.base_url),
                ));
                notice
            }
            (None, None) => return,
        };
        notice.color = Some("info");
        notice.event_title = Some(title.to_string());
        notice.detail(
            locale.scheduling_label_when,
            format_time(locale.name, ctx.booker_tz(), ctx.booking.start.timestamp()),
        );
        notice.footer = Some(locale.scheduling_booking_footer);
        let envelope = ctx.envelope(&ctx.booking.booker_email, None);
        self.send_notice(envelope, &notice).await;
    }

    async fn notify_hosts(
        &self,
        ctx: &NoticeContext<'_>,
        booking_id: Id,
        hosts: &[Host],
        confirmed: bool,
    ) {
        let booking = ctx.booking;
        let title = ctx.page.name.as_str();
        let booking_url = self.webui_booking_url(booking_id);
        let owner_language = match self.account_info(ctx.page.account_id.document_id()).await {
            Ok(info) => info.locale().as_str(),
            Err(err) => {
                trc::error!(err.caused_by(trc::location!()));
                return;
            }
        };
        let recipients = host_recipients(ctx, hosts, owner_language, None);
        let location = ctx.location();
        for (email, language) in recipients {
            let locale = i18n::locale_or_default(language);
            let (subject, header) = if confirmed {
                (
                    locale.scheduling_host_new_subject,
                    locale.scheduling_host_new_header,
                )
            } else {
                (
                    locale.scheduling_host_request_subject,
                    locale.scheduling_host_request_header,
                )
            };
            let mut notice = Notice::new(
                locale.name,
                fill(
                    subject,
                    &[("{title}", title), ("{name}", booking.booker_name.as_str())],
                ),
            );
            notice.header = Some(header.to_string());
            notice.color = Some(if confirmed { "info" } else { "warning" });
            notice.event_title = Some(title.to_string());
            notice.quote = booking.note.clone();
            notice
                .detail(
                    locale.scheduling_label_when,
                    format_time(locale.name, ctx.tz, booking.start.timestamp()),
                )
                .detail(
                    locale.scheduling_label_booked_by,
                    booking.booker_name.as_str(),
                )
                .detail(locale.scheduling_label_email, booking.booker_email.as_str())
                .detail(
                    locale.scheduling_label_phone,
                    booking.booker_phone.clone().unwrap_or_default(),
                )
                .detail(locale.scheduling_label_guests, join(booking.guests.iter()))
                .detail(
                    locale.scheduling_label_location,
                    location.clone().unwrap_or_default(),
                );
            if let Some(host_url) = booking
                .conference
                .as_ref()
                .and_then(|conference| conference.host_url.clone())
            {
                notice.detail_link(locale.scheduling_label_join, host_url.clone(), host_url);
            }
            for answer in booking.answers.values() {
                let label = ctx
                    .page
                    .form
                    .questions
                    .values()
                    .find(|question| question.key == answer.key)
                    .map_or_else(|| answer.key.clone(), |question| question.label.clone());
                notice.detail(Cow::Owned(label), join(answer.values.iter()));
            }
            notice.action = Some((
                if confirmed {
                    locale.scheduling_host_open_action
                } else {
                    locale.scheduling_host_review_action
                },
                booking_url.clone(),
            ));
            notice.footer = Some(locale.scheduling_host_footer);
            let envelope = ctx.envelope(email, Some(booking.booker_email.as_str()));
            self.send_notice(envelope, &notice).await;
        }
    }

    fn booker_details(
        &self,
        ctx: &NoticeContext<'_>,
        locale: &'static Locale,
        host_names: &str,
        notice: &mut Notice,
    ) {
        let booking = ctx.booking;
        notice
            .detail(
                locale.scheduling_label_when,
                format_time(locale.name, ctx.booker_tz(), booking.start.timestamp()),
            )
            .detail(locale.scheduling_label_with, host_names)
            .detail(
                locale.scheduling_label_location,
                ctx.location().unwrap_or_default(),
            )
            .detail(locale.scheduling_label_guests, join(booking.guests.iter()));
        if let Some(join_url) = booking
            .conference
            .as_ref()
            .and_then(|conference| conference.join_url.clone())
        {
            notice.detail_link(locale.scheduling_label_join, join_url.clone(), join_url);
        }
        if booking.status == BookingStatus::Confirmed {
            for link in ctx.page.confirmation.links.values() {
                notice.detail_link(link.label.clone(), link.url.clone(), link.url.clone());
            }
        }
        notice
            .actions
            .push((locale.scheduling_booking_book_again_action, ctx.page_url()));
    }

    async fn booking_hosts(&self, ctx: &NoticeContext<'_>) -> trc::Result<Vec<Host>> {
        let booking = ctx.booking;
        let ids = match ctx.page.kind {
            BookingKind::Resource(_) => &booking.resource_ids,
            _ => &booking.host_ids,
        };
        let mut hosts = Vec::with_capacity(ids.len());
        for id in ids.iter() {
            let account_id = id.document_id();
            let info = self.account_info(account_id).await?;
            hosts.push(Host {
                account_id,
                name: self.account_display_name(account_id).await?,
                email: info.addresses().first().cloned(),
                language: info.locale().as_str(),
            });
        }
        if matches!(ctx.page.kind, BookingKind::Resource(_)) {
            let owner_id = ctx.page.account_id.document_id();
            let info = self.account_info(owner_id).await?;
            for id in booking.host_ids.iter() {
                if id.document_id() == owner_id {
                    hosts.push(Host {
                        account_id: owner_id,
                        name: self.account_display_name(owner_id).await?,
                        email: info.addresses().first().cloned(),
                        language: info.locale().as_str(),
                    });
                }
            }
        }
        Ok(hosts)
    }

    fn webui_booking_url(&self, booking_id: Id) -> String {
        let applications = &self.inner.data.applications;
        let prefix = WEBUI_PREFIXES
            .into_iter()
            .find(|prefix| applications.has_prefix(prefix))
            .unwrap_or(WEBUI_PREFIXES[0]);
        format!(
            "{}/{prefix}/Account/x:Booking/{booking_id}",
            self.core.network.http.url_https
        )
    }

    fn reply_to(&self, ctx: &NoticeContext<'_>, hosts: &[Host]) -> Option<String> {
        let confirmation = &ctx.page.confirmation;
        if let Some(reply_to) = confirmation.reply_to.as_ref().filter(|r| !r.is_empty()) {
            return Some(reply_to.clone());
        }
        if confirmation.hide_host_email {
            return None;
        }
        hosts.iter().find_map(|host| host.email.clone())
    }
}

fn host_recipients<'x>(
    ctx: &'x NoticeContext<'_>,
    hosts: &'x [Host],
    owner_language: &'static str,
    actor_id: Option<u32>,
) -> Vec<(&'x str, &'static str)> {
    let mut recipients: Vec<(&str, &'static str)> = hosts
        .iter()
        .filter(|host| Some(host.account_id) != actor_id)
        .filter_map(|host| host.email.as_deref().map(|email| (email, host.language)))
        .collect();
    for address in ctx.profile.notify_addresses.iter() {
        if !recipients
            .iter()
            .any(|(email, _)| email.eq_ignore_ascii_case(address))
        {
            recipients.push((address.as_str(), owner_language));
        }
    }
    recipients
}

fn reason_label(locale: &'static Locale, reason: BookingCancelReason) -> &'static str {
    match reason {
        BookingCancelReason::ScheduleConflict => locale.scheduling_reason_schedule_conflict,
        BookingCancelReason::NotNeeded => locale.scheduling_reason_not_needed,
        BookingCancelReason::WentElsewhere => locale.scheduling_reason_went_elsewhere,
        BookingCancelReason::Other => locale.scheduling_reason_other,
    }
}

pub(crate) fn manage_url(base_url: &str, token: &str) -> String {
    format!("{base_url}/book/m#{token}")
}

fn join_names(hosts: &[Host]) -> String {
    join(hosts.iter().map(|host| &host.name))
}

fn join<'x>(items: impl Iterator<Item = &'x String>) -> String {
    let mut out = String::new();
    for item in items {
        if !out.is_empty() {
            out.push_str(", ");
        }
        out.push_str(item);
    }
    out
}
