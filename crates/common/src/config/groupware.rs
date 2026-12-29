/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{config::scheduling::SchedulingConfig, storage::dav::canonical_calcard_segment};
use calcard::vcard::VCardVersion;
use registry::schema::{
    enums::VCardVersion as RegistryVCardVersion,
    structs::{
        AddressBook, Calendar, CalendarAlarm, CalendarScheduling, DataRetention, FileStorage, Rate,
        Sharing, SystemSettings, WebDav,
    },
};
use std::str::FromStr;
use store::registry::bootstrap::Bootstrap;
use utils::template::Template;

pub const DISPLAY_NAME_ACCOUNT: &str = "{account}";

#[derive(Debug, Clone, Default)]
pub struct GroupwareConfig {
    // DAV settings
    pub max_request_size: usize,
    pub live_property_size: usize,
    pub max_lock_timeout: u64,
    pub max_locks_per_user: usize,
    pub max_results: usize,
    pub assisted_discovery: bool,

    // Calendar settings
    pub max_ical_size: usize,
    pub max_ical_instances: usize,
    pub max_ical_attendees_per_instance: usize,
    pub max_calendars_per_event: usize,
    pub max_expanded_query_duration: u64,
    pub max_availability_duration: u64,
    pub share_free_busy: bool,
    pub availability_rate: Option<Rate>,
    pub max_attachments_size: usize,
    pub default_calendar_name: Option<String>,
    pub default_calendar_display_name: Option<String>,
    pub alarms_enabled: bool,
    pub alarms_minimum_interval: i64,
    pub alarms_allow_external_recipients: bool,
    pub alarms_from_name: String,
    pub alarms_from_email: Option<String>,
    pub alarms_template: Template<CalendarTemplateVariable>,
    pub itip_enabled: bool,
    pub itip_auto_add: bool,
    pub itip_inbound_max_ical_size: usize,
    pub itip_outbound_max_recipients: usize,
    pub itip_http_rsvp_url: Option<String>,
    pub itip_http_rsvp_expiration: u64,
    pub itip_inbox_auto_expunge: Option<u64>,
    pub itip_template: Template<CalendarTemplateVariable>,
    pub scheduling: SchedulingConfig,
    pub publish: PublishConfig,

    // Addressbook settings
    pub max_vcard_size: usize,
    pub max_media_size: usize,
    pub vcard_version: VCardVersion,
    pub max_address_books_per_card: usize,
    pub default_addressbook_name: Option<String>,
    pub default_addressbook_display_name: Option<String>,

    // File storage settings
    pub max_file_size: usize,

    // Sharing settings
    pub max_shares_per_item: usize,
    pub allow_directory_query: bool,
    pub list_mailing_lists: bool,
}

#[derive(Debug, Clone, Default)]
pub struct PublishConfig {
    pub enable: bool,
    pub history: Option<u64>,
    pub rate: Option<Rate>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub enum CalendarTemplateVariable {
    #[default]
    PageTitle,
    Lang,
    Dir,
    Header,
    Footer,
    EventTitle,
    EventDescription,
    EventDetails,
    Actions,
    ActionUrl,
    ActionName,
    AttendeesTitle,
    Attendees,
    Key,
    Color,
    Changed,
    Value,
    Link,
    LogoCid,
    OldValue,
    Rsvp,
    BrandName,
    Accent,
    AccentText,
    AccentInk,
    AccentTint,
    AccentTintStrong,
    AccentInkDark,
    AccentTintDark,
    AccentTintStrongDark,
    FooterText,
    Links,
    Label,
    Url,
    PoweredBy,
    LogoSquare,
    LogoWide,
    LogoText,
    BrandHeader,
    Code,
    Note,
    Quote,
}

impl GroupwareConfig {
    pub async fn parse(bp: &mut Bootstrap) -> Self {
        let calendar = bp.setting_infallible::<Calendar>().await;
        let alarm = bp.setting_infallible::<CalendarAlarm>().await;
        let sched = bp.setting_infallible::<CalendarScheduling>().await;
        let book = bp.setting_infallible::<AddressBook>().await;
        let dav = bp.setting_infallible::<WebDav>().await;
        let file = bp.setting_infallible::<FileStorage>().await;
        let share = bp.setting_infallible::<Sharing>().await;
        let dr = bp.setting_infallible::<DataRetention>().await;
        let system = bp.setting_infallible::<SystemSettings>().await;
        let scheduling = SchedulingConfig::parse(bp, &sched, &dr, &system).await;

        GroupwareConfig {
            max_request_size: dav.max_request_size as usize,
            live_property_size: dav.max_live_property_size as usize,
            assisted_discovery: dav.enable_assisted_discovery,
            max_lock_timeout: dav.max_lock_timeout.into_inner().as_secs(),
            max_locks_per_user: dav.max_locks as usize,
            max_results: dav.max_results as usize,
            default_calendar_name: calendar
                .default_href_name
                .as_deref()
                .map(|name| canonical_calcard_segment(name).into_owned()),
            default_calendar_display_name: calendar
                .default_display_name
                .or(calendar.default_href_name),
            default_addressbook_name: book
                .default_href_name
                .as_deref()
                .map(|name| canonical_calcard_segment(name).into_owned()),
            default_addressbook_display_name: book.default_display_name.or(book.default_href_name),
            max_ical_size: calendar.max_i_calendar_size as usize,
            max_ical_instances: calendar.max_recurrence_expansions as usize,
            max_ical_attendees_per_instance: calendar.max_attendees as usize,
            max_calendars_per_event: calendar.max_calendars_per_event as usize,
            max_expanded_query_duration: calendar
                .max_expanded_query_duration
                .into_inner()
                .as_secs(),
            max_availability_duration: calendar.max_availability_duration.into_inner().as_secs(),
            share_free_busy: calendar.share_free_busy,
            availability_rate: calendar.availability_rate_limit,
            max_attachments_size: calendar.max_attachments_size as usize,
            max_vcard_size: book.max_v_card_size as usize,
            max_media_size: book.max_media_size as usize,
            max_address_books_per_card: book.max_address_books_per_card as usize,
            vcard_version: match book.v_card_version {
                RegistryVCardVersion::V3 => VCardVersion::V3_0,
                RegistryVCardVersion::V4 => VCardVersion::V4_0,
            },
            max_file_size: file.max_size as usize,
            alarms_enabled: alarm.enable,
            alarms_minimum_interval: alarm.min_trigger_interval.into_inner().as_secs() as i64,
            alarms_allow_external_recipients: alarm.allow_external_rcpts,
            alarms_from_name: alarm.from_name,
            alarms_from_email: alarm.from_address,
            alarms_template: Template::parse(&email_template(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../resources/html-templates/calendar-alarm.html.min"
            ))))
            .expect("Failed to parse calendar template"),
            itip_enabled: sched.enable,
            itip_auto_add: sched.auto_add_invitations,
            itip_inbound_max_ical_size: sched.max_itip_size as usize,
            itip_outbound_max_recipients: sched.max_recipients as usize,
            itip_inbox_auto_expunge: dr
                .expunge_scheduling_inbox_after
                .map(|d| d.into_inner().as_secs()),
            itip_http_rsvp_url: sched
                .http_rsvp_enable
                .then(|| format!("{}/rsvp", scheduling.public_url)),
            max_shares_per_item: share.max_shares as usize,
            allow_directory_query: share.allow_directory_queries,
            list_mailing_lists: share.allow_directory_queries && share.list_mailing_lists,
            itip_http_rsvp_expiration: sched.http_rsvp_link_expiry.into_inner().as_secs(),
            itip_template: Template::parse(&email_template(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../resources/html-templates/calendar-invite.html.min"
            ))))
            .expect("Failed to parse calendar template"),
            scheduling,
            publish: PublishConfig {
                enable: calendar.publish_enable,
                history: calendar
                    .publish_history
                    .map(|history| history.into_inner().as_secs()),
                rate: calendar.publish_rate_limit,
            },
        }
    }
}

const EMAIL_ACCENT_COLORS: [(&str, &str); 8] = [
    ("db2d54", "{{accent}}"),
    ("fffffe", "{{accent_text}}"),
    ("bf1f45", "{{accent_ink}}"),
    ("fbe7ea", "{{accent_tint}}"),
    ("f7d5db", "{{accent_tint_strong}}"),
    ("ff8199", "{{accent_ink_dark}}"),
    ("2f1a21", "{{accent_tint_dark}}"),
    ("45212d", "{{accent_tint_strong_dark}}"),
];

pub(crate) fn email_template(source: &str) -> String {
    let mut template = String::with_capacity(source.len() + 256);
    let mut rest = source;
    while let Some((head, tail)) = rest.split_once('#') {
        template.push_str(head);
        let variable = tail
            .get(..6)
            .filter(|_| !tail.as_bytes().get(6).is_some_and(u8::is_ascii_hexdigit))
            .and_then(|color| {
                EMAIL_ACCENT_COLORS
                    .iter()
                    .find(|(hex, _)| hex.eq_ignore_ascii_case(color))
            });
        match variable.zip(tail.get(6..)) {
            Some(((_, variable), after)) => {
                template.push_str(variable);
                rest = after;
            }
            None => {
                template.push('#');
                rest = tail;
            }
        }
    }
    template.push_str(rest);
    template
}

impl FromStr for CalendarTemplateVariable {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        hashify::map!(
            s.as_bytes(),
            CalendarTemplateVariable,
            "page_title" => CalendarTemplateVariable::PageTitle,
            "lang" => CalendarTemplateVariable::Lang,
            "dir" => CalendarTemplateVariable::Dir,
            "header" => CalendarTemplateVariable::Header,
            "footer" => CalendarTemplateVariable::Footer,
            "event_title" => CalendarTemplateVariable::EventTitle,
            "event_description" => CalendarTemplateVariable::EventDescription,
            "event_details" => CalendarTemplateVariable::EventDetails,
            "action_url" => CalendarTemplateVariable::ActionUrl,
            "action_name" => CalendarTemplateVariable::ActionName,
            "attendees" => CalendarTemplateVariable::Attendees,
            "attendees_title" => CalendarTemplateVariable::AttendeesTitle,
            "key" => CalendarTemplateVariable::Key,
            "value" => CalendarTemplateVariable::Value,
            "link" => CalendarTemplateVariable::Link,
            "logo_cid" => CalendarTemplateVariable::LogoCid,
            "actions" => CalendarTemplateVariable::Actions,
            "changed" => CalendarTemplateVariable::Changed,
            "old_value" => CalendarTemplateVariable::OldValue,
            "rsvp" => CalendarTemplateVariable::Rsvp,
            "color" => CalendarTemplateVariable::Color,
            "brand_name" => CalendarTemplateVariable::BrandName,
            "accent" => CalendarTemplateVariable::Accent,
            "accent_text" => CalendarTemplateVariable::AccentText,
            "accent_ink" => CalendarTemplateVariable::AccentInk,
            "accent_tint" => CalendarTemplateVariable::AccentTint,
            "accent_tint_strong" => CalendarTemplateVariable::AccentTintStrong,
            "accent_ink_dark" => CalendarTemplateVariable::AccentInkDark,
            "accent_tint_dark" => CalendarTemplateVariable::AccentTintDark,
            "accent_tint_strong_dark" => CalendarTemplateVariable::AccentTintStrongDark,
            "footer_text" => CalendarTemplateVariable::FooterText,
            "links" => CalendarTemplateVariable::Links,
            "label" => CalendarTemplateVariable::Label,
            "url" => CalendarTemplateVariable::Url,
            "powered_by" => CalendarTemplateVariable::PoweredBy,
            "logo_square" => CalendarTemplateVariable::LogoSquare,
            "logo_wide" => CalendarTemplateVariable::LogoWide,
            "logo_text" => CalendarTemplateVariable::LogoText,
            "brand_header" => CalendarTemplateVariable::BrandHeader,
            "code" => CalendarTemplateVariable::Code,
            "note" => CalendarTemplateVariable::Note,
            "quote" => CalendarTemplateVariable::Quote,
        )
        .copied()
        .ok_or_else(|| format!("Unknown calendar template variable: {s}"))
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/common/src/config/groupware/tests.rs"]
mod tests;
