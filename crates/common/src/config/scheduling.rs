/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    auth::oauth::crypto::SymmetricEncrypt,
    config::groupware::{CalendarTemplateVariable, email_template},
};
use registry::schema::{
    enums::CaptchaMode,
    prelude::ObjectType,
    structs::{CalendarScheduling, DataRetention, Rate, SystemSettings},
};
use store::registry::bootstrap::Bootstrap;
use types::id::Id;
use utils::template::Template;

const LINK_KEY_CONTEXT: &str = "stalwart-scheduling-links-v1";

#[derive(Clone)]
pub struct SchedulingConfig {
    pub public_url: String,
    pub link_cipher: Option<SymmetricEncrypt>,
    pub booking: BookingLimits,
    pub poll: PollLimits,
    pub captcha_mode: CaptchaMode,
    pub captcha_difficulty: u8,
    pub read_rate: Option<Rate>,
    pub write_rate: Option<Rate>,
    pub page_write_rate: Option<Rate>,
    pub default_video_provider_id: Option<Id>,
    pub hold_bookings_for: Option<u64>,
    pub hold_polls_for: Option<u64>,
    pub notice_template: Template<CalendarTemplateVariable>,
}

#[derive(Debug, Clone, Default)]
pub struct BookingLimits {
    pub enable: bool,
    pub hold_duration: u64,
    pub code_expiry: u64,
    pub code_attempts: u32,
    pub link_expiry: u64,
    pub approval_window: u64,
    pub reschedule_request_expiry: u64,
    pub max_horizon: u64,
    pub max_slot_range: u64,
    pub max_seats: u64,
    pub max_guests: usize,
    pub max_questions: usize,
    pub slug_grace_period: u64,
    pub from_local_part: String,
    pub from_name: Option<String>,
}

pub const MAX_GRID_RANGE: u64 = 62 * 86_400;

#[derive(Debug, Clone, Default)]
pub struct PollLimits {
    pub enable: bool,
    pub max_options: usize,
    pub max_participants: usize,
    pub max_invitations_per_poll: usize,
    pub max_invitations_per_day: u64,
    pub max_comments: usize,
    pub max_grid_range: u64,
    pub code_expiry: u64,
    pub code_attempts: u32,
    pub pending_vote_expiry: u64,
    pub follow_interval: u64,
    pub from_local_part: String,
    pub from_name: Option<String>,
}

impl SchedulingConfig {
    pub async fn parse(
        bp: &mut Bootstrap,
        sched: &CalendarScheduling,
        dr: &DataRetention,
        system: &SystemSettings,
    ) -> Self {
        let link_cipher = match sched.public_link_key.secret().await {
            Ok(Some(key)) if !key.is_empty() => {
                Some(SymmetricEncrypt::new(key.as_bytes(), LINK_KEY_CONTEXT))
            }
            Ok(_) => None,
            Err(err) => {
                bp.build_error(
                    ObjectType::CalendarScheduling.singleton(),
                    format!("Unable to retrieve the public link key: {err}"),
                );
                None
            }
        };

        SchedulingConfig {
            public_url: public_base_url(bp, sched, system),
            link_cipher,
            booking: BookingLimits {
                enable: sched.booking_enable,
                hold_duration: sched.booking_hold_duration.as_secs(),
                code_expiry: sched.booking_code_expiry.as_secs(),
                code_attempts: u32::try_from(sched.booking_code_attempts).unwrap_or(u32::MAX),
                link_expiry: sched.booking_link_expiry.as_secs(),
                approval_window: sched.booking_approval_window.as_secs(),
                reschedule_request_expiry: sched.booking_reschedule_request_expiry.as_secs(),
                max_horizon: sched.booking_max_horizon.as_secs(),
                max_slot_range: sched.booking_max_slot_range.as_secs(),
                max_seats: sched.booking_max_seats,
                max_guests: usize::try_from(sched.booking_max_guests).unwrap_or(usize::MAX),
                max_questions: usize::try_from(sched.booking_max_questions).unwrap_or(usize::MAX),
                slug_grace_period: sched.booking_slug_grace_period.as_secs(),
                from_local_part: sched.booking_from_local_part.clone(),
                from_name: sched.booking_from_name.clone(),
            },
            poll: PollLimits {
                enable: sched.poll_enable,
                max_options: usize::try_from(sched.poll_max_options).unwrap_or(usize::MAX),
                max_participants: usize::try_from(sched.poll_max_participants)
                    .unwrap_or(usize::MAX),
                max_invitations_per_poll: usize::try_from(sched.poll_max_invitations_per_poll)
                    .unwrap_or(usize::MAX),
                max_invitations_per_day: sched.poll_max_invitations_per_day,
                max_comments: usize::try_from(sched.poll_max_comments).unwrap_or(usize::MAX),
                max_grid_range: sched.poll_max_grid_range.as_secs().min(MAX_GRID_RANGE),
                code_expiry: sched.poll_code_expiry.as_secs(),
                code_attempts: u32::try_from(sched.poll_code_attempts).unwrap_or(u32::MAX),
                pending_vote_expiry: sched.poll_pending_vote_expiry.as_secs(),
                follow_interval: sched.poll_follow_interval.as_secs(),
                from_local_part: sched.poll_from_local_part.clone(),
                from_name: sched.poll_from_name.clone(),
            },
            captcha_mode: sched.captcha_mode,
            captcha_difficulty: u8::try_from(sched.captcha_difficulty).unwrap_or(u8::MAX),
            read_rate: sched.read_rate_limit.clone(),
            write_rate: sched.write_rate_limit.clone(),
            page_write_rate: sched.page_write_rate_limit.clone(),
            default_video_provider_id: sched.default_video_provider_id,
            hold_bookings_for: dr.hold_bookings_for.map(|d| d.as_secs()),
            hold_polls_for: dr.hold_polls_for.map(|d| d.as_secs()),
            notice_template: notice_template(),
        }
    }
}

fn notice_template() -> Template<CalendarTemplateVariable> {
    Template::parse(&email_template(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../resources/html-templates/scheduling-notice.html.min"
    ))))
    .expect("Failed to parse scheduling notice template")
}

fn public_base_url(bp: &Bootstrap, sched: &CalendarScheduling, system: &SystemSettings) -> String {
    if let Some(url) = sched
        .public_url
        .as_deref()
        .map(|url| url.trim().trim_end_matches('/'))
        .filter(|url| !url.is_empty())
    {
        url.to_string()
    } else if let Some(url) = bp
        .registry
        .public_url()
        .map(|url| url.trim().trim_end_matches('/'))
        .filter(|url| !url.is_empty())
    {
        url.to_string()
    } else if !system.default_hostname.is_empty() {
        format!("https://{}", system.default_hostname)
    } else {
        format!("https://{}", bp.registry.local_hostname())
    }
}

impl Default for SchedulingConfig {
    fn default() -> Self {
        let sched = CalendarScheduling::default();
        SchedulingConfig {
            public_url: String::new(),
            link_cipher: None,
            booking: BookingLimits::default(),
            poll: PollLimits::default(),
            captcha_mode: CaptchaMode::Disabled,
            captcha_difficulty: 0,
            read_rate: sched.read_rate_limit,
            write_rate: sched.write_rate_limit,
            page_write_rate: sched.page_write_rate_limit,
            default_video_provider_id: None,
            hold_bookings_for: None,
            hold_polls_for: None,
            notice_template: Template::default(),
        }
    }
}

impl std::fmt::Debug for SchedulingConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchedulingConfig")
            .field("public_url", &self.public_url)
            .field("booking", &self.booking)
            .field("poll", &self.poll)
            .finish_non_exhaustive()
    }
}
