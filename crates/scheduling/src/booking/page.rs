/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{account_label, is_paused, kind_name};
use crate::Scheduler;
use crate::{
    api::{ApiError, ApiResult, Challenge, Ctx, SignIn, SignedIn},
    resolve::{ResolvedBooking, ResolvedPage, ResolvedProfile},
};
use common::{
    auth::link_token::{LinkToken, PowAction, PrivateLinkClaim},
    brand::public::LocalizedBrand,
};
use registry::{
    schema::{
        enums::{
            BookingAudience, BookingHostStatus, BookingRecipient, BookingVisibility,
            FormQuestionKind,
        },
        prelude::{ObjectType, Property},
        structs::{BookingKind, BookingLocation, BookingPage, BookingPrivateLink, FormQuestion},
    },
    types::EnumImpl,
};
use serde::{Deserialize, Serialize};
use store::registry::RegistryQuery;
use types::id::Id;

pub(crate) const LIMIT_NAME: usize = 128;
pub(crate) const LIMIT_PHONE: usize = 32;
pub(crate) const LIMIT_NOTE: usize = 4000;
pub(crate) const LIMIT_ANSWER: usize = 4000;
pub(crate) const LIMIT_CANCEL_MESSAGE: usize = 1000;
pub(crate) const LIMIT_EMAIL: usize = 254;
pub(crate) const LIMIT_LOCATION: usize = 500;

#[derive(Debug, Deserialize)]
pub(crate) struct PageRequest {
    pub path: String,
    #[serde(default)]
    pub link: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub(crate) enum PageResponse {
    Profile(Box<ProfileView>),
    Page(Box<PageView>),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProfileView {
    canonical_path: Option<String>,
    profile: ProfileInfo,
    pages: Vec<PageSummary>,
    signed_in: Option<SignedIn>,
    challenge: Option<Challenge>,
    #[serde(skip_serializing_if = "Option::is_none")]
    brand: Option<LocalizedBrand>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProfileInfo {
    kind: &'static str,
    display_name: String,
    avatar: Option<String>,
    languages: Vec<&'static str>,
    contact_email: Option<String>,
    paused: bool,
    paused_until: Option<i64>,
    pause_message: Option<String>,
    members: Vec<Member>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Member {
    display_name: String,
    avatar: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PageSummary {
    path: String,
    name: String,
    description: Option<String>,
    category: Option<String>,
    kind: &'static str,
    durations: Vec<u64>,
    locations: Vec<LocationKind>,
    audience: &'static str,
    access: PageAccess,
    enabled: bool,
}

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "camelCase")]
enum PageAccess {
    Allowed,
    SignInRequired,
    Forbidden,
}

#[derive(Serialize)]
struct LocationKind {
    kind: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PageView {
    canonical_path: Option<String>,
    profile: PageProfile,
    page: PageInfo,
    private_link: Option<PrivateLinkView>,
    signed_in: Option<SignedIn>,
    challenge: Option<Challenge>,
    #[serde(skip_serializing_if = "Option::is_none")]
    brand: Option<LocalizedBrand>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PageProfile {
    pub display_name: String,
    pub avatar: Option<String>,
    pub languages: Vec<&'static str>,
    pub contact_email: Option<String>,
    pub path: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PageInfo {
    name: String,
    description: Option<String>,
    kind: &'static str,
    enabled: bool,
    paused: bool,
    pause_message: Option<String>,
    hosts: Vec<HostView>,
    resources: Vec<ResourceView>,
    allow_resource_choice: bool,
    group: Option<GroupView>,
    durations: Vec<u64>,
    time_zone: Option<&'static str>,
    lock_time_zone: Option<&'static str>,
    start_date: Option<String>,
    end_date: Option<String>,
    horizon_end: i64,
    show_preferred_times: bool,
    locations: Vec<LocationView>,
    form: FormView,
    limits: Limits,
    require_approval: bool,
    approval_window: u64,
    changes: ChangesView,
    links: Vec<LinkView>,
    reminders: Vec<u64>,
    hold_duration: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HostView {
    display_name: String,
    avatar: Option<String>,
    role: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceView {
    id: usize,
    display_name: String,
    kind: Option<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GroupView {
    max_seats: u64,
    show_remaining_seats: bool,
    last_seats_threshold: Option<u64>,
    show_attendees: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LocationView {
    pub key: String,
    pub kind: &'static str,
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FormView {
    questions: Vec<QuestionView>,
    allow_guests: bool,
    max_guests: u64,
    allow_note: bool,
    allowed_domains: Vec<String>,
    verify_email: &'static str,
    consent_text: Option<String>,
    require_terms: bool,
    cancellation_policy: Option<String>,
    allow_prefill: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct QuestionView {
    key: String,
    label: String,
    kind: &'static str,
    required: bool,
    options: Vec<String>,
    placeholder: Option<String>,
    help: Option<String>,
    max_length: Option<usize>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Limits {
    name: usize,
    phone: usize,
    note: usize,
    answer: usize,
    cancel_message: usize,
    email: usize,
    location: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ChangesView {
    allow_reschedule: bool,
    allow_cancel: bool,
    cancel_reason: &'static str,
    change_cutoff: Option<u64>,
}

#[derive(Serialize)]
pub(crate) struct LinkView {
    pub label: String,
    pub url: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PrivateLinkView {
    recipient_name: Option<String>,
    recipient_email: Option<String>,
    message: Option<String>,
    duration: Option<u64>,
    offered_times: Vec<i64>,
    uses_left: Option<u64>,
    prefill: Vec<AnswerView>,
}

#[derive(Serialize)]
pub(crate) struct AnswerView {
    pub key: String,
    pub values: Vec<String>,
}

impl Scheduler<'_> {
    pub(crate) async fn page_response(
        &self,
        ctx: &Ctx<'_>,
        request: PageRequest,
    ) -> ApiResult<PageResponse> {
        match self.resolve_booking_path(ctx, &request.path).await? {
            ResolvedBooking::Profile(profile) => {
                let owner_id = profile.profile.id.document_id();
                let mut view = self.profile_view(ctx, *profile).await?;
                view.brand = self.account_brand(owner_id, request.lang).await?;
                Ok(PageResponse::Profile(Box::new(view)))
            }
            ResolvedBooking::Page(page) => {
                let owner_id = page.page.object.account_id.document_id();
                let mut view = self.page_view(ctx, *page, request.link.as_deref()).await?;
                view.brand = self.account_brand(owner_id, request.lang).await?;
                Ok(PageResponse::Page(Box::new(view)))
            }
        }
    }

    async fn profile_view(
        &self,
        ctx: &Ctx<'_>,
        resolved: ResolvedProfile,
    ) -> ApiResult<ProfileView> {
        let profile_id = resolved.profile.id;
        let profile = &resolved.profile.object;
        let slug = profile.slug.as_deref().unwrap_or_default();
        let owner_id = profile_id.document_id();
        if !self.owner_may_publish(owner_id).await? {
            return Err(ApiError::NotAvailable);
        }
        let owner = self.account(owner_id).await?;
        let profile_path = resolved.site.profile_path(slug);
        let signed_in = self.signed_in_account(ctx, SignIn::Optional).await?;
        let organization_access = match signed_in {
            Some(account_id) if self.same_organization(account_id, owner_id).await? => {
                PageAccess::Allowed
            }
            Some(_) => PageAccess::Forbidden,
            None => PageAccess::SignInRequired,
        };

        let mut pages = Vec::new();
        let mut member_ids: Vec<u32> = Vec::new();
        let page_ids = self
            .registry()
            .query::<Vec<Id>>(
                RegistryQuery::new(ObjectType::BookingPage)
                    .equal(Property::AccountId, profile_id.id()),
            )
            .await?;
        for id in page_ids {
            let Some(page) = self.load::<BookingPage>(id).await? else {
                continue;
            };
            let page = page.object;
            if page.is_template || page.visibility != BookingVisibility::Listed || !page.enable {
                continue;
            }
            member_ids.extend(
                page.hosts
                    .values()
                    .filter(|host| host.status == BookingHostStatus::Accepted)
                    .map(|host| host.account_id.document_id()),
            );
            pages.push((
                page.sort_order,
                PageSummary {
                    path: resolved.site.page_path(slug, &page.slug),
                    description: page.description,
                    category: page.category,
                    kind: kind_name(&page.kind),
                    durations: page
                        .durations
                        .values()
                        .map(|d| d.length.as_secs())
                        .collect(),
                    locations: page
                        .locations
                        .values()
                        .map(|location| LocationKind {
                            kind: location_kind(location),
                        })
                        .collect(),
                    audience: page.audience.as_str(),
                    access: match page.audience {
                        BookingAudience::Anyone => PageAccess::Allowed,
                        BookingAudience::SignedIn if signed_in.is_some() => PageAccess::Allowed,
                        BookingAudience::SignedIn => PageAccess::SignInRequired,
                        BookingAudience::Organization => organization_access,
                    },
                    enabled: page.enable && !is_paused(profile, ctx.now),
                    name: page.name,
                },
            ));
        }
        pages.sort_by(|(a_order, a), (b_order, b)| {
            a_order.cmp(b_order).then_with(|| a.name.cmp(&b.name))
        });

        let mut members = Vec::new();
        if owner.is_group_account() {
            member_ids.sort_unstable();
            member_ids.dedup();
            for account_id in member_ids {
                members.push(Member {
                    display_name: self.account_display_name(account_id).await?,
                    avatar: None,
                });
            }
        }

        Ok(ProfileView {
            canonical_path: (!resolved.canonical).then_some(profile_path),
            profile: ProfileInfo {
                kind: if owner.is_group_account() {
                    "group"
                } else if owner.resource_kind().is_some() {
                    "resource"
                } else {
                    "user"
                },
                display_name: self.profile_display_name(profile, profile_id).await?,
                avatar: profile.avatar.clone(),
                languages: profile
                    .languages
                    .iter()
                    .map(|locale| locale.as_str())
                    .collect(),
                contact_email: profile.contact_email.clone(),
                paused: is_paused(profile, ctx.now),
                paused_until: profile.paused_until.map(|until| until.timestamp()),
                pause_message: profile.pause_message.clone(),
                members,
            },
            pages: pages.into_iter().map(|(_, page)| page).collect(),
            signed_in: match signed_in {
                Some(account_id) => Some(self.signed_in_view(account_id).await?),
                None => None,
            },
            challenge: None,
            brand: None,
        })
    }

    async fn page_view(
        &self,
        ctx: &Ctx<'_>,
        resolved: ResolvedPage,
        link: Option<&str>,
    ) -> ApiResult<PageView> {
        let profile = &resolved.profile.profile.object;
        let slug = profile.slug.as_deref().unwrap_or_default();
        let page_id = resolved.page.id;
        let page = &resolved.page.object;
        let owner_id = page.account_id.document_id();
        if !self.owner_may_publish(owner_id).await? {
            return Err(ApiError::NotAvailable);
        }
        let private_link = match link.filter(|link| !link.is_empty()) {
            Some(token) => Some(self.private_link(page_id, page, token, ctx.now)?),
            None if page.enable => None,
            None => return Err(ApiError::NotAvailable),
        };
        let signed_in = self.check_audience(ctx, page).await?;
        let tz = self.page_tz(profile, page).await?;
        let config = &self.core.groupware.scheduling.booking;

        let mut hosts = Vec::with_capacity(page.hosts.len());
        for host in page.hosts.values() {
            if host.status == BookingHostStatus::Accepted {
                hosts.push(HostView {
                    display_name: self
                        .account_display_name(host.account_id.document_id())
                        .await?,
                    avatar: None,
                    role: host.role.as_str(),
                });
            }
        }
        let mut resources = Vec::new();
        let mut allow_resource_choice = false;
        if let BookingKind::Resource(resource) = &page.kind {
            allow_resource_choice = resource.allow_resource_choice;
            for (id, account_id) in page.resource_ids.iter().enumerate() {
                let account = self.account(account_id.document_id()).await?;
                resources.push(ResourceView {
                    id,
                    display_name: account_label(&account),
                    kind: account.resource_kind().map(|kind| kind.as_str()),
                });
            }
        }
        let signed_in = match signed_in {
            Some(account_id) => Some(self.signed_in_view(account_id).await?),
            None => None,
        };

        Ok(PageView {
            canonical_path: (!resolved.profile.canonical)
                .then(|| resolved.profile.site.page_path(slug, &page.slug)),
            profile: PageProfile {
                display_name: self.profile_display_name(profile, page.account_id).await?,
                avatar: profile.avatar.clone(),
                languages: profile
                    .languages
                    .iter()
                    .map(|locale| locale.as_str())
                    .collect(),
                contact_email: profile.contact_email.clone(),
                path: resolved.profile.site.profile_path(slug),
            },
            page: PageInfo {
                name: page.name.clone(),
                description: page.description.clone(),
                kind: kind_name(&page.kind),
                enabled: (page.enable || private_link.is_some()) && !is_paused(profile, ctx.now),
                paused: is_paused(profile, ctx.now),
                pause_message: profile.pause_message.clone(),
                hosts,
                resources,
                allow_resource_choice,
                group: match &page.kind {
                    BookingKind::Group(group) => Some(GroupView {
                        max_seats: self.max_seats(page).unwrap_or(group.max_seats),
                        show_remaining_seats: group.show_remaining_seats,
                        last_seats_threshold: group.last_seats_threshold,
                        show_attendees: group.show_attendees,
                    }),
                    _ => None,
                },
                durations: page
                    .durations
                    .values()
                    .map(|d| d.length.as_secs())
                    .collect(),
                time_zone: tz.iana_name(),
                lock_time_zone: page.availability.lock_time_zone.map(|tz| tz.as_str()),
                start_date: page.availability.start_date.map(|date| date.to_string()),
                end_date: page.availability.end_date.map(|date| date.to_string()),
                horizon_end: self.horizon_end(page, ctx.now as i64),
                show_preferred_times: page.availability.show_preferred_times,
                locations: page.locations.values().map(location_view).collect(),
                form: FormView {
                    questions: page.form.questions.values().map(question_view).collect(),
                    allow_guests: page.form.allow_guests,
                    max_guests: page.form.max_guests.min(config.max_guests as u64),
                    allow_note: page.form.allow_note,
                    allowed_domains: page.form.allowed_domains.iter().cloned().collect(),
                    verify_email: page.form.verify_email.as_str(),
                    consent_text: page.form.consent_text.clone(),
                    require_terms: page.form.require_terms,
                    cancellation_policy: page.form.cancellation_policy.clone(),
                    allow_prefill: page.form.allow_prefill,
                },
                limits: Limits {
                    name: LIMIT_NAME,
                    phone: LIMIT_PHONE,
                    note: LIMIT_NOTE,
                    answer: LIMIT_ANSWER,
                    cancel_message: LIMIT_CANCEL_MESSAGE,
                    email: LIMIT_EMAIL,
                    location: LIMIT_LOCATION,
                },
                require_approval: page.confirmation.require_approval,
                approval_window: page
                    .confirmation
                    .approval_window
                    .map_or(config.approval_window, |window| window.as_secs()),
                changes: ChangesView {
                    allow_reschedule: page.changes.allow_reschedule,
                    allow_cancel: page.changes.allow_cancel,
                    cancel_reason: page.changes.cancel_reason.as_str(),
                    change_cutoff: page.changes.change_cutoff.map(|cutoff| cutoff.as_secs()),
                },
                links: page
                    .confirmation
                    .links
                    .values()
                    .map(|link| LinkView {
                        label: link.label.clone(),
                        url: link.url.clone(),
                    })
                    .collect(),
                reminders: page
                    .reminders
                    .values()
                    .filter(|reminder| reminder.recipients.contains(&BookingRecipient::Booker))
                    .map(|reminder| reminder.offset.as_secs())
                    .collect(),
                hold_duration: config.hold_duration,
            },
            private_link: private_link.map(|(_, link)| PrivateLinkView {
                recipient_name: link.recipient_name.clone(),
                recipient_email: link.recipient_email.clone(),
                message: link.message.clone(),
                duration: link.duration.map(|duration| duration.as_secs()),
                offered_times: link
                    .offered_times
                    .values()
                    .map(|time| time.start.timestamp())
                    .collect(),
                uses_left: (link.max_uses > 0).then(|| link.max_uses.saturating_sub(link.uses)),
                prefill: link
                    .prefill
                    .values()
                    .map(|answer| AnswerView {
                        key: answer.key.clone(),
                        values: answer.values.iter().cloned().collect(),
                    })
                    .collect(),
            }),
            signed_in,
            challenge: self.page_challenge(PowAction::Hold, page_id.id(), ctx.now),
            brand: None,
        })
    }

    pub(crate) fn private_link<'x>(
        &self,
        page_id: Id,
        page: &'x BookingPage,
        token: &str,
        now: u64,
    ) -> ApiResult<(PrivateLinkClaim, &'x BookingPrivateLink)> {
        let cipher = self
            .core
            .groupware
            .scheduling
            .link_cipher
            .as_ref()
            .ok_or(ApiError::NotAvailable)?;
        let Some(LinkToken::PrivateLink(claim)) = LinkToken::decode(cipher, token) else {
            return Err(ApiError::NotAvailable);
        };
        validate_private_link(page_id, page, &claim, now).map(|link| (claim, link))
    }
}

pub(crate) fn validate_private_link<'x>(
    page_id: Id,
    page: &'x BookingPage,
    claim: &PrivateLinkClaim,
    now: u64,
) -> ApiResult<&'x BookingPrivateLink> {
    if claim.page_id != page_id.id() {
        return Err(ApiError::NotAvailable);
    }
    let link = page
        .private_links
        .get(claim.name.as_str())
        .ok_or(ApiError::NotAvailable)?;
    if link.generation != claim.generation
        || u64::try_from(link.created_at.timestamp()).unwrap_or_default() != claim.created_at
        || link
            .expires_at
            .is_some_and(|expires| expires.timestamp() <= now as i64)
        || (link.max_uses > 0 && link.uses >= link.max_uses)
    {
        return Err(ApiError::NotAvailable);
    }
    Ok(link)
}

pub(crate) fn location_kind(location: &BookingLocation) -> &'static str {
    match location {
        BookingLocation::InPerson(_) => "inPerson",
        BookingLocation::AttendeeAddress(_) => "attendeeAddress",
        BookingLocation::PhoneHostCalls(_) => "phoneHostCalls",
        BookingLocation::PhoneBookerCalls(_) => "phoneBookerCalls",
        BookingLocation::Video(_) => "video",
        BookingLocation::Custom(_) => "custom",
    }
}

pub(crate) fn location_key(location: &BookingLocation) -> &str {
    match location {
        BookingLocation::InPerson(location) => &location.key,
        BookingLocation::AttendeeAddress(location) => &location.key,
        BookingLocation::PhoneHostCalls(location) => &location.key,
        BookingLocation::PhoneBookerCalls(location) => &location.key,
        BookingLocation::Video(location) => &location.key,
        BookingLocation::Custom(location) => &location.key,
    }
}

pub(crate) fn location_view(location: &BookingLocation) -> LocationView {
    let (key, label, value, area) = match location {
        BookingLocation::InPerson(location) => (
            &location.key,
            &location.label,
            location
                .show_before_booking
                .then(|| location.address.clone()),
            None,
        ),
        BookingLocation::AttendeeAddress(location) => {
            (&location.key, &location.label, None, location.area.clone())
        }
        BookingLocation::PhoneHostCalls(location) => (&location.key, &location.label, None, None),
        BookingLocation::PhoneBookerCalls(location) => (&location.key, &location.label, None, None),
        BookingLocation::Video(location) => (&location.key, &location.label, None, None),
        BookingLocation::Custom(location) => (
            &location.key,
            &location.label,
            location.show_before_booking.then(|| location.text.clone()),
            None,
        ),
    };
    LocationView {
        key: key.clone(),
        kind: location_kind(location),
        label: label.clone(),
        value,
        area,
    }
}

fn question_view(question: &FormQuestion) -> QuestionView {
    QuestionView {
        key: question.key.clone(),
        label: question.label.clone(),
        kind: question.kind.as_str(),
        required: question.required,
        options: question.options.iter().cloned().collect(),
        placeholder: question.placeholder.clone(),
        help: question.help.clone(),
        max_length: question_max_length(question.kind),
    }
}

pub(crate) fn question_max_length(kind: FormQuestionKind) -> Option<usize> {
    match kind {
        FormQuestionKind::ShortText => Some(200),
        FormQuestionKind::LongText | FormQuestionKind::Address => Some(LIMIT_ANSWER),
        FormQuestionKind::Phone => Some(LIMIT_PHONE),
        FormQuestionKind::Email => Some(LIMIT_EMAIL),
        FormQuestionKind::Url => Some(2048),
        FormQuestionKind::Number => Some(32),
        FormQuestionKind::Date => Some(10),
        FormQuestionKind::SingleChoice
        | FormQuestionKind::MultipleChoice
        | FormQuestionKind::Dropdown
        | FormQuestionKind::Checkbox => None,
    }
}
