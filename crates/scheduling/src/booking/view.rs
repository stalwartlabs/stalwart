/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    page::{LinkView, location_key, location_kind},
    plan::secs,
};
use crate::{
    Scheduler,
    api::{ApiError, ApiResult, Ctx},
    objects::Loaded,
};
use common::brand::public::LocalizedBrand;
use registry::{
    schema::{
        enums::BookingStatus,
        structs::{Booking, BookingKind, BookingLocation, BookingPage, BookingProfile},
    },
    types::EnumImpl,
};
use serde::Serialize;

#[derive(Serialize)]
pub(crate) struct ManageResponse {
    booking: BookingView,
    actions: ActionsView,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) brand: Option<LocalizedBrand>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BookingView {
    status: &'static str,
    start: i64,
    end: i64,
    previous_start: Option<i64>,
    time_zone: Option<&'static str>,
    locale: Option<&'static str>,
    page_name: String,
    page_path: String,
    profile: ProfileRef,
    hosts: Vec<HostRef>,
    resources: Vec<ResourceRef>,
    location: Option<ChosenLocation>,
    conference: Option<ConferenceView>,
    booker_name: String,
    booker_email: String,
    booker_phone: Option<String>,
    guests: Vec<String>,
    answers: Vec<AnswerView>,
    note: Option<String>,
    host_message: Option<String>,
    suggested_times: Vec<i64>,
    cancellation: Option<CancellationView>,
    email_reminders: bool,
    links: Vec<LinkView>,
    uid: Option<String>,
    seats: Option<SeatsView>,
    purge_at: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProfileRef {
    display_name: String,
    avatar: Option<String>,
    contact_email: Option<String>,
    contact_phone: Option<String>,
    path: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HostRef {
    display_name: String,
    email: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceRef {
    display_name: String,
}

#[derive(Serialize)]
struct ChosenLocation {
    key: String,
    kind: &'static str,
    label: Option<String>,
    value: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConferenceView {
    join_url: String,
}

#[derive(Serialize)]
struct AnswerView {
    key: String,
    label: String,
    values: Vec<String>,
}

#[derive(Serialize)]
struct CancellationView {
    at: i64,
    by: &'static str,
    reason: Option<&'static str>,
    message: Option<String>,
}

#[derive(Serialize)]
struct SeatsView {
    taken: u64,
    max: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    attendees: Option<Vec<String>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ActionsView {
    reschedule: bool,
    cancel: bool,
    locked_reason: Option<&'static str>,
    cutoff_at: Option<i64>,
    cancel_reason: &'static str,
    cancellation_policy: Option<String>,
    durations: Vec<u64>,
    opt_out: bool,
}

impl Scheduler<'_> {
    pub(crate) async fn manage_response(
        &self,
        ctx: &Ctx<'_>,
        booking: &Loaded<Booking>,
        page: &Loaded<BookingPage>,
        profile: &BookingProfile,
    ) -> ApiResult<ManageResponse> {
        let view = self.booking_view(ctx, booking, page, profile).await?;
        let reschedule = self.assert_changeable(&page.object, &booking.object, ctx.now, true);
        let cancel = self.assert_changeable(&page.object, &booking.object, ctx.now, false);
        let locked_reason = match (&reschedule, &cancel) {
            (Err(ApiError::Closed { reason, .. }), Err(_)) => *reason,
            _ => None,
        };
        let page = &page.object;
        Ok(ManageResponse {
            booking: view,
            actions: ActionsView {
                reschedule: reschedule.is_ok(),
                cancel: cancel.is_ok(),
                locked_reason,
                cutoff_at: page
                    .changes
                    .change_cutoff
                    .map(|cutoff| booking.object.start.timestamp() - secs(cutoff.as_secs())),
                cancel_reason: page.changes.cancel_reason.as_str(),
                cancellation_policy: page.form.cancellation_policy.clone(),
                durations: page
                    .durations
                    .values()
                    .map(|duration| duration.length.as_secs())
                    .collect(),
                opt_out: booking.object.verified_at.is_some(),
            },
            brand: None,
        })
    }

    pub(crate) async fn booking_view(
        &self,
        ctx: &Ctx<'_>,
        booking: &Loaded<Booking>,
        page: &Loaded<BookingPage>,
        profile: &BookingProfile,
    ) -> ApiResult<BookingView> {
        let site = self
            .site_for(profile.domain_id.document_id(), ctx.host)
            .await?
            .ok_or(ApiError::NotAvailable)?;
        let item = &booking.object;
        let page_id = page.id;
        let page = &page.object;
        let hide_email = page.confirmation.hide_host_email;
        let mut hosts = Vec::with_capacity(item.host_ids.len());
        for id in item.host_ids.iter() {
            let account_id = id.document_id();
            hosts.push(HostRef {
                display_name: self.account_display_name(account_id).await?,
                email: if hide_email {
                    None
                } else {
                    self.account_info(account_id)
                        .await?
                        .addresses()
                        .first()
                        .cloned()
                },
            });
        }
        let mut resources = Vec::with_capacity(item.resource_ids.len());
        for id in item.resource_ids.iter() {
            resources.push(ResourceRef {
                display_name: self.account_display_name(id.document_id()).await?,
            });
        }
        let seats = match &page.kind {
            BookingKind::Group(group) => {
                let start = item.start.timestamp();
                let now = ctx.now as i64;
                Some(if group.show_attendees {
                    let session = self.session_bookings(page_id, start, None, now).await?;
                    SeatsView {
                        taken: session.len() as u64,
                        max: group.max_seats,
                        attendees: Some(
                            session
                                .into_iter()
                                .map(|booking| booking.object.booker_name)
                                .collect(),
                        ),
                    }
                } else {
                    SeatsView {
                        taken: self.session_seats(page_id, start, now).await?,
                        max: group.max_seats,
                        attendees: None,
                    }
                })
            }
            _ => None,
        };

        Ok(BookingView {
            status: item.status.as_str(),
            start: item.start.timestamp(),
            end: item.end.timestamp(),
            previous_start: item.previous_start.map(|start| start.timestamp()),
            time_zone: item.time_zone.map(|tz| tz.as_str()),
            locale: item.locale.map(|locale| locale.as_str()),
            page_name: page.name.clone(),
            page_path: site.page_path(profile.slug.as_deref().unwrap_or_default(), &page.slug),
            profile: ProfileRef {
                display_name: self.profile_display_name(profile, page.account_id).await?,
                avatar: profile.avatar.clone(),
                contact_email: profile.contact_email.clone(),
                contact_phone: profile.contact_phone.clone(),
                path: site.profile_path(profile.slug.as_deref().unwrap_or_default()),
            },
            hosts,
            resources,
            location: chosen_location(page, item),
            conference: item
                .conference
                .as_ref()
                .and_then(|conference| conference.join_url.clone())
                .map(|join_url| ConferenceView { join_url }),
            booker_name: item.booker_name.clone(),
            booker_email: item.booker_email.clone(),
            booker_phone: item.booker_phone.clone(),
            guests: item.guests.iter().cloned().collect(),
            answers: item
                .answers
                .values()
                .map(|answer| AnswerView {
                    key: answer.key.clone(),
                    label: page
                        .form
                        .questions
                        .values()
                        .find(|question| question.key == answer.key)
                        .map_or_else(|| answer.key.clone(), |question| question.label.clone()),
                    values: answer.values.iter().cloned().collect(),
                })
                .collect(),
            note: item.note.clone(),
            host_message: item.host_message.clone(),
            suggested_times: item
                .suggested_times
                .values()
                .map(|time| time.start.timestamp())
                .collect(),
            cancellation: item
                .cancellation
                .as_ref()
                .map(|cancellation| CancellationView {
                    at: cancellation.at.timestamp(),
                    by: cancellation.by.as_str(),
                    reason: cancellation.reason.map(|reason| reason.as_str()),
                    message: cancellation.message.clone(),
                }),
            email_reminders: item.email_reminders,
            links: if matches!(
                item.status,
                BookingStatus::Confirmed | BookingStatus::RescheduleRequested
            ) {
                page.confirmation
                    .links
                    .values()
                    .map(|link| LinkView {
                        label: link.label.clone(),
                        url: link.url.clone(),
                    })
                    .collect()
            } else {
                Vec::new()
            },
            uid: item.event_uid.clone(),
            seats,
            purge_at: item.purge_at.map(|at| at.timestamp()),
        })
    }
}

fn chosen_location(page: &BookingPage, booking: &Booking) -> Option<ChosenLocation> {
    let choice = booking.location.as_ref()?;
    let location = page
        .locations
        .values()
        .find(|location| location_key(location) == choice.key)?;
    let (label, value) = location_text(location, choice.value.as_deref());
    Some(ChosenLocation {
        key: choice.key.clone(),
        kind: location_kind(location),
        label: label.clone(),
        value,
    })
}

pub(crate) fn location_text<'x>(
    location: &'x BookingLocation,
    value: Option<&str>,
) -> (&'x Option<String>, Option<String>) {
    match location {
        BookingLocation::InPerson(location) => (&location.label, Some(location.address.clone())),
        BookingLocation::AttendeeAddress(location) => (&location.label, value.map(str::to_string)),
        BookingLocation::PhoneHostCalls(location) => (&location.label, value.map(str::to_string)),
        BookingLocation::PhoneBookerCalls(location) => {
            (&location.label, Some(location.phone.clone()))
        }
        BookingLocation::Video(location) => (&location.label, None),
        BookingLocation::Custom(location) => (&location.label, Some(location.text.clone())),
    }
}
