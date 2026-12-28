/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use self::{
    events::BusyEvents,
    timeline::{BusyInterval, BusyTimeline},
};
use crate::{calendar_event::get::ProjectionRequest, principal::PrincipalRef};
use calcard::jscalendar::JSCalendar;
use common::{
    KV_RATE_LIMIT_AVAILABILITY, Server,
    auth::{AccessToken, AccountCache, BuildAccessToken},
};
use groupware::calendar::{
    expand::MAX_UTC_OFFSET, identity::ParticipantIdentityAddresses,
    working_hours::WorkingHoursHandler,
};
use jmap_proto::{
    method::availability::{
        BusyPeriod, BusyStatus, GetAvailabilityRequest, GetAvailabilityResponse,
    },
    request::MaybeInvalid,
    types::date::UTCDate,
};
use registry::schema::enums::Permission;
use std::{future::Future, sync::Arc};
use store::ahash::AHashMap;
use trc::AddContext;
use types::{TimeRange, blob::BlobId, collection::Collection, id::Id};

mod events;
mod timeline;

pub trait PrincipalGetAvailability: Sync + Send {
    fn principal_get_availability(
        &self,
        request: GetAvailabilityRequest,
        access_token: &AccessToken,
    ) -> impl Future<Output = trc::Result<GetAvailabilityResponse>> + Send;
}

impl PrincipalGetAvailability for Server {
    async fn principal_get_availability(
        &self,
        request: GetAvailabilityRequest,
        access_token: &AccessToken,
    ) -> trc::Result<GetAvailabilityResponse> {
        let account_id = request.account_id.document_id();
        if !access_token.has_account_access(account_id)
            || self
                .try_account(account_id)
                .await
                .caused_by(trc::location!())?
                .is_none()
        {
            return Err(trc::JmapEvent::AccountNotFound
                .into_err()
                .details("Account not found."));
        }

        if !request.id.is_valid() {
            return Err(trc::JmapEvent::InvalidArguments
                .into_err()
                .details("Missing principal id"));
        }
        let filter = request.time_range().ok_or_else(|| {
            trc::JmapEvent::InvalidArguments.into_err().details(
                "utcStart and utcEnd must be valid UTCDate values, with utcEnd after utcStart",
            )
        })?;
        if filter.end - filter.start > self.core.groupware.max_availability_duration as i64 {
            return Err(trc::JmapEvent::TooLarge
                .into_err()
                .details("The requested time span exceeds maxAvailabilityDuration"));
        }
        self.assert_availability_rate(access_token).await?;
        let (principal_id, principal_cache) = self
            .principal_for_availability(access_token, request.id)
            .await?;
        let show_details =
            request.show_details && access_token.has_permission(Permission::JmapCalendarEventGet);
        let max_instances = self.core.groupware.max_ical_instances;
        let principal = self
            .access_token(principal_id)
            .await
            .caused_by(trc::location!())?
            .build();
        let principal_account = self
            .account_info(principal_id)
            .await
            .caused_by(trc::location!())?;
        let identities = self
            .identity_addresses(principal_id, &principal_account)
            .await
            .caused_by(trc::location!())?;
        let projection = show_details
            .then(|| {
                ProjectionRequest::new(
                    request.event_properties.map(|properties| {
                        properties
                            .into_iter()
                            .filter_map(MaybeInvalid::try_unwrap)
                            .collect()
                    }),
                    false,
                    None,
                )
            })
            .transpose()?;

        let mut busy = BusyEvents {
            server: self,
            access_token,
            principal: &principal,
            identities: &identities,
            is_resource: principal_cache.resource_kind().is_some(),
            projection: projection.as_ref(),
            filter,
            candidates: TimeRange::new(
                filter.start.saturating_sub(MAX_UTC_OFFSET),
                filter.end.saturating_add(MAX_UTC_OFFSET),
            ),
            components: Vec::new(),
            intervals: Vec::new(),
            details: AHashMap::new(),
        };
        let mut can_read_principal = false;
        let mut has_free_busy_access = false;
        for account_id in principal.all_ids_by_collection(Collection::Calendar) {
            if busy.collect(account_id).await? {
                has_free_busy_access = true;
                can_read_principal |= account_id == principal_id;
            }
        }
        let BusyEvents {
            intervals,
            mut details,
            ..
        } = busy;

        if !has_free_busy_access {
            return Err(trc::JmapEvent::Forbidden
                .into_err()
                .details("No free/busy access to this principal."));
        }

        let mut busy_periods = Vec::with_capacity(intervals.len());
        let mut timeline = BusyTimeline::default();
        if can_read_principal
            && let Some(schedule) = self
                .working_schedule(&principal_cache)
                .await
                .caused_by(trc::location!())?
        {
            let mut total_instances = intervals.len();
            for (start, end) in schedule.unavailable(filter.start, filter.end) {
                total_instances += 1;
                if total_instances > max_instances {
                    return Err(trc::JmapEvent::TooLarge
                        .into_err()
                        .details("The number of expanded instances exceeds the server limit"));
                }
                timeline.insert(start, end, BusyStatus::Unavailable);
            }
        }
        for interval in intervals {
            match interval
                .event
                .and_then(|key| details.remove(&key).map(|event| (key.0, event)))
            {
                Some(event) => busy_periods.push(BusyInterval {
                    start: interval.start,
                    end: interval.end,
                    status: interval.status,
                    event: Some(event),
                }),
                None => timeline.insert(interval.start, interval.end, interval.status),
            }
        }
        timeline.merge_into(&mut busy_periods);
        busy_periods.sort_by_key(|period| (period.start, period.end, period.status));

        Ok(GetAvailabilityResponse {
            list: busy_periods.into_iter().map(BusyPeriod::from).collect(),
        })
    }
}

type EventDetails = (u32, JSCalendar<'static, Id, BlobId>);

impl From<BusyInterval<EventDetails>> for BusyPeriod {
    fn from(interval: BusyInterval<EventDetails>) -> Self {
        let (account_id, event) = interval.event.unzip();
        BusyPeriod {
            utc_start: UTCDate::from_timestamp(interval.start),
            utc_end: UTCDate::from_timestamp(interval.end),
            busy_status: Some(interval.status),
            event,
            account_id: account_id.map(Id::from),
        }
    }
}

trait AvailabilityAccess {
    async fn assert_availability_rate(&self, access_token: &AccessToken) -> trc::Result<()>;

    async fn principal_for_availability(
        &self,
        access_token: &AccessToken,
        id: Id,
    ) -> trc::Result<(u32, Arc<AccountCache>)>;
}

impl AvailabilityAccess for Server {
    async fn assert_availability_rate(&self, access_token: &AccessToken) -> trc::Result<()> {
        if let Some(rate) = &self.core.groupware.availability_rate
            && !access_token.has_permission(Permission::UnlimitedRequests)
            && self
                .core
                .storage
                .memory
                .is_rate_allowed(
                    KV_RATE_LIMIT_AVAILABILITY,
                    &access_token.account_id().to_be_bytes(),
                    rate,
                )
                .await
                .caused_by(trc::location!())?
                .is_some()
        {
            return Err(trc::JmapEvent::RateLimit
                .into_err()
                .details("Too many availability requests, please try again later"));
        }
        Ok(())
    }

    async fn principal_for_availability(
        &self,
        access_token: &AccessToken,
        id: Id,
    ) -> trc::Result<(u32, Arc<AccountCache>)> {
        if let Some(principal_id) = PrincipalRef::account_id(id)
            && let Some(account) = self
                .try_account(principal_id)
                .await
                .caused_by(trc::location!())?
                .filter(|account| {
                    account.is_same_tenant(access_token) || access_token.may_query_any_account()
                })
        {
            return Ok((principal_id, account));
        }
        Err(trc::JmapEvent::ObjectNotFound
            .into_err()
            .details("Principal not found."))
    }
}
