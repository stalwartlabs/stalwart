/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::query::QueryResponseBuilder,
    registry::{
        get::visible_object,
        mapping::{RegistryGetResponse, RegistryQueryResponse},
        query::RegistryQueryFilters,
    },
};
use jmap_proto::{object::registry::RegistryComparator, types::state::State};
use jmap_tools::Map;
use registry::{
    jmap::{IntoValue, JmapValue},
    schema::prelude::{ObjectInner, ObjectType, Property},
    types::{datetime::UTCDateTime, id::ObjectId},
};
use scheduling::{
    booking::offered::{SlotDuration, SlotId, SlotRefusal, SlotRequest, offered_slots},
    registry::SchedulingCaches,
};
use std::str::FromStr;
use store::registry::RegistryFilterOp;
use types::id::Id;

const MILLIS: u64 = 1000;
const SLOT_PROPERTIES: usize = 4;

pub(crate) async fn booking_slot_query(
    mut req: RegistryQueryResponse<'_>,
) -> trc::Result<QueryResponseBuilder> {
    let mut page_id = None;
    let mut exclude_booking_id = None;
    let mut after = None;
    let mut before = None;
    let mut duration = None;

    req.request
        .extract_filters(|property, op, value| match (property, op) {
            (Property::PageId, RegistryFilterOp::Equal) => {
                page_id = value.as_str().and_then(|v| Id::from_str(v).ok());
                page_id.is_some()
            }
            (Property::ExcludeBookingId, RegistryFilterOp::Equal) => {
                exclude_booking_id = value.as_str().and_then(|v| Id::from_str(v).ok());
                exclude_booking_id.is_some()
            }
            (Property::Start, RegistryFilterOp::GreaterEqualThan) => {
                after = value.as_str().and_then(|v| UTCDateTime::from_str(v).ok());
                after.is_some()
            }
            (Property::Start, RegistryFilterOp::LowerThan) => {
                before = value.as_str().and_then(|v| UTCDateTime::from_str(v).ok());
                before.is_some()
            }
            (Property::Duration, RegistryFilterOp::Equal) => {
                duration = value
                    .as_u64()
                    .filter(|millis| millis.is_multiple_of(MILLIS))
                    .and_then(|millis| SlotDuration::from_secs(millis / MILLIS));
                duration.is_some()
            }
            _ => false,
        })?;
    let (Some(page_id), Some(after), Some(before), Some(duration)) =
        (page_id, after, before, duration)
    else {
        return Err(trc::JmapEvent::InvalidArguments.into_err().details(
            "pageId, startIsGreaterThanOrEqual, startIsLessThan and a duration in whole minutes are required",
        ));
    };
    if req.request.sort.as_ref().is_some_and(|sort| {
        sort.iter().any(|comp| {
            !matches!(comp.property, RegistryComparator::Property(Property::Start))
                || !comp.is_ascending
        })
    }) {
        return Err(trc::JmapEvent::UnsupportedSort
            .into_err()
            .details("Booking slots sort by ascending start only"));
    }

    let server = req.server;
    let access_token = req.access_token;
    let account_id = req.request.account_id.document_id();
    let mut caches = SchedulingCaches::new(access_token);
    let slots = match visible_object(
        server,
        access_token,
        account_id,
        &mut caches,
        ObjectId::new(ObjectType::BookingPage, page_id),
    )
    .await?
    {
        Some(ObjectInner::BookingPage(page)) => {
            let booking = match exclude_booking_id {
                Some(booking_id) => match visible_object(
                    server,
                    access_token,
                    account_id,
                    &mut caches,
                    ObjectId::new(ObjectType::Booking, booking_id),
                )
                .await?
                {
                    Some(ObjectInner::Booking(booking)) => Some((booking_id, booking)),
                    _ => return Err(refusal_error(SlotRefusal::BookingOfOtherPage)),
                },
                None => None,
            };
            offered_slots(
                server,
                page_id,
                &page,
                SlotRequest {
                    from: after.timestamp(),
                    to: before.timestamp(),
                    duration,
                    exclude_booking: booking
                        .as_ref()
                        .map(|(booking_id, booking)| (*booking_id, booking.as_ref())),
                },
            )
            .await?
            .map_err(refusal_error)?
        }
        _ => Vec::new(),
    };

    let mut response = QueryResponseBuilder::new(
        slots.len(),
        server.core.jmap.query_max_results,
        State::Initial,
        &req.request,
    );
    response.response.can_calculate_changes = false;
    for slot in slots {
        if !response.add_id(slot.to_id()) {
            break;
        }
    }
    Ok(response)
}

pub(crate) async fn booking_slot_get(
    mut get: RegistryGetResponse<'_>,
) -> trc::Result<RegistryGetResponse<'_>> {
    let Some(ids) = get.ids.take() else {
        return Err(trc::JmapEvent::InvalidArguments
            .into_err()
            .details("x:BookingSlot/get needs ids from x:BookingSlot/query"));
    };
    for id in ids {
        match SlotId::from_id(id) {
            Some(slot) => get.insert(id, slot_value(slot)),
            None => get.not_found(id),
        }
    }
    Ok(get)
}

fn slot_value(slot: SlotId) -> JmapValue<'static> {
    let mut map = Map::with_capacity(SLOT_PROPERTIES);
    map.insert_unchecked(
        Property::Start,
        UTCDateTime::from_timestamp(slot.start()).into_value(),
    );
    map.insert_unchecked(
        Property::End,
        UTCDateTime::from_timestamp(slot.end()).into_value(),
    );
    map.insert_unchecked(Property::SeatsLeft, slot.seats_left().into_value());
    JmapValue::Object(map)
}

fn refusal_error(refusal: SlotRefusal) -> trc::Error {
    trc::JmapEvent::InvalidArguments
        .into_err()
        .details(match refusal {
            SlotRefusal::Template => "Template pages offer no times",
            SlotRefusal::RangeTooLarge => {
                "The start range must be non-empty and within the booking slot range limit"
            }
            SlotRefusal::DurationNotOffered => "The page does not offer this duration",
            SlotRefusal::BookingOfOtherPage => "excludeBookingId must be a booking of this page",
        })
}
