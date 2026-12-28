/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{
    get::VisibleObjects,
    mapping::{RegistryGetResponse, RegistryQueryResponse},
    query::RegistryQueryFilters,
};
use jmap_proto::{method::query::QueryResponse, object::registry::RegistryComparator};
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

trait SlotView {
    fn slot_value(self) -> JmapValue<'static>;
}

trait IntoQueryError {
    fn into_query_error(self) -> trc::Error;
}

impl RegistryQueryResponse<'_> {
    pub(crate) async fn booking_slots(mut self) -> trc::Result<QueryResponse> {
        let mut page_id = None;
        let mut exclude_booking_id = None;
        let mut after = None;
        let mut before = None;
        let mut duration = None;

        self.request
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
        if self.request.sort.as_ref().is_some_and(|sort| {
            sort.iter().any(|comp| {
                !matches!(comp.property, RegistryComparator::Property(Property::Start))
                    || !comp.is_ascending
            })
        }) {
            return Err(trc::JmapEvent::UnsupportedSort
                .into_err()
                .details("Booking slots sort by ascending start only"));
        }

        let server = self.server;
        let access_token = self.access_token;
        let account_id = self.request.account_id.document_id();
        let mut caches = SchedulingCaches::new(access_token);
        let slots = match server
            .visible_object(
                access_token,
                account_id,
                &mut caches,
                ObjectId::new(ObjectType::BookingPage, page_id),
            )
            .await?
        {
            Some(ObjectInner::BookingPage(page)) => {
                let booking = match exclude_booking_id {
                    Some(booking_id) => match server
                        .visible_object(
                            access_token,
                            account_id,
                            &mut caches,
                            ObjectId::new(ObjectType::Booking, booking_id),
                        )
                        .await?
                    {
                        Some(ObjectInner::Booking(booking)) => Some((booking_id, booking)),
                        _ => return Err(SlotRefusal::BookingOfOtherPage.into_query_error()),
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
                .map_err(IntoQueryError::into_query_error)?
            }
            _ => Vec::new(),
        };

        let mut response = self.respond(slots.into_iter().map(SlotId::to_id), None)?;
        response.can_calculate_changes = false;
        Ok(response)
    }
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn booking_slots(mut self) -> trc::Result<Self> {
        let Some(ids) = self.ids.take() else {
            return Err(trc::JmapEvent::InvalidArguments
                .into_err()
                .details("x:BookingSlot/get needs ids from x:BookingSlot/query"));
        };
        for id in ids {
            match SlotId::from_id(id) {
                Some(slot) => self.insert(id, slot.slot_value()),
                None => self.not_found(id),
            }
        }
        Ok(self)
    }
}

impl SlotView for SlotId {
    fn slot_value(self) -> JmapValue<'static> {
        let mut map = Map::with_capacity(SLOT_PROPERTIES);
        map.insert_unchecked(
            Property::Start,
            UTCDateTime::from_timestamp(self.start()).into_value(),
        );
        map.insert_unchecked(
            Property::End,
            UTCDateTime::from_timestamp(self.end()).into_value(),
        );
        map.insert_unchecked(Property::SeatsLeft, self.seats_left().into_value());
        JmapValue::Object(map)
    }
}

impl IntoQueryError for SlotRefusal {
    fn into_query_error(self) -> trc::Error {
        trc::JmapEvent::InvalidArguments
            .into_err()
            .details(match self {
                SlotRefusal::Template => "Template pages offer no times",
                SlotRefusal::RangeTooLarge => {
                    "The start range must be non-empty and within the booking slot range limit"
                }
                SlotRefusal::DurationNotOffered => "The page does not offer this duration",
                SlotRefusal::BookingOfOtherPage => {
                    "excludeBookingId must be a booking of this page"
                }
            })
    }
}
