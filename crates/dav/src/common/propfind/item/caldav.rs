/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{Answer, ItemView};
use crate::{
    calendar::{
        filter::FilterTimeRanges,
        query::{CalendarDataRange, CalendarQueryHandler},
    },
    common::{ArchivedResource, EventContent, propfind::PropFindData},
};
use calcard::{common::timezone::Tz, icalendar::ICalendarComponentType};
use dav_proto::{
    responses::Constant,
    schema::{
        property::{
            AvailabilityNamespace, CalDavProperty, CalendarData, Comp, DavProperty, DavValue,
        },
        response::{Href, List, ResponseWriter},
    },
};
use groupware::{
    DavCalendarResource,
    cache::GroupwareCache,
    calendar::{
        ArchivedCalendar, ArchivedCalendarEvent, ArchivedTimezone, SupportedComponent,
        availability::{Inclusion, PrincipalRole},
        color::CssColor,
        working_hours::{WorkingHoursHandler, ical::always_available_vavailability},
    },
};
use registry::schema::enums::Permission;
use std::borrow::Cow;
use trc::AddContext;
use types::collection::SyncCollection;
use utils::map::bitmap::Bitmap;

impl<'x> ItemView<'x> {
    pub(super) fn caldav_property(
        &self,
        name: &DavProperty,
        property: &CalDavProperty,
        writer: &mut ResponseWriter<'_>,
    ) -> Answer<'x> {
        match (property, self.archive) {
            (_, ArchivedResource::Calendar(calendar)) => {
                self.calendar_property(property, calendar.inner)
            }
            (
                CalDavProperty::CalendarData(_),
                ArchivedResource::CalendarEventNotification(_, Some(content)),
            ) => {
                writer.cdata(name, 0, |out| {
                    if let Some(ical) = content.calendar_data() {
                        let _ = ical.write_to(out);
                    }
                    true
                });
                Answer::Written
            }
            (CalDavProperty::ScheduleTag, ArchivedResource::CalendarEvent(event, _)) => {
                Answer::or_unknown(
                    event
                        .inner
                        .schedule_tag
                        .as_ref()
                        .map(|tag| DavValue::ETag(tag.to_native().into())),
                )
            }
            _ => Answer::Unknown,
        }
    }

    fn calendar_property(
        &self,
        property: &CalDavProperty,
        calendar: &'x ArchivedCalendar,
    ) -> Answer<'x> {
        let settings = &self.request.server.core.groupware;

        match property {
            CalDavProperty::CalendarDescription => Answer::text_or_unset(
                calendar
                    .preferences(self.personal_id)
                    .and_then(|preferences| preferences.description.as_deref()),
            ),
            CalDavProperty::CalendarColor => Answer::or_unset(
                calendar
                    .preferences(self.personal_id)
                    .and_then(|preferences| preferences.color.as_deref())
                    .and_then(CssColor::parse_rgb)
                    .map(|rgb| format!("#{rgb:06X}FF")),
            ),
            CalDavProperty::CalendarOrder => Answer::value(
                calendar
                    .personal_preferences(self.personal_id)
                    .map_or(0, |preferences| {
                        u64::from(preferences.sort_order.to_native())
                    }),
            ),
            CalDavProperty::CalendarTimezone => match calendar
                .preferences(self.personal_id)
                .map(|preferences| &preferences.time_zone)
            {
                Some(ArchivedTimezone::Custom(tz)) => {
                    Answer::Value(DavValue::CData(tz.to_string()))
                }
                _ => Answer::Unset,
            },
            CalDavProperty::TimezoneId => match calendar
                .preferences(self.personal_id)
                .map(|preferences| &preferences.time_zone)
            {
                Some(ArchivedTimezone::IANA(tz)) => {
                    Answer::value(Tz::from_id(tz.to_native()).unwrap_or(Tz::UTC).to_string())
                }
                _ => Answer::Unset,
            },
            CalDavProperty::SupportedCalendarComponentSet => {
                let supported_components = calendar.supported_components.to_native();
                if supported_components != 0 {
                    Answer::Value(DavValue::Components(List(
                        Bitmap::<SupportedComponent>::from(supported_components)
                            .into_iter()
                            .filter(|component| component.is_storable())
                            .map(ICalendarComponentType::from)
                            .map(Comp)
                            .collect(),
                    )))
                } else {
                    Answer::Constant(Constant::CALENDAR_COMPONENTS)
                }
            }
            CalDavProperty::SupportedCalendarData => Answer::Value(DavValue::SupportedCalendarData),
            CalDavProperty::SupportedCollationSet => {
                Answer::Constant(Constant::CALENDAR_COLLATIONS)
            }
            CalDavProperty::MaxResourceSize => Answer::value(settings.max_ical_size as u64),
            CalDavProperty::MinDateTime => Answer::Text(Cow::Borrowed("0001-01-01T00:00:00Z")),
            CalDavProperty::MaxDateTime => Answer::Text(Cow::Borrowed("9999-12-31T23:59:59Z")),
            CalDavProperty::MaxInstances => Answer::value(settings.max_ical_instances as u64),
            CalDavProperty::MaxAttendeesPerInstance => {
                Answer::value(settings.max_ical_attendees_per_instance as u64)
            }
            CalDavProperty::ScheduleCalendarTransp => {
                let flags = calendar.personal_flags(self.item.account_id, true);
                Answer::Value(
                    if Inclusion::from_flags(flags, PrincipalRole::Owner).is_some() {
                        DavValue::Opaque
                    } else {
                        DavValue::Transparent
                    },
                )
            }
            _ => Answer::Unknown,
        }
    }

    pub(super) fn prepare_event_filter(
        &self,
        calendar_data: &CalendarData,
        event: &ArchivedCalendarEvent,
        content: &EventContent<'_>,
        default_tz: Tz,
        calendar_filter: &mut Option<CalendarQueryHandler>,
    ) {
        let data_range = calendar_data.calendar_data_range();
        if calendar_filter.is_none()
            && (data_range.is_some() || !calendar_data.properties.is_empty())
        {
            *calendar_filter = Some(CalendarQueryHandler::for_content(
                event,
                content,
                FilterTimeRanges {
                    range: data_range,
                    has_alarms: false,
                },
                default_tz,
            ));
        }
    }

    fn event_size(&self) -> usize {
        match self.archive {
            ArchivedResource::CalendarEvent(event, _) => event.inner.size.to_native() as usize,
            _ => 0,
        }
    }

    pub(super) fn write_event(
        &self,
        name: &DavProperty,
        calendar_data: &CalendarData,
        content: &EventContent<'_>,
        instances_limit: &mut usize,
        calendar_filter: &Option<CalendarQueryHandler>,
        writer: &mut ResponseWriter<'_>,
    ) -> Answer<'x> {
        let size_hint = if calendar_data.properties.is_empty() {
            self.event_size()
        } else {
            0
        };
        let is_written = writer.cdata(name, size_hint, |out| match calendar_filter {
            Some(handler) => handler.write_content(content, calendar_data, instances_limit, out),
            None => {
                content.write_ical(out);
                true
            }
        });
        if is_written {
            Answer::Written
        } else {
            Answer::TooManyInstances
        }
    }

    pub(super) async fn default_tz(&self, data: &mut PropFindData) -> trc::Result<Tz> {
        let Some(calendar_id) = self.item.parent_id else {
            return Ok(Tz::UTC);
        };
        let account_id = self.item.account_id;

        Ok(data
            .resources(self.request, account_id, self.ctx.collections.sync, 0)
            .await
            .caused_by(trc::location!())?
            .calendar_default_tz(calendar_id, account_id)
            .unwrap_or(Tz::UTC))
    }

    pub(super) async fn default_calendar(&self) -> crate::Result<Answer<'x>> {
        let account_id = self.item.account_id;
        let resources = self
            .request
            .groupware_resources(account_id, SyncCollection::Calendar)
            .await?;

        Ok(Answer::or_unset(
            self.request
                .server
                .default_calendar_id(account_id)
                .await?
                .and_then(|calendar_id| resources.container_resource_path_by_id(calendar_id))
                .map(|path| vec![Href(resources.format_resource(path))]),
        ))
    }

    pub(super) async fn availability(
        &self,
        namespace: AvailabilityNamespace,
    ) -> crate::Result<Answer<'x>> {
        let server = self.request.server;
        if !self
            .request
            .access_token
            .has_permission(Permission::SysCalendarSettingsGet)
        {
            return Ok(Answer::Unset);
        }
        let Some(account) = server
            .try_account(self.item.account_id)
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(Answer::Unset);
        };

        Ok(server
            .working_hours_vavailability(&account)
            .await
            .caused_by(trc::location!())?
            .or_else(|| {
                (namespace == AvailabilityNamespace::CalendarServer && !account.is_group_account())
                    .then(|| always_available_vavailability(account.id))
            })
            .map_or(Answer::Unset, |vavailability| {
                Answer::Value(DavValue::CData(vavailability))
            }))
    }
}
