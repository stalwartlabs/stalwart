/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError, DavMethod, PropStatBuilder,
    common::{
        ETag, ExtractETag,
        dead::{DeadTarget, DisplayName},
        precondition::ResourceState,
        proppatch::{ClearProperty, PropertyPatch},
        quoted_etag,
    },
    request::DavRequest,
};
use calcard::common::timezone::Tz;
use common::{
    GroupwareResources,
    storage::index::{PresenceFlags, RewritePresence},
};
use dav_proto::schema::{
    property::{CalDavProperty, DavProperty, DavValue, ResourceType, WebDavProperty},
    request::{DavPropertyValue, PropertyUpdate},
    response::{BaseCondition, CalCondition},
};
use groupware::{
    calendar::{
        Calendar, CalendarEvent, MAX_SORT_ORDER, SupportedComponent, Timezone,
        alarm::alerts::{CalendarSettings, CalendarSettingsChange},
        color::CssColor,
        privacy::{CachedEventPrivacy, EventViewer},
    },
    write::ItemWrite,
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use std::{str::FromStr, sync::Arc};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
};
use utils::map::bitmap::Bitmap;

impl DavRequest<'_> {
    pub(crate) async fn handle_calendar_proppatch_request(
        &self,
        request: PropertyUpdate,
    ) -> crate::Result<HttpResponse> {
        let resource_ = self.request_uri().await?;
        let uri = self.headers.uri;
        let account_id = resource_.account_id;
        let resources = self
            .groupware_resources(account_id, SyncCollection::Calendar)
            .await?;
        let path = resource_
            .resource
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let resource = resources
            .by_path(path)
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let document_id = resource.document_id();
        let collection = if resource.is_container() {
            Collection::Calendar
        } else {
            Collection::CalendarEvent
        };

        let is_owner = self.access_token.is_member(account_id);
        if !is_owner {
            let (acl, document_id) = if resource.is_container() {
                let is_personal = request.changes_only(|property| {
                    matches!(
                        property,
                        DavProperty::WebDav(WebDavProperty::DisplayName)
                            | DavProperty::CalDav(
                                CalDavProperty::CalendarColor
                                    | CalDavProperty::CalendarOrder
                                    | CalDavProperty::CalendarTimezone
                                    | CalDavProperty::TimezoneId
                            )
                    )
                });
                (
                    if is_personal { Acl::Read } else { Acl::Modify },
                    resource.document_id(),
                )
            } else {
                EventViewer::new(is_owner).assert_access(resource.resource.event_privacy())?;
                (
                    Acl::ModifyItems,
                    resource
                        .parent_id()
                        .ok_or(DavError::Code(StatusCode::NOT_FOUND))?,
                )
            };

            if !resources.has_access_to_container(self.access_token, document_id, acl) {
                return Err(DavError::Code(StatusCode::FORBIDDEN));
            }
        }

        if !request.has_changes() {
            return Ok(HttpResponse::new(StatusCode::NO_CONTENT));
        }

        let archive = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                collection,
                document_id,
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let etag = if resource.is_container() {
            archive.etag()
        } else {
            quoted_etag(
                archive
                    .unarchive::<CalendarEvent>()
                    .caused_by(trc::location!())?
                    .etag
                    .to_native()
                    .into(),
            )
        };

        self.validate_headers(
            DavMethod::PROPPATCH,
            &mut [
                ResourceState::existing(account_id, collection, document_id, path).with_etag(&etag),
            ],
        )
        .await?;

        let mut patch = PropertyPatch::new(account_id, document_id, request, DisplayName::Live);
        let new_etag = if resource.is_container() {
            self.patch_calendar(&resources, &archive, &mut patch)
                .await?
        } else {
            self.patch_event(&archive, &mut patch).await?
        };
        self.commit_property_patch(patch, collection, uri, new_etag.unwrap_or(etag))
            .await
    }

    async fn patch_calendar(
        &self,
        resources: &Arc<GroupwareResources>,
        archive: &Archive<ArchiveBytes>,
        patch: &mut PropertyPatch,
    ) -> crate::Result<Option<String>> {
        let calendar = archive
            .to_unarchived::<Calendar>()
            .caused_by(trc::location!())?;
        let PropertyPatch {
            account_id,
            document_id,
            ..
        } = *patch;
        let personal_id = self
            .access_token
            .personal_id(account_id, Collection::Calendar);
        let is_member = self.access_token.is_member(account_id);

        let new_calendar = if patch.has_live_changes() {
            let mut new_calendar = calendar
                .deserialize::<Calendar>()
                .caused_by(trc::location!())?;
            if is_member {
                new_calendar.inherit_owner_preferences(account_id, personal_id);
            }
            patch.apply_live(&mut new_calendar, personal_id, |calendar, value, items| {
                self.apply_calendar_properties(personal_id, calendar, true, [value], items)
            });
            Some(new_calendar)
        } else {
            None
        };

        let dead_write = patch
            .apply_dead(
                self.server,
                DeadTarget::container(
                    account_id,
                    Collection::Calendar,
                    document_id,
                    calendar.inner.metadata_kinds(),
                ),
            )
            .await?;
        if patch.has_errors() {
            return Ok(None);
        }

        if let Some(mut new_calendar) = new_calendar {
            if is_member {
                new_calendar.sync_owner_preferences(account_id, personal_id);
            }
            if let Some(dead_write) = &dead_write {
                new_calendar.set_metadata_kinds(dead_write.kinds);
            }
            CalendarSettingsChange {
                resources,
                account_id,
                calendar_id: document_id,
                previous: CalendarSettings::from(calendar.inner),
                current: CalendarSettings::from(&new_calendar),
            }
            .reschedule_alarms(self.server, &mut patch.batch)
            .await
            .caused_by(trc::location!())?;
            new_calendar
                .update(
                    self.changed_by(account_id).await?,
                    calendar,
                    account_id,
                    document_id,
                    &mut patch.batch,
                )
                .caused_by(trc::location!())?;
        } else if let Some(dead_write) = &dead_write {
            Calendar::rewrite_presence(
                &calendar,
                dead_write.kinds,
                account_id,
                document_id,
                &mut patch.batch,
            )
            .caused_by(trc::location!())?;
        }
        Ok(patch.batch.etag())
    }

    async fn patch_event(
        &self,
        archive: &Archive<ArchiveBytes>,
        patch: &mut PropertyPatch,
    ) -> crate::Result<Option<String>> {
        let event = archive
            .to_unarchived::<CalendarEvent>()
            .caused_by(trc::location!())?;
        let PropertyPatch {
            account_id,
            document_id,
            ..
        } = *patch;

        let new_event = if patch.has_live_changes() {
            let mut new_event = event
                .deserialize::<CalendarEvent>()
                .caused_by(trc::location!())?;
            patch.apply_live(&mut new_event, account_id, |event, value, items| {
                self.apply_event_properties(event, [value], items)
            });
            Some(new_event)
        } else {
            None
        };

        let dead_write = patch
            .apply_dead(
                self.server,
                DeadTarget::item(
                    account_id,
                    Collection::CalendarEvent,
                    document_id,
                    event.inner.metadata_kinds(),
                ),
            )
            .await?;
        if patch.has_errors() {
            return Ok(None);
        }

        if let Some(mut new_event) = new_event {
            if let Some(dead_write) = &dead_write {
                new_event.set_metadata_kinds(dead_write.kinds);
            }
            new_event
                .update_meta(
                    ItemWrite::new(self.changed_by(account_id).await?, account_id, document_id),
                    event,
                    &mut patch.batch,
                )
                .caused_by(trc::location!())
                .map(Some)
                .map_err(Into::into)
        } else {
            if let Some(dead_write) = &dead_write {
                CalendarEvent::rewrite_presence(
                    &event,
                    dead_write.kinds,
                    account_id,
                    document_id,
                    &mut patch.batch,
                )
                .caused_by(trc::location!())?;
            }
            Ok(None)
        }
    }

    pub(crate) fn apply_calendar_properties(
        &self,
        personal_id: u32,
        calendar: &mut Calendar,
        is_update: bool,
        properties: impl IntoIterator<Item = DavPropertyValue>,
        items: &mut PropStatBuilder,
    ) {
        for property in properties {
            match (&property.property, property.value) {
                (DavProperty::WebDav(WebDavProperty::DisplayName), DavValue::String(name)) => {
                    if name.len() <= self.server.core.groupware.live_property_size {
                        calendar.preferences_mut(personal_id).name = name;
                        items.insert_ok(property.property);
                    } else {
                        items.insert_error_with_description(
                            property.property,
                            StatusCode::INSUFFICIENT_STORAGE,
                            "Property value is too long",
                        );
                    }
                }
                (
                    DavProperty::CalDav(CalDavProperty::CalendarDescription),
                    DavValue::String(name),
                ) => {
                    if name.len() <= self.server.core.groupware.live_property_size {
                        calendar.preferences_mut(personal_id).description = Some(name);
                        items.insert_ok(property.property);
                    } else {
                        items.insert_error_with_description(
                            property.property,
                            StatusCode::INSUFFICIENT_STORAGE,
                            "Property value is too long",
                        );
                    }
                }
                (
                    DavProperty::CalDav(CalDavProperty::CalendarTimezone),
                    DavValue::ICalendar(ical),
                ) => {
                    if ical.size() > self.server.core.groupware.max_ical_size {
                        items.insert_error_with_description(
                            property.property,
                            StatusCode::INSUFFICIENT_STORAGE,
                            "Property value is too long",
                        );
                    } else if !ical.is_timezone() {
                        items.insert_precondition_failed_with_description(
                            property.property,
                            StatusCode::PRECONDITION_FAILED,
                            CalCondition::ValidCalendarData,
                            "Invalid calendar timezone",
                        );
                    } else {
                        calendar.preferences_mut(personal_id).time_zone = Timezone::Custom(ical);
                        items.insert_ok(property.property);
                    }
                }
                (DavProperty::CalDav(CalDavProperty::TimezoneId), DavValue::String(tz_id)) => {
                    if let Ok(tz) = Tz::from_str(&tz_id) {
                        calendar.preferences_mut(personal_id).time_zone =
                            Timezone::IANA(tz.as_id());
                        items.insert_ok(property.property);
                    } else {
                        items.insert_precondition_failed_with_description(
                            property.property,
                            StatusCode::PRECONDITION_FAILED,
                            CalCondition::ValidTimezone,
                            "Invalid timezone ID",
                        );
                    }
                }
                (DavProperty::CalDav(CalDavProperty::CalendarColor), DavValue::String(color)) => {
                    if let Some(rgb) = CssColor::parse_rgb(&color) {
                        calendar.preferences_mut(personal_id).color =
                            Some(CssColor::Rgb(rgb).to_string());
                        items.insert_ok(property.property);
                    } else {
                        items.insert_error_with_description(
                            property.property,
                            StatusCode::CONFLICT,
                            "Invalid color",
                        );
                    }
                }
                (DavProperty::CalDav(CalDavProperty::CalendarColor), DavValue::Null) => {
                    calendar.preferences_mut(personal_id).color = None;
                    items.insert_ok(property.property);
                }
                (DavProperty::CalDav(CalDavProperty::CalendarOrder), DavValue::Uint64(order)) => {
                    if let Some(order) = u32::try_from(order)
                        .ok()
                        .filter(|order| *order < MAX_SORT_ORDER)
                    {
                        calendar.preferences_mut(personal_id).sort_order = order;
                        items.insert_ok(property.property);
                    } else {
                        items.insert_error_with_description(
                            property.property,
                            StatusCode::CONFLICT,
                            "Invalid calendar order",
                        );
                    }
                }
                (DavProperty::WebDav(WebDavProperty::CreationDate), DavValue::Timestamp(dt)) => {
                    calendar.created = dt;
                    items.insert_ok(property.property);
                }
                (
                    DavProperty::WebDav(WebDavProperty::ResourceType),
                    DavValue::ResourceTypes(types),
                ) => {
                    if !types
                        .0
                        .iter()
                        .all(|rt| matches!(rt, ResourceType::Collection | ResourceType::Calendar))
                    {
                        items.insert_precondition_failed(
                            property.property,
                            StatusCode::FORBIDDEN,
                            BaseCondition::ValidResourceType,
                        );
                    } else {
                        items.insert_ok(property.property);
                    }
                }
                (
                    DavProperty::CalDav(CalDavProperty::SupportedCalendarComponentSet),
                    DavValue::Components(components),
                ) => {
                    if !is_update {
                        calendar.supported_components = Bitmap::<SupportedComponent>::from_iter(
                            components
                                .0
                                .into_iter()
                                .map(|v| SupportedComponent::from(v.0))
                                .filter(SupportedComponent::is_storable),
                        )
                        .into_inner();
                        if calendar.supported_components != 0 {
                            items.insert_ok(property.property);
                        } else {
                            items.insert_precondition_failed_with_description(
                                property.property,
                                StatusCode::PRECONDITION_FAILED,
                                CalCondition::SupportedCalendarComponent,
                                "At least one supported component must be specified",
                            );
                        }
                    } else {
                        items.insert_precondition_failed_with_description(
                            property.property,
                            StatusCode::PRECONDITION_FAILED,
                            CalCondition::SupportedCalendarComponent,
                            "Property cannot be modified",
                        );
                    }
                }
                (_, DavValue::Null) => {
                    items.insert_ok(property.property);
                }
                _ => {
                    items.insert_error_with_description(
                        property.property,
                        StatusCode::CONFLICT,
                        "Property cannot be modified",
                    );
                }
            }
        }
    }

    pub(crate) fn apply_event_properties(
        &self,
        event: &mut CalendarEvent,
        properties: impl IntoIterator<Item = DavPropertyValue>,
        items: &mut PropStatBuilder,
    ) {
        for property in properties {
            match (&property.property, property.value) {
                (DavProperty::WebDav(WebDavProperty::DisplayName), DavValue::String(name)) => {
                    if name.len() <= self.server.core.groupware.live_property_size {
                        event.display_name = Some(name);
                        items.insert_ok(property.property);
                    } else {
                        items.insert_error_with_description(
                            property.property,
                            StatusCode::INSUFFICIENT_STORAGE,
                            "Property value is too long",
                        );
                    }
                }
                (DavProperty::WebDav(WebDavProperty::CreationDate), DavValue::Timestamp(dt)) => {
                    event.created = dt;
                    items.insert_ok(property.property);
                }
                (_, DavValue::Null) => {
                    items.insert_ok(property.property);
                }
                _ => {
                    items.insert_error_with_description(
                        property.property,
                        StatusCode::CONFLICT,
                        "Property cannot be modified",
                    );
                }
            }
        }
    }
}

impl ClearProperty for Calendar {
    fn clear_property(&mut self, personal_id: u32, property: &DavProperty) -> bool {
        match property {
            DavProperty::CalDav(CalDavProperty::CalendarDescription) => {
                self.preferences_mut(personal_id).description = None;
            }
            DavProperty::CalDav(CalDavProperty::CalendarTimezone | CalDavProperty::TimezoneId) => {
                self.preferences_mut(personal_id).time_zone = Timezone::Default;
            }
            DavProperty::CalDav(CalDavProperty::CalendarColor) => {
                self.preferences_mut(personal_id).color = None;
            }
            DavProperty::CalDav(CalDavProperty::CalendarOrder) => {
                self.preferences_mut(personal_id).sort_order = 0;
            }
            _ => return false,
        }
        true
    }
}

impl ClearProperty for CalendarEvent {
    fn clear_property(&mut self, _: u32, property: &DavProperty) -> bool {
        let is_name = matches!(property, DavProperty::WebDav(WebDavProperty::DisplayName));
        if is_name {
            self.display_name = None;
        }
        is_name
    }
}
