/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod caldav;
mod carddav;
mod webdav;

use super::{
    MissingProperties, PropFindContext, PropFindData, PropFindItem, PropFindState,
    dead::DeadProperties,
};
use crate::{
    calendar::query::{CalendarDataRange, CalendarQueryHandler},
    common::ArchivedResource,
    request::DavRequest,
};
use calcard::common::timezone::Tz;
use dav_proto::{
    responses::Constant,
    schema::{
        property::{CalDavProperty, DavProperty, DavValue, Privilege, WebDavProperty},
        response::{BaseCondition, ResponseWriter},
    },
};
use hyper::StatusCode;
use std::borrow::Cow;
use store::write::metadata::MetadataBuf;
use types::collection::Collection;

struct ItemView<'x> {
    request: &'x DavRequest<'x>,
    ctx: &'x PropFindContext<'x>,
    item: &'x PropFindItem,
    archive: &'x ArchivedResource<'x>,
    container: Option<&'x MetadataBuf>,
    collection: Collection,
    personal_id: u32,
    is_private_view: bool,
}

enum Answer<'x> {
    Value(DavValue),
    Constant(Constant),
    Text(Cow<'x, str>),
    Written,
    Unknown,
    Unset,
    Forbidden,
    TooManyInstances,
}

impl DavRequest<'_> {
    pub(super) async fn add_propfind_item<'x>(
        &self,
        ctx: &PropFindContext<'x>,
        state: &mut PropFindState<'x>,
        item: PropFindItem,
        archive: &ArchivedResource<'_>,
        container: Option<&MetadataBuf>,
        mut calendar_filter: Option<CalendarQueryHandler>,
    ) -> crate::Result<bool> {
        let view = ItemView::new(self, ctx, &item, archive, container);
        let PropFindState {
            data,
            response,
            missing,
            ical_instances_limit,
        } = state;
        let mut writer = response.start_response(&item.name);
        missing.clear();

        for property in ctx.properties {
            let answer = if item.is_discover_only {
                view.discover_only_property(property)
            } else if let Some(answer) = view.property(
                property,
                ical_instances_limit,
                &mut calendar_filter,
                &mut writer,
            ) {
                answer
            } else {
                view.loaded_property(
                    property,
                    data,
                    ical_instances_limit,
                    &mut calendar_filter,
                    &mut writer,
                )
                .await?
            };
            match answer {
                Answer::Value(value) => writer.value(property, &value),
                Answer::Constant(value) => writer.constant(property, value),
                Answer::Text(text) => writer.text(property, &text),
                Answer::Written => {}
                Answer::Unknown if ctx.skip_not_found => {}
                Answer::Unknown | Answer::Unset => missing.not_found.push(property),
                Answer::Forbidden => missing.forbidden.push(property),
                Answer::TooManyInstances if ctx.query.sync_type.is_none() => {
                    writer.cancel();
                    return Ok(false);
                }
                Answer::TooManyInstances => missing.too_large.push(property),
            }
        }

        if ctx.is_allprop
            && !item.is_discover_only
            && let Some(container) = view.container
        {
            for field in container.dead_property_values(view.collection) {
                writer.value(&field.property, &field.value);
            }
        }

        if !ctx.query.is_minimal() {
            missing.not_found.write(&mut writer);
        }
        if !missing.forbidden.is_empty() {
            writer.names(missing.forbidden.iter().copied(), StatusCode::FORBIDDEN);
        }
        if !missing.too_large.is_empty() {
            writer.names_with_error(
                missing.too_large.iter().copied(),
                StatusCode::INSUFFICIENT_STORAGE,
                BaseCondition::NumberOfMatchesWithinLimit,
            );
        }
        writer.finish();

        Ok(true)
    }
}

impl MissingProperties<'_> {
    fn clear(&mut self) {
        self.not_found.start_item();
        self.forbidden.clear();
        self.too_large.clear();
    }
}

impl<'x> ItemView<'x> {
    fn new(
        request: &'x DavRequest<'x>,
        ctx: &'x PropFindContext<'x>,
        item: &'x PropFindItem,
        archive: &'x ArchivedResource<'x>,
        container: Option<&'x MetadataBuf>,
    ) -> Self {
        let event_privacy = match archive {
            ArchivedResource::CalendarEvent(event, _) => Some(event.inner.privacy()),
            ArchivedResource::Cached(item) => item.event_privacy(),
            _ => None,
        };
        let is_private_view = event_privacy.is_some_and(|privacy| {
            !privacy.is_public() && !request.access_token.is_member(item.account_id)
        });

        ItemView {
            request,
            ctx,
            item,
            archive,
            container: container.filter(|_| !is_private_view),
            collection: ctx.collections.of(item),
            personal_id: request
                .access_token
                .personal_id(item.account_id, ctx.collections.container),
            is_private_view,
        }
    }

    fn discover_only_property(&self, property: &DavProperty) -> Answer<'x> {
        match property {
            DavProperty::WebDav(WebDavProperty::ResourceType) => self.resource_type(),
            DavProperty::WebDav(WebDavProperty::DisplayName) => self.display_name(),
            DavProperty::WebDav(WebDavProperty::CurrentUserPrivilegeSet) => {
                Answer::value(Vec::<Privilege>::new())
            }
            _ => Answer::Unknown,
        }
    }

    fn property(
        &self,
        property: &DavProperty,
        instances_limit: &mut usize,
        calendar_filter: &mut Option<CalendarQueryHandler>,
        writer: &mut ResponseWriter<'_>,
    ) -> Option<Answer<'x>> {
        match property {
            DavProperty::WebDav(property) => self.webdav_property(property),
            DavProperty::CardDav(card_property) => {
                Some(self.carddav_property(property, card_property, writer))
            }
            DavProperty::CalDav(cal_property) => match (cal_property, self.archive) {
                (
                    CalDavProperty::CalendarData(calendar_data),
                    ArchivedResource::CalendarEvent(_, Some(_)),
                ) if calendar_filter.is_none()
                    && self.item.parent_id.is_some()
                    && calendar_data.calendar_data_range().is_some() =>
                {
                    None
                }
                (
                    CalDavProperty::CalendarData(calendar_data),
                    ArchivedResource::CalendarEvent(event, Some(content)),
                ) => {
                    self.prepare_event_filter(
                        calendar_data,
                        event.inner,
                        content,
                        Tz::UTC,
                        calendar_filter,
                    );
                    Some(self.write_event(
                        property,
                        calendar_data,
                        content,
                        instances_limit,
                        calendar_filter,
                        writer,
                    ))
                }
                (
                    CalDavProperty::ScheduleDefaultCalendarURL
                    | CalDavProperty::CalendarAvailability(_),
                    ArchivedResource::CalendarEventNotificationCollection(true),
                ) => None,
                _ => Some(self.caldav_property(property, cal_property, writer)),
            },
            DavProperty::Dead(name) => Some(Answer::or_unknown(
                self.container
                    .and_then(|container| container.view().dav_property(name))
                    .map(|value| value.to_encoded()),
            )),
            DavProperty::Principal(_) => Some(Answer::Unknown),
        }
    }

    async fn loaded_property(
        &self,
        property: &DavProperty,
        data: &mut PropFindData,
        instances_limit: &mut usize,
        calendar_filter: &mut Option<CalendarQueryHandler>,
        writer: &mut ResponseWriter<'_>,
    ) -> crate::Result<Answer<'x>> {
        match (property, self.archive) {
            (DavProperty::WebDav(property), _) => {
                self.webdav_account_property(property, data).await
            }
            (
                DavProperty::CalDav(CalDavProperty::CalendarData(calendar_data)),
                ArchivedResource::CalendarEvent(event, Some(content)),
            ) => {
                let default_tz = self.default_tz(data).await?;
                self.prepare_event_filter(
                    calendar_data,
                    event.inner,
                    content,
                    default_tz,
                    calendar_filter,
                );
                Ok(self.write_event(
                    property,
                    calendar_data,
                    content,
                    instances_limit,
                    calendar_filter,
                    writer,
                ))
            }
            (DavProperty::CalDav(CalDavProperty::ScheduleDefaultCalendarURL), _) => {
                self.default_calendar().await
            }
            (DavProperty::CalDav(CalDavProperty::CalendarAvailability(namespace)), _) => {
                self.availability(*namespace).await
            }
            _ => Ok(Answer::Unknown),
        }
    }
}

impl<'x> Answer<'x> {
    const EMPTY: Self = Answer::Value(DavValue::Null);

    fn value(value: impl Into<DavValue>) -> Self {
        Answer::Value(value.into())
    }

    fn or_unknown(value: Option<impl Into<DavValue>>) -> Self {
        value.map_or(Answer::Unknown, Answer::value)
    }

    fn or_unset(value: Option<impl Into<DavValue>>) -> Self {
        value.map_or(Answer::Unset, Answer::value)
    }

    fn text_or_unset(text: Option<&'x str>) -> Self {
        text.map_or(Answer::Unset, |text| Answer::Text(Cow::Borrowed(text)))
    }
}
