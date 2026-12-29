/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    MissingProperties, PropFindContext, PropFindItem, PropFindState, QueryCollections,
    data::PropFindData,
    dead::{DeadDemand, DeadProperties},
    load::{ArchiveLoader, PROPFIND_BATCH_SIZE},
    scope::Selection,
};
use crate::{
    calendar::{CALENDAR_CONTAINER_PROPS, CALENDAR_ITEM_PROPS, query::CalendarQueryHandler},
    card::{CARD_CONTAINER_PROPS, CARD_ITEM_PROPS, filter::CardFilterMatch},
    common::{
        ArchivedResource, CachedItem, DavCollection, DavQuery, DavQueryFilter, DavQueryResource,
    },
    file::{FILE_CONTAINER_PROPS, FILE_ITEM_PROPS},
    request::DavRequest,
};
use calcard::common::timezone::Tz;
use dav_proto::schema::{
    property::{DavProperty, DavValue},
    request::PropFind,
    response::{BaseCondition, MultiStatus, Response},
};
use groupware::{
    DavCalendarResource,
    calendar::{
        SCHEDULE_INBOX_ID,
        event::view::{EventAudience, SharedEvent, ViewRules},
    },
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use std::borrow::Cow;
use store::write::metadata::MetadataBuf;
use trc::AddContext;
use types::collection::Collection;

enum FilterMatch {
    Excluded,
    Included(Option<CalendarQueryHandler>),
}

#[derive(Clone, Copy)]
struct PropertyNames {
    container: &'static [DavProperty],
    items: &'static [DavProperty],
}

impl DavRequest<'_> {
    pub(crate) async fn handle_dav_query(
        &self,
        query: DavQuery<'_>,
    ) -> crate::Result<HttpResponse> {
        let DavQuery {
            resource,
            options: query,
        } = query;
        let collections = QueryCollections::new(resource.collection());
        let limit = std::cmp::min(
            query.limit.unwrap_or(u32::MAX) as usize,
            self.server.core.groupware.max_results,
        )
        .max(1);
        let is_propfind = matches!(resource, DavQueryResource::Uri(_));
        let mut data = PropFindData::new();
        let mut response = MultiStatus::default();
        response.set_namespace(collections.container.namespace());

        let is_allprop = matches!(query.propfind, PropFind::AllProp(_));
        let mut property_names = None;
        let properties = match &query.propfind {
            PropFind::PropName => {
                let names = PropertyNames::new(collections.container);
                for property in names.container.iter().chain(names.items) {
                    response.set_namespace(property.namespace());
                }
                property_names = Some(names);
                Cow::Borrowed([].as_slice())
            }
            PropFind::AllProp(items) => {
                let mut result = Vec::with_capacity(items.len() + DavProperty::ALL_PROPS.len());
                result.extend(DavProperty::ALL_PROPS);
                result.extend(items.iter().filter(|field| !field.is_all_prop()).cloned());
                Cow::Owned(result)
            }
            PropFind::Prop(items) => Cow::Borrowed(items.as_slice()),
        };
        for property in properties.iter() {
            response.set_namespace(property.namespace());
        }

        let (selection, filter) = match resource {
            DavQueryResource::Uri(resource) => (
                self.select_resource(
                    collections,
                    &query,
                    resource,
                    limit,
                    &mut data,
                    &mut response,
                )
                .await?,
                None,
            ),
            DavQueryResource::Multiget { hrefs, .. } => (
                self.select_multiget(collections, &hrefs, &mut data, &mut response)
                    .await?
                    .into(),
                None,
            ),
            DavQueryResource::Query { filter, items, .. } => (items.into(), Some(filter)),
        };
        let Selection {
            items: mut paths,
            is_sync_limited,
        } = selection;

        if let Some(names) = property_names.filter(|_| filter.is_none()) {
            self.add_property_names(names, collections, paths, &mut response)
                .await?;
            return Ok(
                HttpResponse::new(StatusCode::MULTI_STATUS).with_xml_body(response.into_xml())
            );
        }

        let account_info = self
            .server
            .account(self.access_token.account_id())
            .await
            .caused_by(trc::location!())?;
        let ctx = PropFindContext {
            query: &query,
            properties: &properties,
            account_info: &account_info,
            collections,
            is_scheduling: collections.container == Collection::CalendarEventNotification,
            skip_not_found: query.expand || is_allprop,
            is_allprop,
        };
        let loader = ArchiveLoader::new(&ctx, filter.is_some());
        let dead_demand = DeadDemand::new(
            &properties,
            is_allprop,
            property_names.is_some(),
            collections.container,
        );
        let needs_event_view = loader.needs_event_view();

        let mut is_truncated = filter.is_none() && query.sync_type.is_none() && paths.len() > limit;
        if is_truncated {
            paths.truncate(limit);
        }
        if paths.len() > PROPFIND_BATCH_SIZE {
            paths.sort_unstable_by_key(PropFindItem::storage_order);
        }

        let mut remaining = if query.sync_type.is_none() {
            limit
        } else {
            usize::MAX
        };
        let mut state = PropFindState {
            data,
            response,
            missing: MissingProperties::default(),
            ical_instances_limit: self.server.core.groupware.max_ical_instances,
        };
        let mut instances_exceeded = false;
        let mut audience = EventAudience::new(self.server, self.access_token, ViewRules::CALDAV);
        let needs_alarms = matches!(
            &filter,
            Some(DavQueryFilter::Calendar(filter)) if filter.expansion.has_alarms
        );
        let mut paths = paths.into_iter();

        'outer: loop {
            let len = paths.len().min(PROPFIND_BATCH_SIZE);
            if len == 0 {
                break;
            }
            let batch = paths.as_slice().get(..len).unwrap_or_default();
            let archives = loader.load(self, batch).await.caused_by(trc::location!())?;
            let containers = dead_demand
                .load(self, batch, collections)
                .await
                .caused_by(trc::location!())?;

            for item in paths.by_ref().take(len) {
                let account_id = item.account_id;
                let collection = collections.of(&item);

                let cached_resources;
                let archive = if ctx.is_scheduling && item.is_container {
                    Some(ArchivedResource::CalendarEventNotificationCollection(
                        item.document_id == SCHEDULE_INBOX_ID,
                    ))
                } else if loader.is_cached(&item) {
                    cached_resources = state
                        .data
                        .resources(self, account_id, collections.sync, 0)
                        .await
                        .caused_by(trc::location!())?;
                    cached_resources
                        .item_by_id(item.document_id)
                        .and_then(|resource| CachedItem::new(collection, resource))
                        .map(ArchivedResource::Cached)
                } else {
                    archives
                        .resource(collection, &item)
                        .caused_by(trc::location!())?
                };
                let Some(mut archive) = archive else {
                    state
                        .response
                        .add_response(Response::new_status(item.name, StatusCode::NOT_FOUND));
                    continue;
                };
                if needs_event_view
                    && let ArchivedResource::CalendarEvent(event, Some(content)) = &mut archive
                {
                    let Some(view) = audience
                        .view(SharedEvent::of(account_id, event.inner, content.stored()))
                        .await
                        .caused_by(trc::location!())?
                    else {
                        if filter.is_none() {
                            state.response.add_response(Response::new_status(
                                item.name,
                                StatusCode::NOT_FOUND,
                            ));
                        }
                        continue;
                    };
                    if let Some(view) = view.into_adapted() {
                        content.attach_view(view, needs_alarms);
                    }
                }

                let calendar_filter = match &filter {
                    Some(filter) => match self
                        .filter_item(filter, &item, &archive, collections, &mut state.data)
                        .await
                        .caused_by(trc::location!())?
                    {
                        FilterMatch::Included(calendar_filter) => calendar_filter,
                        FilterMatch::Excluded => continue,
                    },
                    None => None,
                };

                if remaining == 0 {
                    is_truncated = true;
                    break 'outer;
                }
                remaining -= 1;

                let container = containers
                    .get(account_id, collection, item.document_id)
                    .filter(|_| !item.dead.is_hidden_from(self.access_token, account_id));
                if let Some(names) = property_names {
                    names.add_response(&mut state.response, &item, container, collection);
                } else if !self
                    .add_propfind_item(&ctx, &mut state, item, &archive, container, calendar_filter)
                    .await?
                {
                    instances_exceeded = true;
                    break 'outer;
                }
            }
        }

        let mut response = state.response;
        if is_truncated || instances_exceeded || is_sync_limited {
            response.add_response(
                Response::new_status(query.uri, StatusCode::INSUFFICIENT_STORAGE)
                    .with_error(BaseCondition::NumberOfMatchesWithinLimit)
                    .with_response_description(if instances_exceeded {
                        format!(
                            "The number of recurrence instances exceeds the limit of {}",
                            self.server.core.groupware.max_ical_instances
                        )
                    } else {
                        format!("The number of matches exceeds the limit of {limit}")
                    }),
            );
        }

        if !is_propfind || !response.is_empty() || !query.sync_type.is_none() {
            Ok(HttpResponse::new(StatusCode::MULTI_STATUS).with_xml_body(response.into_xml()))
        } else {
            Ok(HttpResponse::new(StatusCode::NOT_FOUND))
        }
    }

    async fn add_property_names(
        &self,
        names: PropertyNames,
        collections: QueryCollections,
        items: Vec<PropFindItem>,
        response: &mut MultiStatus,
    ) -> trc::Result<()> {
        let demand = DeadDemand::new(&[], false, true, collections.container);
        let mut items = items.into_iter();
        loop {
            let len = items.len().min(PROPFIND_BATCH_SIZE);
            if len == 0 {
                return Ok(());
            }
            let containers = demand
                .load(
                    self,
                    items.as_slice().get(..len).unwrap_or_default(),
                    collections,
                )
                .await
                .caused_by(trc::location!())?;
            for item in items.by_ref().take(len) {
                let collection = collections.of(&item);
                let container = containers.get(item.account_id, collection, item.document_id);
                names.add_response(response, &item, container, collection);
            }
        }
    }

    async fn filter_item(
        &self,
        filter: &DavQueryFilter,
        item: &PropFindItem,
        archive: &ArchivedResource<'_>,
        collections: QueryCollections,
        data: &mut PropFindData,
    ) -> trc::Result<FilterMatch> {
        let (is_match, calendar_filter) = match (filter, archive) {
            (
                DavQueryFilter::Addressbook(filter),
                ArchivedResource::ContactCard(_, Some(content)),
            ) => (filter.matches(&content.card), None),
            (
                DavQueryFilter::Calendar(filter),
                ArchivedResource::CalendarEvent(event, Some(content)),
            ) => {
                let default_tz = match (filter.timezone, item.parent_id) {
                    (Some(tz), _) => tz,
                    (None, Some(calendar_id)) => data
                        .resources(self, item.account_id, collections.sync, 0)
                        .await
                        .caused_by(trc::location!())?
                        .calendar_default_tz(calendar_id, item.account_id)
                        .unwrap_or(Tz::UTC),
                    (None, None) => Tz::UTC,
                };
                let handler = CalendarQueryHandler::for_content(
                    event.inner,
                    content,
                    filter.expansion,
                    default_tz,
                );
                (
                    filter
                        .filter
                        .as_ref()
                        .is_none_or(|filter| handler.matches_content(content, filter)),
                    Some(handler),
                )
            }
            (
                DavQueryFilter::Calendar(filter),
                ArchivedResource::CalendarEventNotification(_, Some(content)),
            ) => (
                filter
                    .matches_scheduling_message(
                        content,
                        filter.timezone.unwrap_or(Tz::UTC),
                        self.server.core.groupware.max_ical_instances,
                    )
                    .caused_by(trc::location!())?,
                None,
            ),
            _ => (false, None),
        };

        Ok(if is_match {
            FilterMatch::Included(calendar_filter)
        } else {
            FilterMatch::Excluded
        })
    }
}

impl PropertyNames {
    fn new(container: Collection) -> Self {
        let (container, items) = match container {
            Collection::Calendar | Collection::CalendarEventNotification => (
                CALENDAR_CONTAINER_PROPS.as_slice(),
                CALENDAR_ITEM_PROPS.as_slice(),
            ),
            Collection::AddressBook => {
                (CARD_CONTAINER_PROPS.as_slice(), CARD_ITEM_PROPS.as_slice())
            }
            _ => (FILE_CONTAINER_PROPS.as_slice(), FILE_ITEM_PROPS.as_slice()),
        };
        PropertyNames { container, items }
    }

    fn add_response(
        &self,
        response: &mut MultiStatus,
        item: &PropFindItem,
        container: Option<&MetadataBuf>,
        collection: Collection,
    ) {
        let props = if item.is_container {
            self.container
        } else {
            self.items
        };
        let mut writer = response.start_response(&item.name);
        for property in props {
            writer.value(property, &DavValue::Null);
        }
        if let Some(container) = container.filter(|_| !item.is_discover_only) {
            for field in container.dead_property_names(collection) {
                writer.value(&field.property, &field.value);
            }
        }
        writer.finish();
    }
}
