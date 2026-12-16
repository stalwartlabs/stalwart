/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod data;
mod dead;
mod get;
mod item;
mod load;

pub(crate) use data::{ExpandedPrincipals, PropFindAccountQuota, PropFindData, SyncTokenUrn};
pub(crate) use get::requested_href;

use super::{
    ArchivedResource, CacheFit, CachedItem, DavCollection, DavQuery, DavQueryFilter,
    DavQueryResource, assert_propfind_permission,
    uri::{DavUriResource, SyncCursor, UriResource},
};
use crate::{
    DavError, DavErrorCondition,
    calendar::{
        CALENDAR_CONTAINER_PROPS, CALENDAR_ITEM_PROPS, CalendarEventView,
        query::CalendarQueryHandler,
    },
    card::{CARD_CONTAINER_PROPS, CARD_ITEM_PROPS, filter::CardFilterMatch},
    file::{FILE_CONTAINER_PROPS, FILE_ITEM_PROPS},
    principal::{
        CurrentUserPrincipal,
        propfind::{PrincipalPropFind, build_home_set},
    },
};
use calcard::common::timezone::Tz;
use common::{
    DavResourcePath, Server,
    auth::{AccessToken, AccountCache},
};
use dav_proto::{
    Depth, RequestHeaders,
    schema::{
        property::{DavProperty, PrincipalProperty, ReportSet, ResourceType, WebDavProperty},
        request::{DavPropertyValue, PropFind},
        response::{BaseCondition, MultiStatus, PropStat, Response},
    },
};
use dead::{DeadDemand, DeadPresence, dead_property_names};
use get::{get, multiget};
use groupware::{
    DavCalendarResource, DavResourceName,
    calendar::{
        SCHEDULE_INBOX_ID, alerts::DefaultAlertsResolver, attendee_view::AttendeeViewResolver,
    },
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use item::PropFindItemBuilder;
use load::{ArchiveLoader, PROPFIND_BATCH_SIZE};
use registry::schema::{enums::Permission, prelude::ObjectType};
use std::borrow::Cow;
use store::{registry::RegistryQuery, roaring::RoaringBitmap, write::metadata::MetadataBuf};
use trc::AddContext;
use types::collection::{Collection, SyncCollection};

pub(crate) trait PropFindRequestHandler: Sync + Send {
    fn handle_propfind_request(
        &self,
        access_token: &AccessToken,
        headers: &RequestHeaders<'_>,
        request: PropFind,
    ) -> impl Future<Output = crate::Result<HttpResponse>> + Send;

    fn handle_dav_query(
        &self,
        access_token: &AccessToken,
        query: DavQuery<'_>,
    ) -> impl Future<Output = crate::Result<HttpResponse>> + Send;

    fn dav_quota(
        &self,
        account_id: u32,
    ) -> impl Future<Output = trc::Result<PropFindAccountQuota>> + Send;
}

#[derive(Debug)]
pub(crate) struct PropFindItem {
    pub name: String,
    pub account_id: u32,
    pub document_id: u32,
    pub parent_id: Option<u32>,
    pub is_container: bool,
    pub is_discover_only: bool,
    pub cache_fit: CacheFit,
    pub event_flags: u16,
    pub dead: DeadPresence,
}

pub(crate) struct PropFindState {
    pub data: PropFindData,
    pub response: MultiStatus,
    pub ical_instances_limit: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct PropFindContext<'x> {
    pub access_token: &'x AccessToken,
    pub query: &'x DavQuery<'x>,
    pub properties: &'x [DavProperty],
    pub account_info: &'x AccountCache,
    pub collection_container: Collection,
    pub collection_children: Collection,
    pub sync_collection: SyncCollection,
    pub is_scheduling: bool,
    pub skip_not_found: bool,
    pub is_allprop: bool,
}

impl PropFindRequestHandler for Server {
    async fn handle_propfind_request(
        &self,
        access_token: &AccessToken,
        headers: &RequestHeaders<'_>,
        request: PropFind,
    ) -> crate::Result<HttpResponse> {
        // Validate URI
        let resource = self.validate_uri(access_token, headers.uri).await?;

        // Reject Infinity depth for certain queries
        let return_children = match headers.depth {
            Depth::One | Depth::None => true,
            Depth::Zero => false,
            Depth::Infinity => match resource.collection {
                Collection::Principal => true,
                Collection::Calendar | Collection::AddressBook
                    if resource.account_id.is_some() && resource.resource.is_some() =>
                {
                    true
                }
                Collection::CalendarEventNotification if resource.account_id.is_some() => true,
                _ => {
                    return Err(DavErrorCondition::new(
                        StatusCode::FORBIDDEN,
                        BaseCondition::PropFindFiniteDepth,
                    )
                    .into());
                }
            },
        };

        // List shared resources
        if let Some(account_id) = resource.account_id {
            match resource.collection {
                Collection::FileNode
                | Collection::Calendar
                | Collection::AddressBook
                | Collection::CalendarEventNotification => {
                    assert_propfind_permission(access_token, resource.collection)?;

                    self.handle_dav_query(
                        access_token,
                        DavQuery::propfind(
                            UriResource::new_owned(
                                resource.collection,
                                account_id,
                                resource.resource,
                            ),
                            request,
                            headers,
                        ),
                    )
                    .await
                }
                Collection::Principal => {
                    if !access_token.is_member(account_id)
                        && !access_token.may_query_any_account()
                        && self
                            .try_account(account_id)
                            .await
                            .caused_by(trc::location!())?
                            .is_none_or(|account| !account.is_same_tenant(access_token))
                    {
                        return Err(DavError::Code(StatusCode::NOT_FOUND));
                    }

                    let mut response = MultiStatus::new(Vec::with_capacity(16));

                    if resource.resource.is_some() {
                        response.add_response(Response::new_status(
                            [headers.uri.to_string()],
                            StatusCode::NOT_FOUND,
                        ));
                    } else if access_token.has_account_access(account_id)
                        || (self.core.groupware.allow_directory_query
                            && access_token.has_permission(Permission::DavPrincipalList))
                        || access_token.has_permission(Permission::SysAccountQuery)
                    {
                        self.prepare_principal_propfind_response(
                            access_token,
                            Collection::Principal,
                            [account_id].into_iter(),
                            &request,
                            headers.ret,
                            &mut response,
                        )
                        .await?;
                    } else {
                        response.add_response(Response::new_status(
                            [headers.uri.to_string()],
                            StatusCode::FORBIDDEN,
                        ));
                    }

                    Ok(HttpResponse::new(StatusCode::MULTI_STATUS)
                        .with_xml_body(response.to_string()))
                }
                _ => unreachable!(),
            }
        } else {
            let mut response = MultiStatus::new(Vec::with_capacity(16));

            // Add container info
            if !headers.depth_no_root {
                add_base_collection_response(
                    self,
                    &request,
                    resource.collection,
                    access_token,
                    &mut response,
                )
                .await?;
            }

            if return_children {
                let ids = if !matches!(resource.collection, Collection::Principal) {
                    assert_propfind_permission(access_token, resource.collection)?;
                    RoaringBitmap::from_iter(
                        access_token.all_ids_by_collection(resource.collection),
                    )
                } else if (self.core.groupware.allow_directory_query
                    && access_token.has_permission(Permission::DavPrincipalList))
                    || access_token.has_permission(Permission::SysAccountQuery)
                {
                    // Return all principals
                    let query = RegistryQuery::new(ObjectType::Account);
                    // SPDX-SnippetBegin
                    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                    // SPDX-License-Identifier: LicenseRef-SEL
                    #[cfg(feature = "enterprise")]
                    let query = query.with_tenant(access_token.tenant_id());
                    // SPDX-SnippetEnd
                    self.registry()
                        .query::<RoaringBitmap>(query)
                        .await
                        .caused_by(trc::location!())?
                } else {
                    RoaringBitmap::from_iter(access_token.all_ids())
                };

                self.prepare_principal_propfind_response(
                    access_token,
                    resource.collection,
                    ids.into_iter(),
                    &request,
                    headers.ret,
                    &mut response,
                )
                .await?;
            }

            Ok(HttpResponse::new(StatusCode::MULTI_STATUS).with_xml_body(response.to_string()))
        }
    }

    async fn handle_dav_query(
        &self,
        access_token: &AccessToken,
        mut query: DavQuery<'_>,
    ) -> crate::Result<HttpResponse> {
        let mut response = MultiStatus::new(Vec::with_capacity(16));
        let mut data = PropFindData::new();
        let collection_container;
        let collection_children;
        let sync_collection;
        let mut query_filter = None;
        let limit = std::cmp::min(
            query.limit.unwrap_or(u32::MAX) as usize,
            self.core.groupware.max_results,
        )
        .max(1);
        let mut is_sync_limited = false;
        let mut is_propfind = false;

        let mut paths = match std::mem::take(&mut query.resource) {
            DavQueryResource::Uri(resource) => {
                collection_container = resource.collection;
                collection_children = collection_container.child_collection().unwrap();
                sync_collection = SyncCollection::from(collection_container);
                is_propfind = true;

                get(
                    self,
                    access_token,
                    collection_container,
                    collection_children,
                    sync_collection,
                    &query,
                    &mut data,
                    &mut response,
                    resource,
                    limit,
                    &mut is_sync_limited,
                )
                .await?
            }
            DavQueryResource::Multiget {
                hrefs,
                parent_collection,
            } => {
                collection_container = parent_collection;
                collection_children = collection_container.child_collection().unwrap();
                sync_collection = SyncCollection::from(collection_container);

                multiget(
                    self,
                    access_token,
                    collection_container,
                    collection_children,
                    sync_collection,
                    &mut data,
                    &mut response,
                    hrefs,
                )
                .await?
            }
            DavQueryResource::Query {
                filter,
                parent_collection,
                items,
            } => {
                query_filter = Some(filter);
                collection_container = parent_collection;
                collection_children = collection_container.child_collection().unwrap();
                sync_collection = SyncCollection::from(collection_container);

                items
            }
            DavQueryResource::None => unreachable!(),
        };
        response.set_namespace(collection_container.namespace());

        let mut skip_not_found = query.expand;
        let mut is_allprop = false;
        let (properties, property_names) = match &query.propfind {
            PropFind::PropName => {
                let (container_props, children_props) = match collection_container {
                    Collection::FileNode => {
                        (FILE_CONTAINER_PROPS.as_slice(), FILE_ITEM_PROPS.as_slice())
                    }
                    Collection::Calendar | Collection::CalendarEventNotification => (
                        CALENDAR_CONTAINER_PROPS.as_slice(),
                        CALENDAR_ITEM_PROPS.as_slice(),
                    ),
                    Collection::AddressBook => {
                        (CARD_CONTAINER_PROPS.as_slice(), CARD_ITEM_PROPS.as_slice())
                    }
                    _ => unreachable!(),
                };

                for property in container_props.iter().chain(children_props) {
                    response.set_namespace(property.namespace());
                }

                if query_filter.is_none() {
                    let demand = DeadDemand::new(&[], false, true, collection_container);
                    let mut paths = paths.into_iter();
                    loop {
                        let len = paths.len().min(PROPFIND_BATCH_SIZE);
                        if len == 0 {
                            break;
                        }
                        let containers = demand
                            .load(
                                self,
                                access_token,
                                paths.as_slice().get(..len).unwrap_or_default(),
                                |item| {
                                    collection_of(item, collection_container, collection_children)
                                },
                            )
                            .await
                            .caused_by(trc::location!())?;
                        for item in paths.by_ref().take(len) {
                            let collection =
                                collection_of(&item, collection_container, collection_children);
                            let container =
                                containers.get(item.account_id, collection, item.document_id);
                            response.add_response(item.into_property_names(
                                container_props,
                                children_props,
                                container,
                                collection,
                            ));
                        }
                    }

                    return Ok(HttpResponse::new(StatusCode::MULTI_STATUS)
                        .with_xml_body(response.to_string()));
                }

                (Vec::new(), Some((container_props, children_props)))
            }
            PropFind::AllProp(items) => {
                skip_not_found = true;
                is_allprop = true;
                let mut result = Vec::with_capacity(items.len() + DavProperty::ALL_PROPS.len());
                result.extend(DavProperty::ALL_PROPS);
                result.extend(items.iter().filter(|field| !field.is_all_prop()).cloned());
                (result, None)
            }
            PropFind::Prop(items) => (items.clone(), None),
        };

        for property in &properties {
            response.set_namespace(property.namespace());
        }

        let account_info = self
            .account(access_token.account_id())
            .await
            .caused_by(trc::location!())?;
        let ctx = PropFindContext {
            access_token,
            query: &query,
            properties: &properties,
            account_info: &account_info,
            collection_container,
            collection_children,
            sync_collection,
            is_scheduling: collection_container == Collection::CalendarEventNotification,
            skip_not_found,
            is_allprop,
        };
        let loader = ArchiveLoader::new(&ctx, query_filter.is_some());
        let dead_demand = DeadDemand::new(
            &properties,
            is_allprop,
            property_names.is_some(),
            collection_container,
        );
        let needs_event_view = loader.needs_event_view();

        let mut is_truncated =
            query_filter.is_none() && query.sync_type.is_none() && paths.len() > limit;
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
            ical_instances_limit: self.core.groupware.max_ical_instances,
        };
        let mut instances_exceeded = false;
        let mut default_alerts = DefaultAlertsResolver::default();
        let mut attendee_views = AttendeeViewResolver::default();
        let mut paths = paths.into_iter();

        'outer: loop {
            let len = paths.len().min(PROPFIND_BATCH_SIZE);
            if len == 0 {
                break;
            }
            let batch = paths.as_slice().get(..len).unwrap_or_default();
            let archives = loader
                .load(self, access_token, batch)
                .await
                .caused_by(trc::location!())?;
            let containers = dead_demand
                .load(self, access_token, batch, |item| loader.collection_of(item))
                .await
                .caused_by(trc::location!())?;

            for item in paths.by_ref().take(len) {
                let account_id = item.account_id;
                let collection = loader.collection_of(&item);

                // Unarchive resource
                let cached_resources;
                let archive = if ctx.is_scheduling && item.is_container {
                    Some(ArchivedResource::CalendarEventNotificationCollection(
                        item.document_id == SCHEDULE_INBOX_ID,
                    ))
                } else if loader.is_cached(&item) {
                    cached_resources = state
                        .data
                        .resources(self, access_token, account_id, sync_collection, 0)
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
                        .add_response(Response::new_status([item.name], StatusCode::NOT_FOUND));
                    continue;
                };
                if needs_event_view
                    && let ArchivedResource::CalendarEvent(event, Some(content)) = &mut archive
                    && let Some((view, merged_overrides)) = self
                        .calendar_event_view(
                            access_token,
                            account_id,
                            event.inner,
                            content.stored(),
                            &mut default_alerts,
                            &mut attendee_views,
                        )
                        .await?
                {
                    content.attach_view(view, merged_overrides);
                }

                // Filter
                let mut calendar_filter = None;
                if let Some(query_filter) = &query_filter {
                    match (query_filter, &archive) {
                        (
                            DavQueryFilter::Addressbook(filter),
                            ArchivedResource::ContactCard(_, Some(content)),
                        ) => {
                            if !filter.matches(&content.card) {
                                continue;
                            }
                        }
                        (
                            DavQueryFilter::Calendar(filter),
                            ArchivedResource::CalendarEvent(event, Some(content)),
                        ) => {
                            let default_tz = match (filter.timezone, item.parent_id) {
                                (Some(tz), _) => tz,
                                (None, Some(calendar_id)) => state
                                    .data
                                    .resources(self, access_token, account_id, sync_collection, 0)
                                    .await
                                    .caused_by(trc::location!())?
                                    .calendar_default_tz(calendar_id, account_id)
                                    .unwrap_or(Tz::UTC),
                                (None, None) => Tz::UTC,
                            };
                            let query_handler = CalendarQueryHandler::for_content(
                                event.inner,
                                content,
                                filter.expansion,
                                default_tz,
                            );
                            if filter.filter.as_ref().is_some_and(|filter| {
                                !query_handler.matches_content(content, filter)
                            }) {
                                continue;
                            }
                            calendar_filter = Some(query_handler);
                        }
                        (
                            DavQueryFilter::Calendar(filter),
                            ArchivedResource::CalendarEventNotification(_, Some(content)),
                        ) => {
                            if !filter
                                .matches_scheduling_message(
                                    content,
                                    filter.timezone.unwrap_or(Tz::UTC),
                                    self.core.groupware.max_ical_instances,
                                )
                                .caused_by(trc::location!())?
                            {
                                continue;
                            }
                        }
                        _ => continue,
                    }
                }

                if remaining == 0 {
                    is_truncated = true;
                    break 'outer;
                }
                remaining -= 1;

                let container = containers
                    .get(account_id, collection, item.document_id)
                    .filter(|_| !item.dead.is_hidden_from(access_token, account_id));
                if let Some((container_props, children_props)) = property_names {
                    state.response.add_response(item.into_property_names(
                        container_props,
                        children_props,
                        container,
                        collection,
                    ));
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
                Response::new_status([query.uri], StatusCode::INSUFFICIENT_STORAGE)
                    .with_error(BaseCondition::NumberOfMatchesWithinLimit)
                    .with_response_description(if instances_exceeded {
                        format!(
                            "The number of recurrence instances exceeds the limit of {}",
                            self.core.groupware.max_ical_instances
                        )
                    } else {
                        format!("The number of matches exceeds the limit of {limit}")
                    }),
            );
        }

        if !is_propfind || !response.response.0.is_empty() || !query.sync_type.is_none() {
            Ok(HttpResponse::new(StatusCode::MULTI_STATUS).with_xml_body(response.to_string()))
        } else {
            Ok(HttpResponse::new(StatusCode::NOT_FOUND))
        }
    }

    async fn dav_quota(&self, account_id: u32) -> trc::Result<PropFindAccountQuota> {
        let account = self.account(account_id).await.caused_by(trc::location!())?;
        let used = self
            .get_used_quota_account(account_id)
            .await
            .caused_by(trc::location!())?
            .max(0) as u64;
        #[cfg_attr(not(feature = "enterprise"), allow(unused_mut))]
        let mut available =
            (account.quota_disk > 0).then(|| account.quota_disk.saturating_sub(used));

        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if let Some(tenant_id) = account.id_tenant {
            let tenant = self.tenant(tenant_id).await.caused_by(trc::location!())?;

            if tenant.quota_disk > 0 {
                let tenant_used = self
                    .get_used_quota_tenant(tenant_id)
                    .await
                    .caused_by(trc::location!())?
                    .max(0) as u64;
                let tenant_available = tenant.quota_disk.saturating_sub(tenant_used);

                available = Some(available.map_or(tenant_available, |available| {
                    available.min(tenant_available)
                }));
            }
        }
        // SPDX-SnippetEnd

        Ok(PropFindAccountQuota { used, available })
    }
}

impl PropFindItem {
    pub fn new(name: String, account_id: u32, resource: DavResourcePath<'_>) -> Self {
        Self {
            name,
            account_id,
            document_id: resource.document_id(),
            parent_id: resource.parent_id(),
            is_container: resource.is_container(),
            is_discover_only: false,
            cache_fit: CachedItem::fit(&resource.resource),
            event_flags: resource.resource.event_flags().unwrap_or_default(),
            dead: DeadPresence::from_resource(&resource),
        }
    }

    pub fn with_discover_only(mut self, is_discover_only: bool) -> Self {
        self.is_discover_only = is_discover_only;
        self
    }

    fn storage_order(&self) -> (u32, bool, u32) {
        (self.account_id, !self.is_container, self.document_id)
    }

    pub(super) fn sync_cursor(&self) -> SyncCursor {
        SyncCursor::new(
            self.account_id,
            self.is_container,
            self.document_id,
            self.parent_id,
        )
    }

    fn into_property_names(
        self,
        container_props: &[DavProperty],
        children_props: &[DavProperty],
        container: Option<&MetadataBuf>,
        collection: Collection,
    ) -> Response {
        let props = if self.is_container {
            container_props
        } else {
            children_props
        };
        let mut names = Vec::with_capacity(props.len());
        names.extend(props.iter().cloned().map(DavPropertyValue::empty));
        if let Some(container) = container.filter(|_| !self.is_discover_only) {
            names.extend(dead_property_names(container, collection));
        }

        Response::new_propstat(self.name, vec![PropStat::new_list(names)])
    }
}

fn collection_of(
    item: &PropFindItem,
    collection_container: Collection,
    collection_children: Collection,
) -> Collection {
    if item.is_container {
        collection_container
    } else {
        collection_children
    }
}

async fn add_base_collection_response(
    server: &Server,
    request: &PropFind,
    collection: Collection,
    access_token: &AccessToken,
    response: &mut MultiStatus,
) -> trc::Result<()> {
    let properties = match request {
        PropFind::PropName => {
            response.add_response(Response::new_propstat(
                DavResourceName::from(collection).collection_path(),
                vec![PropStat::new_list(vec![
                    DavPropertyValue::empty(DavProperty::WebDav(WebDavProperty::ResourceType)),
                    DavPropertyValue::empty(DavProperty::WebDav(
                        WebDavProperty::CurrentUserPrincipal,
                    )),
                    DavPropertyValue::empty(DavProperty::WebDav(
                        WebDavProperty::SupportedReportSet,
                    )),
                ])],
            ));
            return Ok(());
        }
        PropFind::AllProp(include) => {
            let mut props = Vec::with_capacity(include.len() + 2);
            props.extend([
                DavProperty::WebDav(WebDavProperty::ResourceType),
                DavProperty::WebDav(WebDavProperty::SupportedReportSet),
            ]);
            for prop in include {
                if !props.contains(prop) {
                    props.push(prop.clone());
                }
            }
            Cow::Owned(props)
        }
        PropFind::Prop(items) => Cow::Borrowed(items.as_slice()),
    };

    let mut fields = Vec::with_capacity(properties.len());
    let mut fields_not_found = Vec::new();
    let account_info = server
        .account(access_token.account_id())
        .await
        .caused_by(trc::location!())?;

    for prop in properties.iter() {
        response.set_namespace(prop.namespace());
        match prop {
            DavProperty::WebDav(WebDavProperty::ResourceType) => {
                fields.push(DavPropertyValue::new(
                    prop.clone(),
                    vec![ResourceType::Collection],
                ));
            }
            DavProperty::WebDav(WebDavProperty::CurrentUserPrincipal) => {
                fields.push(DavPropertyValue::new(
                    prop.clone(),
                    vec![account_info.current_user_principal()],
                ));
            }
            DavProperty::Principal(PrincipalProperty::CalendarHomeSet) => {
                let hrefs = build_home_set(
                    server,
                    access_token,
                    account_info.name(),
                    access_token.account_id(),
                    true,
                )
                .await
                .caused_by(trc::location!())?;

                fields.push(DavPropertyValue::new(prop.clone(), hrefs));
            }
            DavProperty::Principal(PrincipalProperty::AddressbookHomeSet) => {
                let hrefs = build_home_set(
                    server,
                    access_token,
                    account_info.name(),
                    access_token.account_id(),
                    false,
                )
                .await
                .caused_by(trc::location!())?;

                fields.push(DavPropertyValue::new(prop.clone(), hrefs));
            }
            DavProperty::WebDav(WebDavProperty::SupportedReportSet) => {
                let reports = match collection {
                    Collection::Principal => ReportSet::principal(),
                    Collection::Calendar | Collection::CalendarEvent => ReportSet::calendar(),
                    Collection::AddressBook | Collection::ContactCard => ReportSet::addressbook(),
                    _ => ReportSet::file(),
                };

                fields.push(DavPropertyValue::new(prop.clone(), reports));
                response.set_namespace(collection.namespace());
            }
            _ => {
                fields_not_found.push(DavPropertyValue::empty(prop.clone()));
            }
        }
    }

    let mut prop_stat = Vec::with_capacity(2);

    if !fields.is_empty() {
        prop_stat.push(PropStat::new_list(fields));
    }

    if !fields_not_found.is_empty() {
        prop_stat.push(PropStat::new_list(fields_not_found).with_status(StatusCode::NOT_FOUND));
    }

    response.add_response(Response::new_propstat(
        DavResourceName::from(collection).collection_path(),
        prop_stat,
    ));

    Ok(())
}
