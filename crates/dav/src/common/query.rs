/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::propfind::PropFindItem;
use super::uri::{OwnedUri, SyncToken, Urn};
use crate::calendar::filter::FilterTimeRanges;
use calcard::{common::timezone::Tz, vcard::VCardVersion};
use dav_proto::{
    Depth, RequestHeaders, Return,
    schema::{
        property::DavProperty,
        request::{
            AddressbookQuery, CardFilter, CompFilter, ExpandProperty, Hrefs, MultiGet, PropFind,
            SyncCollection,
        },
    },
};
use types::collection::Collection;

#[derive(Debug)]
pub(crate) struct DavQuery<'x> {
    pub resource: DavQueryResource<'x>,
    pub options: QueryOptions<'x>,
}

#[derive(Debug)]
pub(crate) struct QueryOptions<'x> {
    pub uri: &'x str,
    pub propfind: PropFind,
    pub sync_type: SyncType,
    pub depth: usize,
    pub limit: Option<u32>,
    pub vcard_version: Option<VCardVersion>,
    pub ret: Return,
    pub depth_no_root: bool,
    pub expand: bool,
}

#[derive(Default, Debug)]
pub(crate) enum SyncType {
    #[default]
    None,
    Initial,
    Token(SyncToken),
}

#[derive(Debug)]
pub(crate) enum DavQueryResource<'x> {
    Uri(OwnedUri<'x>),
    Multiget {
        parent_collection: Collection,
        hrefs: Hrefs,
    },
    Query {
        filter: DavQueryFilter,
        parent_collection: Collection,
        items: Vec<PropFindItem>,
    },
}

#[derive(Debug)]
pub(crate) enum DavQueryFilter {
    Addressbook(CardFilter),
    Calendar(CalendarQueryFilter),
}

#[derive(Debug)]
pub(crate) struct CalendarQueryFilter {
    pub filter: Option<CompFilter>,
    pub expansion: FilterTimeRanges,
    pub timezone: Option<Tz>,
}

impl<'x> DavQuery<'x> {
    pub fn propfind(
        resource: OwnedUri<'x>,
        propfind: PropFind,
        headers: &RequestHeaders<'x>,
    ) -> Self {
        DavQuery {
            resource: DavQueryResource::Uri(resource),
            options: QueryOptions {
                depth: usize::from(!matches!(headers.depth, Depth::Zero)),
                ..QueryOptions::new(propfind, headers)
            },
        }
    }

    pub fn multiget(
        multiget: MultiGet,
        collection: Collection,
        headers: &RequestHeaders<'x>,
    ) -> Self {
        DavQuery {
            resource: DavQueryResource::Multiget {
                hrefs: multiget.hrefs,
                parent_collection: collection,
            },
            options: QueryOptions::new(multiget.properties, headers),
        }
    }

    pub fn addressbook_query(
        query: AddressbookQuery,
        items: Vec<PropFindItem>,
        headers: &RequestHeaders<'x>,
    ) -> Self {
        DavQuery {
            resource: DavQueryResource::Query {
                filter: DavQueryFilter::Addressbook(query.filter),
                parent_collection: Collection::AddressBook,
                items,
            },
            options: QueryOptions {
                limit: query.limit,
                ..QueryOptions::new(query.properties, headers)
            },
        }
    }

    pub fn calendar_query(
        propfind: PropFind,
        filter: CalendarQueryFilter,
        parent_collection: Collection,
        items: Vec<PropFindItem>,
        headers: &RequestHeaders<'x>,
    ) -> Self {
        DavQuery {
            resource: DavQueryResource::Query {
                filter: DavQueryFilter::Calendar(filter),
                parent_collection,
                items,
            },
            options: QueryOptions::new(propfind, headers),
        }
    }

    pub fn changes(
        resource: OwnedUri<'x>,
        changes: SyncCollection,
        headers: &RequestHeaders<'x>,
    ) -> Self {
        DavQuery {
            resource: DavQueryResource::Uri(resource),
            options: QueryOptions {
                sync_type: changes
                    .sync_token
                    .as_deref()
                    .and_then(Urn::parse)
                    .and_then(|urn| urn.try_unwrap_sync())
                    .map(SyncType::Token)
                    .unwrap_or(SyncType::Initial),
                depth: match changes.depth {
                    Depth::One => 1,
                    Depth::Infinity => usize::MAX,
                    _ => 0,
                },
                limit: changes.limit,
                ..QueryOptions::new(changes.properties, headers)
            },
        }
    }

    pub fn expand(
        resource: OwnedUri<'x>,
        expand: ExpandProperty,
        headers: &RequestHeaders<'x>,
    ) -> Self {
        let mut props = Vec::with_capacity(expand.properties.len());
        for item in expand.properties {
            if !matches!(item.property, DavProperty::Dead(_)) && !props.contains(&item.property) {
                props.push(item.property);
            }
        }
        let mut query = DavQuery::propfind(resource, PropFind::Prop(props), headers);
        query.options.expand = true;
        query
    }
}

impl<'x> QueryOptions<'x> {
    pub fn new(propfind: PropFind, headers: &RequestHeaders<'x>) -> Self {
        QueryOptions {
            uri: headers.raw_uri,
            propfind,
            sync_type: SyncType::None,
            depth: 0,
            limit: None,
            vcard_version: headers.vcard_version,
            ret: headers.ret,
            depth_no_root: headers.depth_no_root,
            expand: false,
        }
    }

    pub fn is_minimal(&self) -> bool {
        self.ret == Return::Minimal
    }
}

impl DavQueryResource<'_> {
    pub fn collection(&self) -> Collection {
        match self {
            DavQueryResource::Uri(resource) => resource.collection,
            DavQueryResource::Multiget {
                parent_collection, ..
            }
            | DavQueryResource::Query {
                parent_collection, ..
            } => *parent_collection,
        }
    }
}

impl SyncType {
    pub fn is_none(&self) -> bool {
        matches!(self, SyncType::None)
    }

    pub fn is_none_or_initial(&self) -> bool {
        matches!(self, SyncType::None | SyncType::Initial)
    }
}
