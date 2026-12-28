/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{PropFindItem, QueryCollections};
use crate::{
    common::dead::{ContainerRequest, DeadContainers},
    request::DavRequest,
};
use common::{DavResourcePath, auth::AccessToken, storage::dav::DISPLAY_NAME_PROPERTY};
use dav_proto::schema::{
    property::{DavProperty, WebDavProperty},
    request::DavPropertyValue,
};
use groupware::calendar::privacy::CachedEventPrivacy;
use store::write::metadata::MetadataBuf;
use types::{
    collection::Collection,
    metadata::{DavValueView, MetadataKinds, XmlName},
};

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/dav/src/common/propfind/dead/tests.rs"]
mod tests;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct DeadPresence {
    properties: bool,
    display_name: bool,
    is_private: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct DeadDemand {
    pub properties: bool,
    pub display_name: bool,
}

pub(crate) trait DeadProperties {
    fn dead_properties(
        &self,
        collection: Collection,
    ) -> impl Iterator<Item = (XmlName<'_>, DavValueView<'_>)>;

    fn dead_property_values(
        &self,
        collection: Collection,
    ) -> impl Iterator<Item = DavPropertyValue>;

    fn dead_property_names(&self, collection: Collection)
    -> impl Iterator<Item = DavPropertyValue>;
}

impl DeadPresence {
    pub fn from_resource(resource: &DavResourcePath<'_>) -> Self {
        let resource = resource.resource;
        match resource.file_flags() {
            Some(flags) => {
                let presence = flags.presence();
                DeadPresence {
                    properties: presence.has_dead_properties(),
                    display_name: presence.has_dav_display_name(),
                    is_private: false,
                }
            }
            None => DeadPresence {
                properties: resource.metadata_kinds().intersects(MetadataKinds::DAV),
                display_name: false,
                is_private: resource
                    .event_privacy()
                    .is_some_and(|privacy| !privacy.is_public()),
            },
        }
    }

    pub fn is_hidden_from(&self, access_token: &AccessToken, account_id: u32) -> bool {
        self.is_private && !access_token.is_member(account_id)
    }
}

impl DeadDemand {
    pub fn new(
        properties: &[DavProperty],
        is_allprop: bool,
        is_propname: bool,
        collection: Collection,
    ) -> Self {
        let is_file = collection == Collection::FileNode;
        DeadDemand {
            properties: is_allprop
                || is_propname
                || properties
                    .iter()
                    .any(|property| matches!(property, DavProperty::Dead(_))),
            display_name: is_file
                && (is_allprop
                    || properties.iter().any(|property| {
                        matches!(property, DavProperty::WebDav(WebDavProperty::DisplayName))
                    })),
        }
    }

    pub fn is_empty(&self) -> bool {
        !self.properties && !self.display_name
    }

    fn wants(&self, item: &PropFindItem) -> bool {
        (self.properties && item.dead.properties && !item.is_discover_only)
            || (self.display_name && item.dead.display_name)
    }

    pub async fn load(
        &self,
        request: &DavRequest<'_>,
        items: &[PropFindItem],
        collections: QueryCollections,
    ) -> trc::Result<DeadContainers> {
        if self.is_empty() {
            return Ok(DeadContainers::default());
        }
        let mut wanted = ContainerRequest::default();
        for item in items {
            if self.wants(item)
                && !item
                    .dead
                    .is_hidden_from(request.access_token, item.account_id)
            {
                wanted.insert(item.account_id, collections.of(item), item.document_id);
            }
        }
        if wanted.is_empty() {
            Ok(DeadContainers::default())
        } else {
            wanted.load(request.server).await
        }
    }
}

impl DeadProperties for MetadataBuf {
    fn dead_properties(
        &self,
        collection: Collection,
    ) -> impl Iterator<Item = (XmlName<'_>, DavValueView<'_>)> {
        let skip_display_name = collection == Collection::FileNode;
        self.view()
            .dav()
            .filter(move |(name, _)| !(skip_display_name && *name == DISPLAY_NAME_PROPERTY))
    }

    fn dead_property_values(
        &self,
        collection: Collection,
    ) -> impl Iterator<Item = DavPropertyValue> {
        self.dead_properties(collection).map(|(name, value)| {
            DavPropertyValue::new(DavProperty::Dead(name.into_owned()), value.to_encoded())
        })
    }

    fn dead_property_names(
        &self,
        collection: Collection,
    ) -> impl Iterator<Item = DavPropertyValue> {
        self.dead_properties(collection)
            .map(|(name, _)| DavPropertyValue::empty(DavProperty::Dead(name.into_owned())))
    }
}
