/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::project::NodeProjector;
use crate::{
    api::{
        acl::JmapRights,
        metadata::{MetadataDocuments, MetadataType, ObjectMetadata},
    },
    changes::state::JmapCacheState,
};
use common::{
    GroupwareResources, Server,
    auth::AccessToken,
    storage::batch::{DocumentBatch, Lookup, MAX_BATCH_BYTES, MAX_BATCH_DOCUMENTS},
};
use groupware::{cache::GroupwareCache, file::FileNode};
use jmap_proto::{
    method::get::{GetRequest, GetResponse, all_ids},
    object::file_node::{self, FileNodeProperty, FileNodeValue},
    request::capability::CapabilityIds,
    types::date::UTCDate,
};
use jmap_tools::Value;
use store::roaring::RoaringBitmap;
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
    field::Field,
    id::Id,
};
use utils::map::bitmap::Bitmap;

pub trait FileNodeGet: Sync + Send {
    fn file_node_get(
        &self,
        request: GetRequest<file_node::FileNode>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<GetResponse<file_node::FileNode>>> + Send;
}

impl FileNodeGet for Server {
    async fn file_node_get(
        &self,
        mut request: GetRequest<file_node::FileNode>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<GetResponse<file_node::FileNode>> {
        let (ids, not_found_ids) = request.unwrap_ids(self.core.jmap.get_max_objects)?;
        let (mut properties, selection) = request.select_properties(
            &[
                FileNodeProperty::Id,
                FileNodeProperty::ParentId,
                FileNodeProperty::Type,
                FileNodeProperty::BlobId,
                FileNodeProperty::Target,
                FileNodeProperty::Size,
                FileNodeProperty::Name,
                FileNodeProperty::MediaType,
                FileNodeProperty::Created,
                FileNodeProperty::Modified,
                FileNodeProperty::Accessed,
                FileNodeProperty::Changed,
                FileNodeProperty::Executable,
                FileNodeProperty::IsSubscribed,
                FileNodeProperty::MyRights,
                FileNodeProperty::ShareWith,
                FileNodeProperty::Role,
            ],
            using,
        )?;
        if !properties.contains(&FileNodeProperty::Type) {
            properties.push(FileNodeProperty::Type);
        }
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::FileNode);
        let metadata_get = metadata.get(selection);
        let metadata_slots = metadata_get.as_ref().map_or(0, |get| {
            usize::from(get.wants_shared()) + usize::from(get.wants_private())
        });
        let account_id = request.account_id.document_id();
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let cache = self
            .fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::FileNode,
            )
            .await?;
        let is_owner = access_token.is_member(account_id);
        let access = (!is_owner).then(|| cache.file_access(access_token));
        let is_visible = |document_id: u32| {
            access
                .as_ref()
                .is_none_or(|access| access.discoverable.contains(document_id))
        };

        let mut ids = match ids {
            Some(ids) => ids,
            None => match &access {
                Some(access) => all_ids(
                    access.discoverable.iter().map(Id::from),
                    self.core.jmap.get_max_objects,
                )?,
                None => all_ids(
                    cache
                        .resources
                        .iter()
                        .map(|resource| Id::from(resource.document_id())),
                    self.core.jmap.get_max_objects,
                )?,
            },
        };

        if request.arguments.fetch_parents.unwrap_or(false) {
            cache.append_parents(&mut ids, is_visible);
        }

        let projector = NodeProjector::new(
            account_id,
            access_token.personal_id(account_id, Collection::FileNode),
            properties,
            metadata_slots,
            access.as_ref(),
        );
        let is_readable = |document_id: u32| {
            access
                .as_ref()
                .is_none_or(|access| access.readable.contains(document_id))
        };
        let mut metadata_values = match &metadata_get {
            Some(get) => {
                let mut documents = MetadataDocuments::default();
                for id in &ids {
                    let document_id = id.document_id();
                    if let Some(resource) = cache
                        .resources
                        .find_any(document_id)
                        .filter(|_| is_visible(document_id) && is_readable(document_id))
                    {
                        documents.insert(document_id, resource.metadata_kinds());
                    }
                }
                Some(metadata.load(self, account_id, get, &documents).await?)
            }
            None => None,
        };
        let mut response = GetResponse {
            account_id: request.account_id.into(),
            state: sampled.state(cache.get_state(false)).into(),
            list: Vec::with_capacity(ids.len()),
            not_found: not_found_ids,
        };

        let mut batch = DocumentBatch::new(MAX_BATCH_BYTES);
        for chunk in ids.chunks(MAX_BATCH_DOCUMENTS) {
            batch.reset();
            if projector.needs_any_archive() {
                for id in chunk {
                    let document_id = id.document_id();
                    if is_visible(document_id)
                        && cache
                            .resources
                            .find_any(document_id)
                            .is_some_and(|resource| {
                                projector.needs_archive(&resource, is_readable(document_id))
                            })
                    {
                        batch.request(document_id);
                    }
                }
            }

            loop {
                self.read_archive_batch(
                    account_id,
                    Collection::FileNode,
                    Field::ARCHIVE,
                    &mut batch,
                )
                .await?;

                for &id in chunk {
                    let document_id = id.document_id();
                    let Some(resource) = cache
                        .resources
                        .find_any(document_id)
                        .filter(|_| is_visible(document_id))
                    else {
                        if batch.is_first_round() {
                            response.push_not_found(id);
                        }
                        continue;
                    };
                    let is_readable = is_readable(document_id);
                    let archive = if projector.needs_archive(&resource, is_readable) {
                        match batch.lookup(document_id) {
                            Lookup::Found(archive) => Some(archive),
                            Lookup::Missing => {
                                response.push_not_found(id);
                                continue;
                            }
                            Lookup::Skip => continue,
                        }
                    } else if batch.is_first_round() {
                        None
                    } else {
                        continue;
                    };
                    let node = archive
                        .map(|archive| archive.unarchive::<FileNode>())
                        .transpose()
                        .caused_by(trc::location!())?;
                    let mut result = if is_readable {
                        projector.readable(id, &resource, node)
                    } else {
                        projector.discoverable(id, &resource, node)
                    };
                    if let Some(values) = &mut metadata_values {
                        values.insert_into(document_id, &mut result);
                    }
                    response.list.push(result.into());
                }

                if !batch.next_round() {
                    break;
                }
            }
        }

        Ok(response)
    }
}

trait ParentNodes {
    fn append_parents(&self, ids: &mut Vec<Id>, is_visible: impl Fn(u32) -> bool);
}

impl ParentNodes for GroupwareResources {
    fn append_parents(&self, ids: &mut Vec<Id>, is_visible: impl Fn(u32) -> bool) {
        let parent_of = |document_id| {
            self.resources
                .find_any(document_id)
                .and_then(|resource| resource.parent_id())
        };
        let mut seen = ids
            .iter()
            .map(|id| id.document_id())
            .collect::<RoaringBitmap>();
        let mut parents = Vec::new();
        for document_id in ids
            .iter()
            .map(|id| id.document_id())
            .filter(|document_id| is_visible(*document_id))
        {
            let mut current = parent_of(document_id);
            while let Some(parent_id) = current {
                if !seen.insert(parent_id) {
                    break;
                }
                if is_visible(parent_id) {
                    parents.push(Id::from(parent_id));
                }
                current = parent_of(parent_id);
            }
        }
        ids.extend(parents);
    }
}

pub(super) fn my_rights(
    rights: Option<Bitmap<Acl>>,
) -> Value<'static, FileNodeProperty, FileNodeValue> {
    match rights {
        Some(rights) => JmapRights::rights::<file_node::FileNode>(rights),
        None => JmapRights::all_rights::<file_node::FileNode>(),
    }
}

pub(super) fn date_value(
    timestamp: Option<i64>,
) -> Value<'static, FileNodeProperty, FileNodeValue> {
    timestamp.map_or(Value::Null, |timestamp| {
        Value::Element(FileNodeValue::Date(UTCDate::from_timestamp(timestamp)))
    })
}
