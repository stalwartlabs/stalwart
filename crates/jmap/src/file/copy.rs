/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    node::NodePlacement,
    set::CreatedNode,
    writer::{FileRejection, FileTreeArguments, NodeFailure, NodeWriter},
};
use crate::{
    api::{
        copy::CopyContext,
        metadata::{MetadataPreload, MetadataType, ObjectMetadata},
        set::{CommitOutcome, RejectUncommitted, SetFailure},
    },
    changes::state::JmapCacheState,
};
use common::{
    GroupwareResourceRef, GroupwareResources, Server,
    auth::AccessToken,
    sharing::file::FileNodeAccess,
    storage::parent_ref::{CreateResolver, ParentRef},
};
use groupware::{
    cache::GroupwareCache,
    file::{
        FileNode,
        write::{FileReject, FileTreeOptions, NodeRef},
    },
};
use http_proto::HttpSessionData;
use jmap_proto::{
    error::set::SetError,
    method::copy::{CopyRequest, CopyResponse, CopySourceId},
    object::file_node::{self, FileNodeProperty, FileNodeValue, OnExists},
    request::{
        Call, RequestMethod, SetRequestMethod, capability::CapabilityIds, method::MethodObject,
    },
    types::state::State,
};
use jmap_tools::Value;
use std::mem;
use store::{
    ahash::AHashMap,
    write::{Archive, ArchiveBytes, Slot},
};
use trc::AddContext;
use types::collection::SyncCollection;

pub trait FileNodeCopy: Sync + Send {
    fn file_node_copy<'x>(
        &self,
        request: CopyRequest<'x, file_node::FileNode>,
        access_token: &AccessToken,
        next_call: &mut Option<Call<RequestMethod<'x>>>,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<CopyResponse<file_node::FileNode>>> + Send;
}

struct CopySources<'x> {
    resources: &'x GroupwareResources,
    access: Option<FileNodeAccess>,
}

impl FileNodeCopy for Server {
    async fn file_node_copy<'x>(
        &self,
        mut request: CopyRequest<'x, file_node::FileNode>,
        access_token: &AccessToken,
        next_call: &mut Option<Call<RequestMethod<'x>>>,
        _session: &HttpSessionData,
        using: CapabilityIds,
    ) -> trc::Result<CopyResponse<file_node::FileNode>> {
        request.assert_accounts_differ()?;
        let account_id = request.account_id.document_id();
        let from_account_id = request.from_account_id.document_id();

        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::FileNode);
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let cache = self
            .fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::FileNode,
            )
            .await
            .caused_by(trc::location!())?;
        let old_state = sampled.assert_state(cache.get_state(false), &request.if_in_state)?;
        let mut copy = CopyContext::new(&mut request, old_state);
        copy.response.destroyed = Some(None);

        let from_sampled = metadata.viewer_change_id(self, from_account_id).await?;
        let from_cache = self
            .fetch_groupware_resources(
                access_token.account_id(),
                from_account_id,
                SyncCollection::FileNode,
            )
            .await
            .caused_by(trc::location!())?;
        from_sampled.assert_state(from_cache.get_state(false), &request.if_from_in_state)?;
        let has_viewer = metadata.viewer().is_some();
        let changed_by = self
            .charged_to(access_token.changed_by(), account_id)
            .await
            .caused_by(trc::location!())?;
        let mut writer = NodeWriter::new(
            self,
            access_token,
            account_id,
            changed_by,
            &cache,
            FileTreeOptions {
                bulk_commits: true,
                ..request.arguments.tree_options()
            },
            metadata,
        );
        if request.arguments.on_exists == OnExists::Replace {
            writer.tree = writer.tree.with_relocating(
                request
                    .create
                    .values()
                    .chain(&request.refused_creates)
                    .filter_map(NodePlacement::target_folder)
                    .collect(),
            );
        }
        writer.tree = writer.tree.with_quota().await?;

        let sources = CopySources {
            resources: &from_cache,
            access: (!access_token.is_member(from_account_id))
                .then(|| from_cache.file_access(access_token)),
        };
        let mut source_ids = Vec::with_capacity(request.create.len());
        let mut preload = MetadataPreload::default();
        for create in request.create.values() {
            if let Some(source_id) = create.source_id(FileNodeProperty::Id)
                && let Ok(source) = sources.find(source_id.document_id())
            {
                let kinds = source.metadata_kinds();
                if has_viewer || !kinds.is_empty() {
                    preload.insert_source(source_id.document_id(), kinds);
                }
                source_ids.push(source_id.document_id());
            }
        }
        writer
            .metadata
            .preload(self, from_account_id, preload)
            .await?;
        let archives = FileNode::read_many(self, from_account_id, source_ids)
            .await
            .caused_by(trc::location!())?
            .into_iter()
            .collect::<AHashMap<_, _>>();

        let mut created = Vec::with_capacity(request.create.len());
        let mut conflicts = Vec::new();
        let mut pending_creates = AHashMap::with_capacity(request.create.len());
        for (create_id, mut create) in request.create {
            let source_id = match create.take_source_id(FileNodeProperty::Id) {
                Ok(source_id) => source_id,
                Err(err) => {
                    copy.reject(create_id, err);
                    continue;
                }
            };
            let document_id = source_id.document_id();
            let copied = match archives.get(&document_id) {
                Some(source) => {
                    writer
                        .copy_node(document_id, source, create, &pending_creates)
                        .await
                }
                None => Ok(Err(sources
                    .find(document_id)
                    .err()
                    .unwrap_or(FileReject::NotFound))),
            };
            match copied {
                Ok(Ok(node)) => {
                    pending_creates.insert(create_id.clone(), node.slot);
                    created.push((create_id, node));
                    copy.copied(source_id);
                }
                Ok(Err(FileReject::NotFound)) => copy.reject_missing_source(create_id, source_id),
                Ok(Err(FileReject::Exists(NodeRef::Pending(slot)))) => {
                    conflicts.push((create_id, slot));
                }
                Ok(Err(reject)) => copy.reject(create_id, reject.into_set_error()),
                Err(SetFailure::Rejected(err)) => copy.reject(create_id, err),
                Err(SetFailure::Internal(err)) => return Err(err),
            }
        }

        let destroys = writer
            .tree
            .execute_destroys(Vec::new(), &mut writer.batch)
            .await?;
        writer.tree.log_relisted(&mut writer.batch);

        if !writer.batch.is_empty() {
            let committed = match destroys.assert_in_place() {
                Ok(()) => {
                    writer
                        .metadata
                        .commit(self, mem::take(&mut writer.batch))
                        .await
                }
                Err(err) => Err(err),
            };
            let outcome = CommitOutcome::new(committed).caused_by(trc::location!())?;
            let CommitOutcome::Written(assigned_ids) = outcome else {
                self.inner
                    .mark_cache_stale(account_id, SyncCollection::FileNode);
                copy.response.reject_uncommitted(
                    created.into_iter().map(|(create_id, _)| create_id),
                    "Another process modified this file node, please try again.",
                );
                for (create_id, _) in conflicts {
                    copy.reject(create_id, SetError::already_exists());
                }
                return Ok(copy.response);
            };

            for (create_id, slot) in conflicts {
                let reject = FileReject::Exists(NodeRef::Node(assigned_ids.slot(slot)));
                copy.reject(create_id, reject.into_set_error());
            }
            for (create_id, node) in created {
                let document_id = assigned_ids.slot(node.slot);
                copy.response
                    .created
                    .append(create_id, node.into_value(document_id));
            }

            copy.response.new_state =
                State::Exact(assigned_ids.last_change_id(account_id, SyncCollection::FileNode));
            if !destroys.destroyed.is_empty() {
                copy.response.destroyed = Some(Some(destroys.destroyed));
            }
        } else {
            for (create_id, _) in conflicts {
                copy.reject(create_id, SetError::already_exists());
            }
        }

        let (response, destroy_originals) =
            copy.finish(MethodObject::FileNode, SetRequestMethod::FileNode);
        *next_call = destroy_originals;
        Ok(response)
    }
}

impl<'x> CopySources<'x> {
    fn find(&self, document_id: u32) -> Result<GroupwareResourceRef<'x>, FileReject> {
        let resource = self
            .resources
            .resources
            .find_any(document_id)
            .ok_or(FileReject::NotFound)?;
        match &self.access {
            Some(access) if !access.discoverable.contains(document_id) => Err(FileReject::NotFound),
            Some(access) if !access.readable.contains(document_id) => Err(FileReject::NotPermitted),
            _ => Ok(resource),
        }
    }
}

impl NodeWriter<'_> {
    async fn copy_node(
        &mut self,
        source_id: u32,
        source: &Archive<ArchiveBytes>,
        create: Value<'_, FileNodeProperty, FileNodeValue>,
        pending_creates: &AHashMap<String, Slot>,
    ) -> Result<Result<CreatedNode, FileReject>, NodeFailure> {
        let mut node = source
            .deserialize::<FileNode>()
            .caused_by(trc::location!())?;
        node.become_copy(ParentRef::ROOT);
        let resolver = CreateResolver::new(pending_creates);
        let create = self
            .prepare_create(node, create, &resolver, Some(source_id))
            .await?;
        let created = self.create_now(create)?;
        if created.is_ok() {
            self.batch.bulk_commit_point();
        }
        Ok(created)
    }
}
