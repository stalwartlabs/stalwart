/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use self::queue::WriteQueue;
use super::{
    node::NodePlacement,
    writer::{FileRejection, FileTreeArguments, NodeWriter},
};
use crate::{
    api::{
        metadata::{MetadataType, ObjectMetadata},
        set::{CommitOutcome, RecordOutcome, RejectUncommitted, SetAttempt},
    },
    changes::state::JmapCacheState,
};
use common::{
    GroupwareResources, Server,
    auth::AccessToken,
    storage::parent_ref::{CreateResolver, ParentRef},
};
use groupware::{
    cache::GroupwareCache,
    file::{
        FileNode,
        write::{FileReject, NodeMoves, NodeRef},
    },
};
use http_proto::HttpSessionData;
use jmap_proto::{
    error::set::SetError,
    method::set::{SetRequest, SetResponse},
    object::file_node::{self, FileNodeProperty, FileNodeValue, OnExists},
    request::{MaybeInvalid, capability::CapabilityIds},
    types::state::State,
};
use jmap_tools::{Key, Value};
use std::mem;
use store::{
    ahash::{AHashMap, AHashSet},
    write::Slot,
};
use trc::AddContext;
use types::collection::SyncCollection;

mod create;
mod queue;
mod server_set;
mod update;

pub(super) use create::CreatedNode;

pub trait FileNodeSet: Sync + Send {
    fn file_node_set(
        &self,
        request: SetRequest<'_, file_node::FileNode>,
        access_token: &AccessToken,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<SetResponse<file_node::FileNode>>> + Send;

    fn apply_file_node_set(
        &self,
        request: SetRequest<'_, file_node::FileNode>,
        access_token: &AccessToken,
        using: CapabilityIds,
        attempt: SetAttempt,
    ) -> impl Future<Output = trc::Result<SetResponse<file_node::FileNode>>> + Send;
}

type NodeValue<'x> = Value<'x, FileNodeProperty, FileNodeValue>;

trait SentNodes<'x> {
    fn has_new_content(&self) -> bool;

    fn sent_creates<'y>(&'y self) -> impl Iterator<Item = &'y NodeValue<'x>>
    where
        'x: 'y;

    fn sent_updates<'y>(&'y self) -> impl Iterator<Item = (u32, &'y NodeValue<'x>)>
    where
        'x: 'y;

    fn planned_moves(&self) -> NodeMoves;

    fn relocated_nodes(&self, resources: &GroupwareResources) -> AHashSet<u32>;
}

impl FileNodeSet for Server {
    async fn file_node_set(
        &self,
        request: SetRequest<'_, file_node::FileNode>,
        access_token: &AccessToken,
        _session: &HttpSessionData,
        using: CapabilityIds,
    ) -> trc::Result<SetResponse<file_node::FileNode>> {
        let operations = request.operations();
        SetAttempt::run(
            operations.update || operations.destroy,
            request,
            |request, attempt| self.apply_file_node_set(request, access_token, using, attempt),
        )
        .await
    }

    async fn apply_file_node_set(
        &self,
        mut request: SetRequest<'_, file_node::FileNode>,
        access_token: &AccessToken,
        using: CapabilityIds,
        attempt: SetAttempt,
    ) -> trc::Result<SetResponse<file_node::FileNode>> {
        let account_id = request.account_id.document_id();
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::FileNode);
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let cache = if attempt.reads_current() {
            self.fetch_current_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::FileNode,
            )
            .await?
        } else {
            self.fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::FileNode,
            )
            .await?
        };
        let mut response = SetResponse::from_request(&request, self.core.jmap.set_max_objects)?
            .with_state(sampled.assert_state(cache.get_state(false), &request.if_in_state)?);
        let will_destroy = response.collect_will_destroy(request.unwrap_destroy());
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
            request.arguments.tree_options(),
            metadata,
        );
        if request.arguments.on_exists == OnExists::Replace {
            writer.tree = writer.tree.with_relocating(request.relocated_nodes(&cache));
        }
        if request.has_creates() || request.has_new_content() {
            writer.tree = writer.tree.with_quota().await?;
        }

        let mut moves = if will_destroy.is_empty() {
            NodeMoves::default()
        } else {
            request.planned_moves()
        };
        let mut destroys = writer.tree.plan_destroys(&will_destroy, &mut moves);

        let mut queue = WriteQueue::default();
        let mut pending_creates: AHashMap<String, Slot> = AHashMap::new();
        for (create_id, object) in request.unwrap_create() {
            let resolver = CreateResolver::new(&pending_creates);
            let result = writer
                .prepare_create(FileNode::default(), object, &resolver, None)
                .await;
            if let Some((create_id, create)) = response.record_create(create_id, result)? {
                pending_creates.insert(create_id.clone(), create.slot);
                queue.push_create(create_id, create);
            }
        }

        writer
            .metadata
            .preload_updates(self, request.update.as_ref(), |document_id| {
                cache
                    .resources
                    .find_any(document_id)
                    .map(|resource| resource.metadata_kinds())
            })
            .await?;
        let resolver = CreateResolver::new(&pending_creates);
        let mut unprepared = request
            .unwrap_update()
            .into_iter()
            .filter_map(|(id, object)| Some((response.accept_update(id, &[])?, object)))
            .collect::<Vec<_>>();
        let placed = loop {
            let mut archives = writer
                .read_together(unprepared.iter().map(|(id, _)| id.document_id()))
                .await?;
            for (id, object) in mem::take(&mut unprepared) {
                let document_id = id.document_id();
                if writer.tree.is_destroyed(document_id) {
                    unprepared.push((id, object));
                    continue;
                }
                let archive = archives.remove(&document_id);
                match writer.prepare_update(id, object, archive, &resolver).await {
                    Ok(update) => queue.push_update(update),
                    Err(failure) => response.record_update(id, Err(failure))?,
                }
            }

            let placed = queue.place(&mut writer);
            let blocked = writer.tree.blocked_destroys(&moves);
            if blocked.is_empty() {
                break placed;
            } else if !moves.keep(blocked) {
                return Err(trc::StoreEvent::UnexpectedError
                    .into_err()
                    .details("A folder with children cannot be destroyed.")
                    .caused_by(trc::location!()));
            }
            queue.restart(&mut writer);
            destroys = writer.tree.plan_destroys(&will_destroy, &mut moves);
        };

        let written = queue.write(placed, &mut writer, &mut response)?;
        for (id, _) in unprepared {
            response.not_updated.append(id, SetError::will_destroy());
        }
        let (destroy_groups, not_destroyed) = destroys;
        for (id, reject) in not_destroyed {
            response.not_destroyed.append(id, reject.into_set_error());
        }
        let destroys = writer
            .tree
            .execute_destroys(destroy_groups, &mut writer.batch)
            .await?;
        let in_place = destroys.assert_in_place();
        response.destroyed.extend(destroys.destroyed);
        writer.tree.log_relisted(&mut writer.batch);

        if writer.batch.is_empty() {
            for (key, _) in written.conflicts {
                key.reject(SetError::already_exists(), &mut response);
            }
            return Ok(response);
        }

        let atomic = in_place.is_err() || !writer.batch.has_commit_points();
        let committed = match in_place {
            Ok(()) => writer.metadata.commit(self, writer.batch).await,
            Err(err) => Err(err),
        };
        let outcome = attempt
            .outcome(committed, atomic)
            .caused_by(trc::location!())?;
        let CommitOutcome::Written(assigned_ids) = outcome else {
            self.inner
                .mark_cache_stale(account_id, SyncCollection::FileNode);
            response.reject_uncommitted(
                written.created.into_iter().map(|(create_id, _)| create_id),
                "Another process modified this file node, please try again.",
            );
            for (key, _) in written.conflicts {
                key.reject(SetError::already_exists(), &mut response);
            }
            return Ok(response);
        };
        for (key, slot) in written.conflicts {
            key.reject(
                FileReject::Exists(NodeRef::Node(assigned_ids.slot(slot))).into_set_error(),
                &mut response,
            );
        }
        for (create_id, node) in written.created {
            let document_id = assigned_ids.slot(node.slot);
            response
                .created
                .insert(create_id, node.into_value(document_id));
        }
        response.new_state =
            State::Exact(assigned_ids.last_change_id(account_id, SyncCollection::FileNode)).into();
        Ok(response)
    }
}

impl<'x> SentNodes<'x> for SetRequest<'x, file_node::FileNode> {
    fn has_new_content(&self) -> bool {
        self.update.as_ref().is_some_and(|updates| {
            updates.values().any(|object| {
                object.as_object().is_some_and(|object| {
                    object.contains_key(&Key::Property(FileNodeProperty::BlobId))
                })
            })
        })
    }

    fn sent_creates<'y>(&'y self) -> impl Iterator<Item = &'y NodeValue<'x>>
    where
        'x: 'y,
    {
        self.create
            .iter()
            .flat_map(|create| create.values())
            .chain(&self.refused_creates)
    }

    fn sent_updates<'y>(&'y self) -> impl Iterator<Item = (u32, &'y NodeValue<'x>)>
    where
        'x: 'y,
    {
        self.update
            .iter()
            .flat_map(|updates| updates.iter())
            .chain(self.refused_updates.iter().map(|(id, object)| (id, object)))
            .filter_map(|(id, object)| match id {
                MaybeInvalid::Value(id) => Some((id.document_id(), object)),
                MaybeInvalid::Invalid(_) => None,
            })
    }

    fn planned_moves(&self) -> NodeMoves {
        NodeMoves::new(
            self.sent_updates()
                .filter_map(|(document_id, object)| Some((document_id, object.target_parent()?)))
                .collect(),
        )
    }

    fn relocated_nodes(&self, resources: &GroupwareResources) -> AHashSet<u32> {
        let mut relocated = self
            .sent_creates()
            .filter_map(NodePlacement::target_folder)
            .collect::<AHashSet<_>>();
        for (document_id, object) in self.sent_updates() {
            let Some(node) = resources.resources.find_any(document_id) else {
                continue;
            };
            let is_renamed = object
                .as_object()
                .and_then(|object| object.get(&Key::Property(FileNodeProperty::Name)))
                .is_some_and(|name| name.as_str().as_deref() != node.container_name());
            let stored = node.parent_id().map_or(ParentRef::Root, ParentRef::Node);
            let is_moved = object
                .target_parent()
                .is_some_and(|target| target != Some(stored));
            if is_moved {
                relocated.extend(object.target_folder());
            }
            if is_renamed || is_moved {
                relocated.insert(document_id);
            }
        }
        relocated
    }
}
