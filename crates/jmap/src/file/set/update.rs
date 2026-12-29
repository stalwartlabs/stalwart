/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{create::ClaimedName, server_set::ServerSetProperties};
use crate::{
    api::metadata::{MetadataAccess, MetadataPatches, MetadataTarget, PreparedMetadata},
    file::{
        node::{NodePatch, PatchEffects, invalid},
        writer::{NodeFailure, NodeWriter},
    },
};
use common::storage::parent_ref::{CreateResolver, ParentRef};
use groupware::file::{
    FileNode,
    storage::ModifiedTime,
    write::{Claim, FileReject, FileTree, NodeRef, NodeRename, Placement},
};
use jmap_proto::{
    error::set::SetError,
    object::file_node::{FileNodeProperty, FileNodeValue},
};
use jmap_tools::Value;
use store::{
    ahash::{AHashMap, AHashSet},
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{acl::Acl, id::Id};

pub(super) struct PreparedUpdate {
    pub(super) id: Id,
    archive: Archive<ArchiveBytes>,
    pub(super) node: FileNode,
    pub(super) parent: ParentRef,
    previous: (ParentRef, String),
    pub(super) effects: PatchEffects,
    pub(super) growth: u64,
    reports_size: bool,
    server_set: ServerSetProperties,
    metadata: Option<PreparedMetadata>,
}

type UpdatedValues = Option<Value<'static, FileNodeProperty, FileNodeValue>>;

impl PreparedUpdate {
    fn writes_node(&self) -> bool {
        self.effects.changes_node() || self.effects.subscription
    }

    pub(super) fn validate_rights(&self, tree: &FileTree<'_>) -> Result<(), FileReject> {
        let document_id = self.id.document_id();
        if self.effects.moved {
            tree.validate_move(document_id, self.parent)?;
        }
        if self.is_placed() {
            tree.validate_relocation(document_id)?;
        }
        Ok(())
    }

    pub(super) fn node_ref(&self) -> NodeRef {
        NodeRef::Node(self.id.document_id())
    }

    pub(super) fn is_placed(&self) -> bool {
        self.effects.renamed || self.effects.moved
    }

    pub(super) fn rename(&self) -> NodeRename<'_> {
        NodeRename {
            document_id: self.id.document_id(),
            from: (self.previous.0, &self.previous.1),
            to: (self.parent, &self.node.name),
        }
    }
}

impl NodeWriter<'_> {
    pub(super) async fn read_together(
        &self,
        document_ids: impl Iterator<Item = u32>,
    ) -> trc::Result<AHashMap<u32, Archive<ArchiveBytes>>> {
        let document_ids = document_ids
            .filter(|&document_id| {
                self.resources.resources.find_any(document_id).is_some()
                    && self.tree.is_visible(document_id)
                    && !self.tree.is_destroyed(document_id)
            })
            .collect::<Vec<_>>();
        if document_ids.len() < 2 {
            return Ok(AHashMap::new());
        }
        Ok(
            FileNode::read_many(self.server, self.account_id, document_ids)
                .await
                .caused_by(trc::location!())?
                .into_iter()
                .collect(),
        )
    }

    pub(super) async fn prepare_update(
        &mut self,
        id: Id,
        mut object: Value<'_, FileNodeProperty, FileNodeValue>,
        archive: Option<Archive<ArchiveBytes>>,
        resolver: &CreateResolver<'_>,
    ) -> Result<PreparedUpdate, NodeFailure> {
        let metadata_patches = self
            .metadata
            .extract(MetadataPatches::for_update(), &mut object)?;
        let document_id = id.document_id();
        if !self.tree.is_visible(document_id) {
            return Err(SetError::not_found().into());
        }
        self.validate_sent_properties(document_id, &object, metadata_patches.as_ref())?;
        let archive = match archive {
            Some(archive) => archive,
            None => FileNode::read(self.server, self.account_id, document_id)
                .await?
                .ok_or_else(SetError::not_found)?,
        };
        let current = archive
            .to_unarchived::<FileNode>()
            .caused_by(trc::location!())?;
        let mut node = current
            .deserialize::<FileNode>()
            .caused_by(trc::location!())?;
        let old_parent = ParentRef::from_stored(node.parent_id);

        let patch = NodePatch::parse(Some(id), object, &node, false, resolver)?;
        let blob = match patch.blob_to_resolve(&node) {
            Some(_) if !self.tree.has_right(document_id, Acl::ModifyItems) => {
                return Err(SetError::forbidden()
                    .with_description(
                        "You are not allowed to modify the content of this file node.",
                    )
                    .into());
            }
            Some(blob_id) => Some(self.resolve_blob(blob_id).await?),
            None => None,
        };
        if node.is_directory() && !patch.repeats_rights(|| self.tree.node_rights_of(document_id)) {
            return Err(invalid(
                FileNodeProperty::MyRights,
                "myRights is server-set and not settable by clients.",
            )
            .into());
        }
        let replaces_content = blob.is_some();
        let reports_size = replaces_content && patch.size.is_none();
        let server_set = ServerSetProperties {
            media_type: patch.media_type.is_some() && patch.echoes_type(),
            executable: matches!(patch.executable, Some(None)),
            created: patch.server_created,
            modified: patch.server_modified,
            accessed: patch.server_accessed,
            subscribed: node.is_directory() && matches!(patch.subscribed, Some(None)),
            ..Default::default()
        };
        let parent = patch.parent.unwrap_or(old_parent);
        let previous = (old_parent, node.name.clone());
        let effects = patch.apply(&mut node, blob, self.personal_id)?;
        let growth = if replaces_content {
            (node.size() as u64).saturating_sub(current.inner.size() as u64)
        } else {
            0
        };
        if effects.acls {
            self.validate_acls(
                &node.acls,
                self.tree.rights_of(document_id),
                &current.inner.acls,
            )
            .await?;
        }
        let access = MetadataAccess {
            may_write_shared: self.tree.has_right(document_id, Acl::ModifyMetadata),
            may_read: self.tree.is_readable(document_id),
        };
        let metadata = self
            .metadata
            .prepare(
                self.server,
                metadata_patches,
                access,
                MetadataTarget::Update { document_id },
            )
            .await??;

        Ok(PreparedUpdate {
            id,
            archive,
            node,
            parent,
            previous,
            effects,
            growth,
            reports_size,
            server_set,
            metadata,
        })
    }

    pub(super) fn place_update(
        &mut self,
        update: &PreparedUpdate,
        unprocessed: Option<&AHashSet<NodeRef>>,
    ) -> Result<Claim, FileReject> {
        let document_id = update.id.document_id();
        let claimant = NodeRef::Node(document_id);
        let effects = update.effects;
        let tree = &mut self.tree;
        if tree.is_destroyed(document_id) {
            return Err(FileReject::Destroyed);
        }
        tree.validate_disk_quota(update.growth)?;
        if let Some(unprocessed) = unprocessed
            && (effects.renamed || effects.moved)
            && tree
                .holders_of(update.parent, &update.node.name)
                .any(|holder| holder != claimant && unprocessed.contains(&holder))
        {
            return Ok(Claim::Deferred);
        }
        if tree.validate_placement(Some(document_id), update.parent, effects.moved, unprocessed)?
            == Placement::Deferred
        {
            return Ok(Claim::Deferred);
        }
        if let Some(role) = update.new_role()
            && tree.validate_role(claimant, role, unprocessed)? == Placement::Deferred
        {
            return Ok(Claim::Deferred);
        }
        if !effects.renamed && !effects.moved {
            return Ok(Claim::Accepted { renamed: None });
        }
        tree.claim_name(
            claimant,
            Some((update.previous.0, &update.previous.1)),
            update.parent,
            &update.node.name,
            unprocessed,
        )
    }

    pub(super) fn register_update(
        &mut self,
        update: &PreparedUpdate,
        renamed: Option<String>,
    ) -> ClaimedName {
        let document_id = update.id.document_id();
        let effects = update.effects;
        let node = &update.node;
        let tree = &mut self.tree;
        if !update.writes_node() {
            if update.metadata.as_ref().is_some_and(|m| !m.is_empty()) {
                tree.register_metadata(document_id);
            }
            return ClaimedName::default();
        }
        tree.register_updated(document_id, effects.moved.then_some(update.parent));
        if node.is_directory() && effects.changes_paths_or_rights() {
            tree.relist_subtree(document_id);
        }
        if effects.acls {
            tree.register_shares(update.node_ref(), &node.acls);
        }
        if effects.role {
            tree.register_role(update.node_ref(), node.role());
        }
        tree.reserve_disk_quota(update.growth);
        let vacated = if update.is_placed() {
            let name = renamed.as_deref().unwrap_or(&node.name);
            tree.take_vacated(update.parent, name)
        } else {
            None
        };
        ClaimedName { renamed, vacated }
    }

    pub(super) fn write_update(
        &mut self,
        update: PreparedUpdate,
        claimed: ClaimedName,
    ) -> trc::Result<UpdatedValues> {
        if !update.writes_node() {
            return self.write_metadata(update);
        }
        let is_placed = update.is_placed();
        let ClaimedName { renamed, vacated } = claimed;
        let is_renamed = renamed.is_some();
        let document_id = update.id.document_id();
        let current = update
            .archive
            .to_unarchived::<FileNode>()
            .caused_by(trc::location!())?;
        let mut node = update.node;
        if let Some(name) = renamed {
            node.name = name;
        }
        node.parent_id = update.parent.as_stored();
        match update
            .metadata
            .as_ref()
            .and_then(PreparedMetadata::file_presence)
        {
            Some(presence) => node.stamp_metadata(presence),
            None => node.stamp_update(ModifiedTime::Keep),
        }
        let values = update.server_set.for_updated(
            &node,
            self.tree.is_readable(document_id),
            is_renamed,
            update.reports_size,
        );
        if let Some(metadata) = update.metadata {
            self.metadata
                .write(metadata, document_id, &mut self.batch)?;
        }
        if is_placed {
            if let Some(holder_id) = vacated {
                self.tree
                    .release_name(holder_id, update.parent, &node.name, &mut self.batch);
            }
            self.tree.log_vanished(document_id, &mut self.batch);
        }
        node.update_stamped(
            self.changed_by,
            current,
            self.account_id,
            document_id,
            update.parent.slot(),
            &mut self.batch,
        )
        .caused_by(trc::location!())?;
        Ok(Some(Value::Object(values)))
    }

    fn write_metadata(&mut self, update: PreparedUpdate) -> trc::Result<UpdatedValues> {
        let document_id = update.id.document_id();
        let mut node = update.node;
        let Some(metadata) = update.metadata.filter(|metadata| !metadata.is_empty()) else {
            return Ok(update.server_set.for_unchanged(&node));
        };
        let values = match metadata.file_presence() {
            Some(presence) => {
                node.stamp_metadata(presence);
                let values = update.server_set.for_updated(
                    &node,
                    self.tree.is_readable(document_id),
                    false,
                    false,
                );
                node.write_stamped_metadata(
                    &update
                        .archive
                        .to_unarchived::<FileNode>()
                        .caused_by(trc::location!())?,
                    self.account_id,
                    document_id,
                    &mut self.batch,
                )
                .caused_by(trc::location!())?;
                Some(Value::Object(values))
            }
            None => update.server_set.for_unchanged(&node),
        };
        self.metadata
            .write(metadata, document_id, &mut self.batch)?;
        self.batch.commit_point();
        Ok(values)
    }
}
