/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::server_set::ServerSetProperties;
use crate::{
    api::metadata::{
        MetadataAccess, MetadataCharge, MetadataPatches, NewMetadata, PreparedMetadata,
    },
    file::{
        node::{NodePatch, invalid},
        writer::{FileRejection, NodeFailure, NodeWriter},
    },
};
use common::storage::{
    dav::{FILE_KIND_DIRECTORY, FilePresence},
    parent_ref::{CreateResolver, ParentRef},
    quota::DiskQuotaBudget,
};
use groupware::file::{
    FileNode,
    storage::ServerTimes,
    write::{Claim, FileReject, NodeRef, Placement},
};
use jmap_proto::{
    error::set::SetError,
    object::file_node::{FileNodeProperty, FileNodeValue},
};
use jmap_tools::{Key, Map, Value};
use store::{ahash::AHashSet, write::Slot};
use trc::AddContext;
use types::{
    acl::{Acl, AclGrant},
    collection::Collection,
    id::Id,
};
use utils::map::bitmap::Bitmap;

pub(in crate::file) struct PreparedCreate {
    pub(super) slot: Slot,
    node: FileNode,
    pub(super) parent: ParentRef,
    server_set: ServerSetProperties,
    metadata: Option<PreparedMetadata>,
    charge: MetadataCharge,
    omitted: Option<(
        FileNodeProperty,
        Value<'static, FileNodeProperty, FileNodeValue>,
    )>,
}

#[derive(Default)]
pub(super) struct ClaimedName {
    pub(super) renamed: Option<String>,
    pub(super) vacated: Option<u32>,
}

pub(in crate::file) struct CreatedNode {
    pub(in crate::file) slot: Slot,
    values: Map<'static, FileNodeProperty, FileNodeValue>,
}

impl CreatedNode {
    pub(in crate::file) fn into_value(
        self,
        document_id: u32,
    ) -> Value<'static, FileNodeProperty, FileNodeValue> {
        let mut values = self.values;
        values.insert_unchecked(
            Key::Property(FileNodeProperty::Id),
            Value::Element(FileNodeValue::Id(Id::from(document_id))),
        );
        Value::Object(values)
    }
}

impl NodeWriter<'_> {
    fn metadata_access(rights: Option<Bitmap<Acl>>) -> MetadataAccess {
        rights.map_or(MetadataAccess::FULL, |rights| MetadataAccess {
            may_write_shared: rights.contains(Acl::ModifyMetadata),
            may_read: rights.contains(Acl::Read) || rights.contains(Acl::ReadItems),
        })
    }

    pub(in crate::file) async fn prepare_create(
        &mut self,
        mut node: FileNode,
        mut object: Value<'_, FileNodeProperty, FileNodeValue>,
        resolver: &CreateResolver<'_>,
        copy_source: Option<u32>,
    ) -> Result<PreparedCreate, NodeFailure> {
        let patches = self
            .metadata
            .extract(MetadataPatches::for_create(), &mut object)?;
        let patch = NodePatch::parse(None, object, &node, true, resolver)?;
        match (patch.kind, copy_source) {
            (None, None) => {
                return Err(
                    invalid(FileNodeProperty::Type, "@type is required on creation.").into(),
                );
            }
            (Some(kind), Some(_)) if kind != node.kind_id() => {
                return Err(invalid(
                    FileNodeProperty::Type,
                    "@type must match the @type of the source node.",
                )
                .into());
            }
            _ => {}
        }
        if patch.parent.is_none() && copy_source.is_some() {
            return Err(invalid(
                FileNodeProperty::ParentId,
                "parentId is required to copy a node.",
            )
            .into());
        }
        let parent = patch.parent.unwrap_or(ParentRef::ROOT);
        if parent.is_root() && !self.tree.is_owner() {
            return Err(FileReject::RootNotAllowed.into_set_error().into());
        }
        self.tree
            .validate_parent(parent)
            .map_err(FileRejection::into_set_error)?;
        if !self.tree.can_add_to(parent) {
            return Err(SetError::forbidden()
                .with_description("You are not allowed to create file nodes in this folder.")
                .into());
        }
        let blob = match patch.blob_to_resolve(&node) {
            Some(blob_id) => Some(self.resolve_blob(blob_id).await?),
            None => None,
        };
        let is_directory = patch.kind.unwrap_or_else(|| node.kind_id()) == FILE_KIND_DIRECTORY;
        let server_set = ServerSetProperties {
            media_type: patch.echoes_type(),
            executable: !matches!(patch.executable, Some(Some(_))),
            created: patch.created.is_none() || patch.server_created,
            modified: patch.modified.is_none() || patch.server_modified,
            accessed: patch.accessed.is_none() || patch.server_accessed,
            subscribed: is_directory && !matches!(patch.subscribed, Some(Some(_))),
            role: is_directory && !matches!(patch.role, Some(Some(_))),
            shares: is_directory && !matches!(patch.acls, Some(Some(_))),
        };
        let effects = patch.apply(&mut node, blob, self.personal_id)?;
        let rights = self.tree.inherited_rights(parent);
        if effects.acls && rights.is_some_and(|rights| !rights.contains(Acl::Share)) {
            return Err(SetError::forbidden()
                .with_description("You are not allowed to share this file node.")
                .into());
        }
        if !node.acls.is_empty() {
            self.validate_acls(&node.acls, rights, &[] as &[AclGrant])
                .await?;
        }
        let access = Self::metadata_access(rights);
        let (metadata, charge) = match (copy_source, patches) {
            (Some(source_id), None) if access.may_write_shared => {
                self.prepare_copied_metadata(source_id, access).await?
            }
            (Some(source_id), patches) => {
                self.prepare_new_metadata(NewMetadata::Copy { patches, source_id }, access)
                    .await?
            }
            (None, Some(patches)) => {
                self.prepare_new_metadata(NewMetadata::Create(patches), access)
                    .await?
            }
            (None, None) => (None, MetadataCharge::default()),
        };

        let slot = self
            .batch
            .reserve_document_id(self.account_id, Collection::FileNode);
        self.tree.stage_create(slot, parent);
        Ok(PreparedCreate {
            slot,
            node,
            parent,
            server_set,
            metadata,
            charge,
            omitted: copy_source.and_then(|_| self.metadata.metadata().omitted_from_copy(access)),
        })
    }

    async fn prepare_copied_metadata(
        &mut self,
        source_id: u32,
        access: MetadataAccess,
    ) -> Result<(Option<PreparedMetadata>, MetadataCharge), NodeFailure> {
        let charge = self.metadata.copy_charge(source_id, access);
        if charge.is_empty() {
            return Ok((None, charge));
        }
        if charge.viewer > 0 {
            self.viewer_budget().await?;
        }
        let copy = NewMetadata::Copy {
            patches: None,
            source_id,
        };
        let update = self.metadata.new_update(copy, access)?;
        let metadata = self.metadata.prepare_charged(self.server, update).await??;
        Ok((metadata, charge))
    }

    async fn prepare_new_metadata(
        &mut self,
        metadata: NewMetadata,
        access: MetadataAccess,
    ) -> Result<(Option<PreparedMetadata>, MetadataCharge), NodeFailure> {
        let update = self.metadata.new_update(metadata, access)?;
        let mut charge = MetadataCharge::default();
        if let Some(shared) = update.shared()
            && self.tree.has_disk_limit()
        {
            charge.owner = shared.stored_len()?;
        }
        if let Some(private) = update.private() {
            if !self.metadata.is_owner() {
                if self.viewer_budget().await?.is_limited() {
                    charge.viewer = private.stored_len()?;
                }
            } else if self.tree.has_disk_limit() {
                charge.owner += private.stored_len()?;
            }
        }
        let metadata = self.metadata.prepare_charged(self.server, update).await??;
        Ok((metadata, charge))
    }

    async fn viewer_budget(&mut self) -> trc::Result<DiskQuotaBudget> {
        match self.viewer_quota {
            Some(budget) => Ok(budget),
            None => {
                let budget = self.metadata.viewer_quota(self.server).await?;
                Ok(*self.viewer_quota.insert(budget))
            }
        }
    }

    pub(super) fn place_create(
        &mut self,
        create: &PreparedCreate,
        unprocessed: Option<&AHashSet<NodeRef>>,
    ) -> Result<Claim, FileReject> {
        let claimant = NodeRef::Pending(create.slot);
        let tree = &mut self.tree;
        if tree.validate_placement(None, create.parent, true, unprocessed)? == Placement::Deferred {
            return Ok(Claim::Deferred);
        }
        tree.validate_quota(create.node.is_directory())?;
        tree.validate_disk_quota(create.node.size() as u64 + create.charge.owner)?;
        if create.charge.viewer > 0
            && let Some(quota) = &self.viewer_quota
        {
            quota
                .check(self.viewer_reserved + create.charge.viewer)
                .map_err(FileReject::DiskQuota)?;
        }
        if let Some(role) = create.node.role()
            && tree.validate_role(claimant, role, unprocessed)? == Placement::Deferred
        {
            return Ok(Claim::Deferred);
        }
        tree.claim_name(
            claimant,
            None,
            create.parent,
            &create.node.name,
            unprocessed,
        )
    }

    pub(super) fn register_create(
        &mut self,
        create: &PreparedCreate,
        renamed: Option<String>,
    ) -> ClaimedName {
        let node_ref = NodeRef::Pending(create.slot);
        let node = &create.node;
        let tree = &mut self.tree;
        tree.register_created(create.slot, create.parent, node.is_directory());
        if let Some(role) = node.role() {
            tree.register_role(node_ref, Some(role));
        }
        tree.register_shares(node_ref, &node.acls);
        tree.reserve_disk_quota(node.size() as u64 + create.charge.owner);
        self.viewer_reserved += create.charge.viewer;
        let name = renamed.as_deref().unwrap_or(&node.name);
        ClaimedName {
            vacated: tree.take_vacated(create.parent, name),
            renamed,
        }
    }

    pub(super) fn write_create(
        &mut self,
        create: PreparedCreate,
        claimed: ClaimedName,
    ) -> trc::Result<CreatedNode> {
        let PreparedCreate {
            slot,
            mut node,
            parent,
            server_set,
            metadata,
            charge: _,
            omitted,
        } = create;
        let ClaimedName { renamed, vacated } = claimed;
        let is_renamed = renamed.is_some();
        if let Some(name) = renamed {
            node.name = name;
        }
        node.stamp_insert(ServerTimes {
            created: server_set.created && node.created == 0,
            modified: server_set.modified && node.modified == 0,
            accessed: server_set.accessed && node.accessed == 0,
        });
        node.parent_id = parent.as_stored();
        node.set_presence(
            metadata
                .as_ref()
                .and_then(PreparedMetadata::file_presence)
                .unwrap_or(FilePresence::NONE),
        );
        let mut values =
            server_set.for_created(&node, self.tree.inherited_rights(parent), is_renamed);
        if let Some((property, value)) = omitted {
            values.insert_unchecked(Key::Property(property), value);
        }
        if let Some(metadata) = metadata {
            self.metadata.write(metadata, slot, &mut self.batch)?;
        }
        if let Some(holder_id) = vacated {
            self.tree
                .release_name(holder_id, parent, &node.name, &mut self.batch);
        }
        node.insert_stamped(
            self.changed_by,
            self.account_id,
            slot,
            parent.slot(),
            &mut self.batch,
        )
        .caused_by(trc::location!())?;
        Ok(CreatedNode { slot, values })
    }

    pub(in crate::file) fn create_now(
        &mut self,
        create: PreparedCreate,
    ) -> trc::Result<Result<CreatedNode, FileReject>> {
        let slot = create.slot;
        let reject = match self.place_create(&create, None) {
            Ok(Claim::Accepted { renamed }) => {
                let claimed = self.register_create(&create, renamed);
                return self.write_create(create, claimed).map(Ok);
            }
            Ok(Claim::Deferred) => {
                return Err(trc::StoreEvent::UnexpectedError
                    .into_err()
                    .details("A single file node cannot wait for another one.")
                    .caused_by(trc::location!()));
            }
            Err(reject) => reject,
        };
        self.tree.discard_create(slot);
        Ok(Err(reject))
    }
}
