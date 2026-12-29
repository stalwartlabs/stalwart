/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::writer::{FileRejection, NodeWriter};
use crate::api::{acl::JmapAcl, metadata::MetadataPatches};
use common::sharing::grants::{AclGrantLookup, ShareUpdate};
use groupware::file::write::FileReject;
use jmap_proto::{
    error::set::SetError,
    object::file_node::{self, FileNodeProperty, FileNodeValue},
};
use jmap_tools::{JsonPointerItem, Key, Value};
use types::{
    acl::{Acl, AclGrant},
    collection::Collection,
};
use utils::map::bitmap::Bitmap;

impl NodeWriter<'_> {
    pub fn validate_sent_properties(
        &self,
        document_id: u32,
        update: &Value<'_, FileNodeProperty, FileNodeValue>,
        metadata: Option<&MetadataPatches>,
    ) -> Result<(), SetError<FileNodeProperty>> {
        if self.tree.is_owner() {
            return Ok(());
        }
        let is_readable = self.tree.is_readable(document_id);
        if !is_readable && metadata.is_some() {
            return Err(FileReject::NotPermitted.into_set_error());
        }
        let Some(object) = update.as_object() else {
            return Ok(());
        };
        for (key, _) in object.iter() {
            let Key::Property(property) = key else {
                continue;
            };
            let property = match property {
                FileNodeProperty::Pointer(pointer) => match pointer.first() {
                    Some(JsonPointerItem::Key(Key::Property(head))) => head,
                    _ => property,
                },
                property => property,
            };
            let (allowed, description) = match property {
                FileNodeProperty::Id
                | FileNodeProperty::MyRights
                | FileNodeProperty::IsSubscribed => continue,
                FileNodeProperty::Name if !is_readable => {
                    if self.tree.has_right(document_id, Acl::Modify) {
                        continue;
                    }
                    return Err(FileReject::NotPermitted.into_set_error());
                }
                FileNodeProperty::ShareWith if !is_readable => {
                    if self.tree.has_right(document_id, Acl::Share) {
                        continue;
                    }
                    return Err(FileReject::NotPermitted.into_set_error());
                }
                _ if !is_readable => return Err(FileReject::NotPermitted.into_set_error()),
                FileNodeProperty::Metadata
                | FileNodeProperty::PrivateMetadata
                | FileNodeProperty::IdValue(_)
                | FileNodeProperty::Rights(_)
                | FileNodeProperty::Pointer(_) => continue,
                FileNodeProperty::Name | FileNodeProperty::ParentId | FileNodeProperty::Role => (
                    self.tree.has_right(document_id, Acl::Modify),
                    "You are not allowed to rename or move this file node.",
                ),
                FileNodeProperty::BlobId
                | FileNodeProperty::Target
                | FileNodeProperty::Size
                | FileNodeProperty::MediaType
                | FileNodeProperty::Executable
                | FileNodeProperty::Created
                | FileNodeProperty::Modified
                | FileNodeProperty::Accessed => (
                    self.tree.has_right(document_id, Acl::ModifyItems),
                    "You are not allowed to modify the content of this file node.",
                ),
                FileNodeProperty::ShareWith => (
                    self.tree.has_right(document_id, Acl::Share)
                        || self
                            .resources
                            .resources
                            .find_any(document_id)
                            .is_some_and(|resource| !resource.is_container()),
                    "You are not allowed to share this file node.",
                ),
                FileNodeProperty::Type | FileNodeProperty::Changed => (
                    self.tree.has_right(document_id, Acl::Modify)
                        || self.tree.has_right(document_id, Acl::ModifyItems),
                    "You are not allowed to modify this file node.",
                ),
            };
            if !allowed {
                return Err(SetError::forbidden().with_description(description));
            }
        }
        Ok(())
    }

    pub async fn validate_acls<G: AclGrantLookup + Sync + ?Sized>(
        &self,
        acls: &[AclGrant],
        actor: Option<Bitmap<Acl>>,
        current: &G,
    ) -> Result<(), SetError<FileNodeProperty>> {
        self.server
            .validate_sharing::<file_node::FileNode, _>(
                self.access_token,
                ShareUpdate {
                    collection: Collection::FileNode,
                    owner_id: self.account_id,
                    actor,
                    current,
                    max_shares: self.server.core.groupware.max_shares_per_item,
                },
                acls,
            )
            .await
    }
}
