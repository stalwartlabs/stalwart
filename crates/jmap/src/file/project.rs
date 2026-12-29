/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    get::{date_value, my_rights},
    node::{NodeKind, target_value},
};
use crate::api::acl::JmapRights;
use common::{
    GroupwareResourceRef,
    sharing::file::FileNodeAccess,
    storage::dav::{
        FILE_DEFAULT_MEDIA_TYPE, FILE_KIND_DIRECTORY, FILE_KIND_FILE, FILE_KIND_SYMLINK,
    },
};
use groupware::file::{ArchivedFileNode, FileNodeRole};
use jmap_proto::object::file_node::{self, FileNodeNodeType, FileNodeProperty, FileNodeValue};
use jmap_tools::{Map, Value};
use types::{
    acl::Acl,
    blob::{BlobClass, BlobId},
    blob_hash::BlobHash,
    collection::Collection,
    id::Id,
};
use utils::map::bitmap::Bitmap;

pub(super) struct NodeProjector<'x> {
    account_id: u32,
    personal_id: u32,
    properties: Vec<FileNodeProperty>,
    metadata_slots: usize,
    rights_access: Option<&'x FileNodeAccess>,
    needs_node_archive: bool,
    needs_directory_archive: bool,
    needs_subscription: bool,
}

impl<'x> NodeProjector<'x> {
    pub(super) fn new(
        account_id: u32,
        personal_id: u32,
        properties: Vec<FileNodeProperty>,
        metadata_slots: usize,
        access: Option<&'x FileNodeAccess>,
    ) -> Self {
        let needs_node_archive = properties.iter().any(|property| {
            matches!(
                property,
                FileNodeProperty::BlobId
                    | FileNodeProperty::Target
                    | FileNodeProperty::Accessed
                    | FileNodeProperty::Changed
            )
        });
        let needs_subscription = properties.contains(&FileNodeProperty::IsSubscribed);
        NodeProjector {
            account_id,
            personal_id,
            metadata_slots,
            rights_access: access.filter(|_| {
                properties.iter().any(|property| {
                    matches!(
                        property,
                        FileNodeProperty::MyRights | FileNodeProperty::ShareWith
                    )
                })
            }),
            needs_node_archive,
            needs_directory_archive: needs_node_archive || needs_subscription,
            needs_subscription,
            properties,
        }
    }

    pub(super) fn needs_any_archive(&self) -> bool {
        self.needs_directory_archive
    }

    pub(super) fn needs_archive(
        &self,
        resource: &GroupwareResourceRef<'_>,
        is_readable: bool,
    ) -> bool {
        if !is_readable {
            self.needs_subscription
        } else if resource.is_container() {
            self.needs_directory_archive
        } else {
            self.needs_node_archive
        }
    }

    fn rights(&self, resource: &GroupwareResourceRef<'_>) -> Option<Bitmap<Acl>> {
        self.rights_access
            .map(|access| access.node_rights(resource.document_id(), resource.parent_id()))
    }

    pub(super) fn readable(
        &self,
        id: Id,
        resource: &GroupwareResourceRef<'_>,
        node: Option<&ArchivedFileNode>,
    ) -> Map<'static, FileNodeProperty, FileNodeValue> {
        let flags = resource.file_flags().unwrap_or_default();
        let kind = flags.kind();
        let is_file = kind == FILE_KIND_FILE;
        let is_directory = kind == FILE_KIND_DIRECTORY;
        let rights = is_directory.then(|| self.rights(resource)).flatten();

        let mut result = Map::with_capacity(self.properties.len() + self.metadata_slots);
        for property in &self.properties {
            let value = match property {
                FileNodeProperty::Id => Value::Element(FileNodeValue::Id(id)),
                FileNodeProperty::Name => resource.name_value(),
                FileNodeProperty::ParentId => resource.parent_value(),
                FileNodeProperty::Type => {
                    Value::Str(FileNodeNodeType::from_kind_id(kind).as_str().into())
                }
                FileNodeProperty::BlobId if is_file => {
                    node.and_then(|node| node.file())
                        .map_or(Value::Null, |file| {
                            Value::Element(FileNodeValue::BlobId(Box::new(BlobId::new(
                                BlobHash::from(&file.blob_hash),
                                BlobClass::Linked {
                                    account_id: self.account_id,
                                    collection: Collection::FileNode.into(),
                                    document_id: resource.document_id(),
                                },
                            ))))
                        })
                }
                FileNodeProperty::Target if kind == FILE_KIND_SYMLINK => node
                    .and_then(|node| node.symlink_target())
                    .map_or(Value::Null, target_value),
                FileNodeProperty::Size if is_file => resource
                    .size()
                    .map_or(Value::Null, |size| Value::Number(size.into())),
                FileNodeProperty::MediaType if is_file => Value::Str(
                    resource
                        .media_type()
                        .unwrap_or(FILE_DEFAULT_MEDIA_TYPE)
                        .to_string()
                        .into(),
                ),
                FileNodeProperty::Executable if is_file => Value::Bool(flags.is_executable()),
                FileNodeProperty::BlobId
                | FileNodeProperty::Target
                | FileNodeProperty::Size
                | FileNodeProperty::MediaType
                | FileNodeProperty::Executable => continue,
                FileNodeProperty::Created => date_value(resource.created_at()),
                FileNodeProperty::Modified => date_value(resource.modified_at()),
                FileNodeProperty::Accessed => {
                    date_value(node.map(|node| node.accessed.to_native()))
                }
                FileNodeProperty::Changed => date_value(node.map(|node| node.changed.to_native())),
                FileNodeProperty::IsSubscribed if is_directory => {
                    Value::Bool(node.is_none_or(|node| node.is_subscribed(self.personal_id)))
                }
                FileNodeProperty::Role if is_directory => FileNodeRole::from_id(flags.role())
                    .map_or(Value::Null, |role| Value::Str(role.as_str().into())),
                FileNodeProperty::MyRights if is_directory => my_rights(rights),
                FileNodeProperty::ShareWith if is_directory => resource.share_with(rights),
                FileNodeProperty::IsSubscribed
                | FileNodeProperty::Role
                | FileNodeProperty::MyRights
                | FileNodeProperty::ShareWith => continue,
                _ => Value::Null,
            };
            result.insert_unchecked(property.clone(), value);
        }
        result
    }

    pub(super) fn discoverable(
        &self,
        id: Id,
        resource: &GroupwareResourceRef<'_>,
        node: Option<&ArchivedFileNode>,
    ) -> Map<'static, FileNodeProperty, FileNodeValue> {
        let rights = self.rights(resource);
        let mut result = Map::with_capacity(self.properties.len() + self.metadata_slots);
        for property in &self.properties {
            let value = match property {
                FileNodeProperty::Id => Value::Element(FileNodeValue::Id(id)),
                FileNodeProperty::Name => resource.name_value(),
                FileNodeProperty::ParentId => resource.parent_value(),
                FileNodeProperty::Type => Value::Str(
                    FileNodeNodeType::from_kind_id(resource.file_kind().unwrap_or_default())
                        .as_str()
                        .into(),
                ),
                FileNodeProperty::MyRights => my_rights(rights),
                FileNodeProperty::IsSubscribed => {
                    Value::Bool(node.is_none_or(|node| node.is_subscribed(self.personal_id)))
                }
                FileNodeProperty::ShareWith => resource.share_with(rights),
                FileNodeProperty::BlobId
                | FileNodeProperty::Target
                | FileNodeProperty::Size
                | FileNodeProperty::MediaType
                | FileNodeProperty::Executable => continue,
                _ => Value::Null,
            };
            result.insert_unchecked(property.clone(), value);
        }
        result
    }
}

trait NodeValues {
    fn name_value(&self) -> Value<'static, FileNodeProperty, FileNodeValue>;
    fn parent_value(&self) -> Value<'static, FileNodeProperty, FileNodeValue>;
    fn share_with(
        &self,
        rights: Option<Bitmap<Acl>>,
    ) -> Value<'static, FileNodeProperty, FileNodeValue>;
}

impl NodeValues for GroupwareResourceRef<'_> {
    fn name_value(&self) -> Value<'static, FileNodeProperty, FileNodeValue> {
        Value::Str(self.container_name().unwrap_or_default().to_string().into())
    }

    fn parent_value(&self) -> Value<'static, FileNodeProperty, FileNodeValue> {
        self.parent_id().map_or(Value::Null, |parent_id| {
            Value::Element(FileNodeValue::Id(parent_id.into()))
        })
    }

    fn share_with(
        &self,
        rights: Option<Bitmap<Acl>>,
    ) -> Value<'static, FileNodeProperty, FileNodeValue> {
        let acls = self.acls();
        if !acls.is_empty() && rights.is_none_or(|rights| rights.contains(Acl::Share)) {
            JmapRights::grants_value::<file_node::FileNode>(acls)
        } else {
            Value::Null
        }
    }
}
