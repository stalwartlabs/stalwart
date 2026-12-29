/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::get::my_rights;
use crate::api::acl::JmapRights;
use common::storage::{
    dav::{FILE_KIND_DIRECTORY, FILE_KIND_FILE, FILE_KIND_SYMLINK},
    parent_ref::ParentRef,
};
use groupware::file::{
    FileNode, FileNodeContent, FileNodeRole, FileProperties,
    symlink::{SymlinkTargetBuilder, symlink_target_elements},
    write::FileName,
};
use jmap_proto::{
    error::set::SetError,
    object::{
        IdValue,
        file_node::{self, FileNodeNodeType, FileNodeProperty, FileNodeValue},
    },
    references::resolve::ResolveCreatedReference,
    request::MaybeInvalid,
};
use jmap_tools::{JsonPointerItem, Key, Value};
use std::borrow::Cow;
use store::write::now;
use types::{
    acl::{Acl, AclGrant},
    blob::BlobId,
    blob_hash::BlobHash,
    id::Id,
    media_type,
};
use utils::map::bitmap::Bitmap;

#[derive(Debug, Default)]
pub(super) struct NodePatch {
    pub name: Option<String>,
    pub parent: Option<ParentRef>,
    pub kind: Option<u8>,
    pub blob_id: Option<Option<BlobId>>,
    pub target: Option<Option<String>>,
    pub size: Option<u64>,
    pub media_type: Option<Option<String>>,
    pub executable: Option<Option<bool>>,
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub accessed: Option<i64>,
    pub role: Option<Option<FileNodeRole>>,
    pub subscribed: Option<Option<bool>>,
    pub acls: Option<Option<Vec<AclGrant>>>,
    pub my_rights: Option<Value<'static, FileNodeProperty, FileNodeValue>>,
    pub server_created: bool,
    pub server_modified: bool,
    pub server_accessed: bool,
}

const BLOB_NOT_DEFINED: &str = "blobId is only defined for File nodes.";

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct PatchEffects {
    pub renamed: bool,
    pub moved: bool,
    pub content: bool,
    pub acls: bool,
    pub role: bool,
    pub subscription: bool,
}

impl PatchEffects {
    pub fn changes_paths_or_rights(&self) -> bool {
        self.renamed || self.moved || self.acls
    }

    pub fn changes_node(&self) -> bool {
        self.renamed || self.moved || self.content || self.acls || self.role
    }
}

pub(super) struct ResolvedBlob {
    pub hash: BlobHash,
    pub size: u32,
}

impl NodePatch {
    pub fn parse<R: ResolveCreatedReference<FileNodeProperty, FileNodeValue>>(
        expected_id: Option<Id>,
        updates: Value<'_, FileNodeProperty, FileNodeValue>,
        node: &FileNode,
        is_create: bool,
        resolver: &R,
    ) -> Result<Self, SetError<FileNodeProperty>> {
        let mut patch = NodePatch::default();
        let mut invalid_blob = None;

        for (property, mut value) in updates.into_expanded_object() {
            let Key::Property(property) = property else {
                return Err(SetError::invalid_properties()
                    .with_property(property.to_owned())
                    .with_description("Invalid property."));
            };

            resolver.resolve_self_references(&mut value, 0, false)?;

            match (property, value) {
                (FileNodeProperty::Name, Value::Str(value)) => {
                    if is_create || value != node.name {
                        let name = FileName::new(&value);
                        name.validate()
                            .map_err(|err| invalid(FileNodeProperty::Name, err.description()))?;
                        if !name.is_normalized() {
                            return Err(invalid(
                                FileNodeProperty::Name,
                                "Name is not in Unicode Normalization Form C.",
                            ));
                        }
                    }
                    patch.name = Some(value.into_owned());
                }
                (FileNodeProperty::ParentId, Value::Element(FileNodeValue::Id(value))) => {
                    patch.parent = Some(ParentRef::from_id(value));
                }
                (FileNodeProperty::ParentId, Value::Null) => {
                    patch.parent = Some(ParentRef::ROOT);
                }
                (FileNodeProperty::Type, Value::Str(value)) => {
                    let kind = FileNodeNodeType::parse(&value)
                        .map(NodeKind::kind_id)
                        .ok_or_else(|| invalid(FileNodeProperty::Type, "Unsupported @type."))?;
                    if !is_create && kind != node.kind_id() {
                        return Err(invalid(
                            FileNodeProperty::Type,
                            "@type is immutable after creation.",
                        ));
                    }
                    patch.kind = Some(kind);
                }
                (FileNodeProperty::BlobId, Value::Element(FileNodeValue::BlobId(value))) => {
                    patch.blob_id = Some(Some(*value));
                }
                (FileNodeProperty::BlobId, Value::Str(value)) => {
                    invalid_blob = Some(value.into_owned());
                }
                (FileNodeProperty::BlobId, Value::Null) => {
                    patch.blob_id = Some(None);
                }
                (FileNodeProperty::Target, Value::Array(elements)) => {
                    let mut builder = SymlinkTargetBuilder::with_capacity(
                        elements
                            .iter()
                            .map(|e| e.as_str().map_or(0, |s| s.len() + 1))
                            .sum(),
                    );
                    for element in elements {
                        let Value::Str(element) = element else {
                            return Err(invalid(
                                FileNodeProperty::Target,
                                "target elements must be strings.",
                            ));
                        };
                        builder
                            .push(&element)
                            .map_err(|err| invalid(FileNodeProperty::Target, err.description()))?;
                    }
                    patch.target =
                        Some(Some(builder.build().map_err(|err| {
                            invalid(FileNodeProperty::Target, err.description())
                        })?));
                }
                (FileNodeProperty::Target, Value::Null) => {
                    patch.target = Some(None);
                }
                (FileNodeProperty::Size, Value::Number(value))
                    if let Some(size) = value.as_u64() =>
                {
                    patch.size = Some(size);
                }
                (FileNodeProperty::Size, Value::Null) => {}
                (FileNodeProperty::MediaType, Value::Str(value)) => {
                    if !media_type::is_valid_media_type(&value) {
                        return Err(invalid(
                            FileNodeProperty::MediaType,
                            "mediaType is not a valid media type.",
                        ));
                    }
                    patch.media_type = Some(Some(value.into_owned()));
                }
                (FileNodeProperty::MediaType, Value::Null) => {
                    patch.media_type = Some(None);
                }
                (FileNodeProperty::Executable, Value::Bool(value)) => {
                    patch.executable = Some(Some(value));
                }
                (FileNodeProperty::Executable, Value::Null) => {
                    patch.executable = Some(None);
                }
                (FileNodeProperty::Created, Value::Element(FileNodeValue::Date(value))) => {
                    patch.created = Some(value.timestamp());
                }
                (FileNodeProperty::Created, Value::Null) => {
                    patch.created = Some(now() as i64);
                    patch.server_created = true;
                }
                (FileNodeProperty::Modified, Value::Element(FileNodeValue::Date(value))) => {
                    patch.modified = Some(value.timestamp());
                }
                (FileNodeProperty::Modified, Value::Null) => {
                    patch.modified = Some(now() as i64);
                    patch.server_modified = true;
                }
                (FileNodeProperty::Accessed, Value::Element(FileNodeValue::Date(value))) => {
                    patch.accessed = Some(value.timestamp());
                }
                (FileNodeProperty::Accessed, Value::Null) => {
                    patch.accessed = Some(now() as i64);
                    patch.server_accessed = true;
                }
                (FileNodeProperty::Role, Value::Str(value)) => {
                    patch.role =
                        Some(Some(FileNodeRole::parse(&value).ok_or_else(|| {
                            invalid(FileNodeProperty::Role, "Unsupported role.")
                        })?));
                }
                (FileNodeProperty::Role, Value::Null) => {
                    patch.role = Some(None);
                }
                (FileNodeProperty::IsSubscribed, Value::Bool(value)) => {
                    patch.subscribed = Some(Some(value));
                }
                (FileNodeProperty::IsSubscribed, Value::Null) => {
                    patch.subscribed = Some(None);
                }
                (FileNodeProperty::ShareWith, Value::Null) => {
                    patch.acls = Some(None);
                }
                (FileNodeProperty::ShareWith, value) => {
                    patch.acls = Some(Some(JmapRights::acl_set::<file_node::FileNode>(value)?));
                }
                (FileNodeProperty::Pointer(pointer), value)
                    if matches!(
                        pointer.first(),
                        Some(JsonPointerItem::Key(Key::Property(
                            FileNodeProperty::ShareWith
                        )))
                    ) =>
                {
                    let mut pointer = pointer.iter();
                    pointer.next();
                    let current = match patch.acls.take() {
                        Some(acls) => acls.unwrap_or_default(),
                        None => node.acls.clone(),
                    };
                    patch.acls = Some(Some(JmapRights::acl_patch::<file_node::FileNode>(
                        current, pointer, value,
                    )?));
                }
                (FileNodeProperty::Id, value) => {
                    if !expected_id.is_some_and(|expected| value.is_id(expected)) {
                        return Err(invalid(
                            FileNodeProperty::Id,
                            "The id property is immutable.",
                        ));
                    }
                }
                (FileNodeProperty::Changed, Value::Element(FileNodeValue::Date(value)))
                    if !is_create && value.timestamp() == node.changed => {}
                (FileNodeProperty::Changed, _) => {
                    return Err(invalid(
                        FileNodeProperty::Changed,
                        "changed is server-set and not settable by clients.",
                    ));
                }
                (FileNodeProperty::MyRights, value @ Value::Object(_)) if !is_create => {
                    patch.my_rights = Some(value.into_owned());
                }
                (FileNodeProperty::MyRights, Value::Null) => {
                    patch.my_rights = Some(Value::Null);
                }
                (property, _) => {
                    return Err(invalid(property, "Field could not be set."));
                }
            }
        }

        match invalid_blob {
            None => Ok(patch),
            Some(blob_id) if patch.kind.unwrap_or_else(|| node.kind_id()) == FILE_KIND_FILE => {
                Err(SetError::missing_blob(MaybeInvalid::Invalid(blob_id)))
            }
            Some(_) => Err(invalid(FileNodeProperty::BlobId, BLOB_NOT_DEFINED)),
        }
    }

    pub fn repeats_rights(&self, rights: impl FnOnce() -> Option<Bitmap<Acl>>) -> bool {
        let Some(Value::Object(requested)) = &self.my_rights else {
            return true;
        };
        my_rights(rights()).as_object().is_some_and(|current| {
            current.len() == requested.len()
                && requested
                    .iter()
                    .all(|(key, value)| current.get(key) == Some(value))
        })
    }

    pub fn echoes_type(&self) -> bool {
        match &self.media_type {
            Some(Some(media_type)) => {
                media_type::media_type_essence(media_type).as_deref() != Some(media_type.as_str())
            }
            Some(None) | None => true,
        }
    }

    pub fn blob_to_resolve(&self, node: &FileNode) -> Option<&BlobId> {
        self.blob_id
            .as_ref()
            .and_then(Option::as_ref)
            .filter(|blob_id| {
                self.kind.unwrap_or_else(|| node.kind_id()) == FILE_KIND_FILE
                    && (blob_id.section.is_some()
                        || node
                            .file()
                            .is_none_or(|file| file.blob_hash != blob_id.hash))
            })
    }

    pub fn apply(
        self,
        node: &mut FileNode,
        blob: Option<ResolvedBlob>,
        personal_id: u32,
    ) -> Result<PatchEffects, SetError<FileNodeProperty>> {
        let mut effects = PatchEffects::default();
        let kind = self.kind.unwrap_or_else(|| node.kind_id());

        if kind != FILE_KIND_FILE {
            if matches!(self.blob_id, Some(Some(_))) {
                return Err(invalid(FileNodeProperty::BlobId, BLOB_NOT_DEFINED));
            } else if self.size.is_some() {
                return Err(invalid(
                    FileNodeProperty::Size,
                    "size is only defined for File nodes.",
                ));
            } else if matches!(self.media_type, Some(Some(_))) {
                return Err(invalid(
                    FileNodeProperty::MediaType,
                    "mediaType is only defined for File nodes.",
                ));
            } else if matches!(self.executable, Some(Some(_))) {
                return Err(invalid(
                    FileNodeProperty::Executable,
                    "executable is only defined for File nodes.",
                ));
            }
        }
        if kind != FILE_KIND_SYMLINK && matches!(self.target, Some(Some(_))) {
            return Err(invalid(
                FileNodeProperty::Target,
                "target is only defined for SymLink nodes.",
            ));
        }
        if kind != FILE_KIND_DIRECTORY {
            if matches!(self.role, Some(Some(_))) {
                return Err(invalid(
                    FileNodeProperty::Role,
                    "role is only defined for Directory nodes.",
                ));
            } else if matches!(self.subscribed, Some(Some(_))) {
                return Err(invalid(
                    FileNodeProperty::IsSubscribed,
                    "isSubscribed is only defined for Directory nodes.",
                ));
            } else if matches!(self.acls, Some(Some(_))) {
                return Err(invalid(
                    FileNodeProperty::ShareWith,
                    "shareWith is only defined for Directory nodes.",
                ));
            } else if self
                .my_rights
                .as_ref()
                .is_some_and(|value| !matches!(value, Value::Null))
            {
                return Err(invalid(
                    FileNodeProperty::MyRights,
                    "myRights is only defined for Directory nodes.",
                ));
            }
        } else if matches!(self.my_rights, Some(Value::Null)) {
            return Err(invalid(
                FileNodeProperty::MyRights,
                "myRights is server-set and not settable by clients.",
            ));
        }

        match kind {
            FILE_KIND_FILE => {
                if matches!(self.blob_id, Some(None)) {
                    return Err(invalid(
                        FileNodeProperty::BlobId,
                        "blobId cannot be null for File nodes.",
                    ));
                }
                let mut file = match std::mem::take(&mut node.content) {
                    FileNodeContent::File(file) => file,
                    _ => FileProperties::default(),
                };
                if let Some(blob) = blob {
                    file.blob_hash = blob.hash;
                    file.size = blob.size;
                    effects.content = true;
                } else if file.blob_hash.is_empty() {
                    return Err(invalid(
                        FileNodeProperty::BlobId,
                        "blobId is required for File nodes.",
                    ));
                }
                if let Some(size) = self.size
                    && size != file.size as u64
                {
                    return Err(invalid(
                        FileNodeProperty::Size,
                        "size does not match the size of the blob.",
                    ));
                }
                if let Some(media_type) = self.media_type {
                    effects.content |= file.media_type != media_type;
                    file.media_type = media_type;
                }
                if let Some(executable) = self.executable {
                    let executable = executable.unwrap_or(false);
                    effects.content |= file.executable != executable;
                    file.executable = executable;
                }
                node.content = FileNodeContent::File(file);
            }
            FILE_KIND_SYMLINK => match self.target {
                Some(Some(target)) => {
                    effects.content |= node.symlink_target() != Some(target.as_str());
                    node.content = FileNodeContent::Symlink(target);
                }
                Some(None) => {
                    return Err(invalid(
                        FileNodeProperty::Target,
                        "target cannot be null for SymLink nodes.",
                    ));
                }
                None if node.symlink_target().is_none() => {
                    return Err(invalid(
                        FileNodeProperty::Target,
                        "target is required for SymLink nodes.",
                    ));
                }
                None => {}
            },
            _ => {
                node.content = FileNodeContent::Directory;
                if let Some(role) = self.role {
                    effects.role = node.role() != role;
                    node.set_role(role);
                }
            }
        }

        if let Some(name) = self.name
            && name != node.name
        {
            node.name = name;
            effects.renamed = true;
        }
        if let Some(parent) = self.parent {
            effects.moved = parent != ParentRef::from_stored(node.parent_id) || parent.is_pending();
            node.parent_id = parent.as_stored();
        }
        if let Some(created) = self.created {
            effects.content |= node.created != created;
            node.created = created;
        }
        if let Some(modified) = self.modified {
            effects.content |= node.modified != modified;
            node.modified = modified;
        }
        if let Some(accessed) = self.accessed {
            effects.content |= node.accessed != accessed;
            node.accessed = accessed;
        }
        if kind == FILE_KIND_DIRECTORY {
            if let Some(subscribed) = self.subscribed.map(|subscribed| subscribed.unwrap_or(true))
                && node.is_subscribed(personal_id) != subscribed
            {
                node.set_subscribed(personal_id, subscribed);
                effects.subscription = true;
            }
            if let Some(acls) = self.acls {
                let acls = acls.unwrap_or_default();
                effects.acls = node.acls != acls;
                node.acls = acls;
            }
        }

        if node.name.is_empty() {
            return Err(invalid(FileNodeProperty::Name, "Missing name."));
        }

        Ok(effects)
    }
}

pub(super) trait NodePlacement {
    fn target_parent(&self) -> Option<Option<ParentRef>>;

    fn target_folder(&self) -> Option<u32> {
        self.target_parent().flatten()?.document_id()
    }
}

impl NodePlacement for Value<'_, FileNodeProperty, FileNodeValue> {
    fn target_parent(&self) -> Option<Option<ParentRef>> {
        self.as_object()?
            .get(&Key::Property(FileNodeProperty::ParentId))
            .map(|parent| match parent {
                Value::Null => Some(ParentRef::Root),
                Value::Element(FileNodeValue::Id(parent_id)) => {
                    Some(ParentRef::from_id(*parent_id))
                }
                _ => None,
            })
    }
}

pub(super) trait NodeKind {
    fn kind_id(self) -> u8;
    fn from_kind_id(kind: u8) -> Self;
}

impl NodeKind for FileNodeNodeType {
    fn kind_id(self) -> u8 {
        match self {
            FileNodeNodeType::File => FILE_KIND_FILE,
            FileNodeNodeType::Directory => FILE_KIND_DIRECTORY,
            FileNodeNodeType::SymLink => FILE_KIND_SYMLINK,
        }
    }

    fn from_kind_id(kind: u8) -> Self {
        match kind {
            FILE_KIND_FILE => FileNodeNodeType::File,
            FILE_KIND_SYMLINK => FileNodeNodeType::SymLink,
            _ => FileNodeNodeType::Directory,
        }
    }
}

pub(super) fn target_value(target: &str) -> Value<'static, FileNodeProperty, FileNodeValue> {
    Value::Array(
        symlink_target_elements(target)
            .map(|element| Value::Str(Cow::Owned(element.to_string())))
            .collect(),
    )
}

pub(super) fn invalid(
    property: FileNodeProperty,
    description: &'static str,
) -> SetError<FileNodeProperty> {
    SetError::invalid_properties()
        .with_property(property)
        .with_description(description)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap/src/file/node/tests.rs"]
mod tests;
