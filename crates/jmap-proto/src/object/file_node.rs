/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    object::{
        AnyId, JmapObject, JmapObjectId, JmapRight, JmapSharedObject,
        metadata::{MetadataFilter, MetadataProperty, MetadataRoot},
        parse_ref,
        pointer::PointerProperty,
    },
    request::{MaybeInvalid, deserialize::DeserializeArguments},
    types::date::UTCDate,
};
use jmap_tools::{Element, JsonPointer, Key, PointerDepth, Property};
use serde::{Serialize, Serializer};
use std::{
    borrow::Cow,
    fmt::{self, Display},
    str::FromStr,
};
use types::{acl::Acl, blob::BlobId, id::Id, text::Text};
use utils::{glob::GlobPattern, text::CowStr};

#[derive(Debug, Clone, Default)]
pub struct FileNode;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileNodeProperty {
    Id,
    ParentId,
    BlobId,
    Size,
    Name,
    Type,
    MediaType,
    Target,
    Created,
    Modified,
    Accessed,
    Changed,
    Executable,
    Role,
    MyRights,
    ShareWith,
    IsSubscribed,
    Metadata,
    PrivateMetadata,

    IdValue(Id),
    Rights(FileNodeRight),
    Pointer(JsonPointer<FileNodeProperty>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileNodeRight {
    MayRead,
    MayAddChildren,
    MayRename,
    MayDelete,
    MayModifyContent,
    MayShare,
    MaySetMetadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileNodeNodeType {
    File,
    Directory,
    SymLink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileNodeRole {
    Root,
    Home,
    Temp,
    Trash,
    Documents,
    Downloads,
    Music,
    Pictures,
    Videos,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileNodeValue {
    Id(Id),
    Date(UTCDate),
    BlobId(Box<BlobId>),
    IdReference(String),
}

const _: () = assert!(size_of::<FileNodeValue>() <= 24);

property_names!(FileNodeProperty {
    "id" => Id,
    "parentId" => ParentId,
    "blobId" => BlobId,
    "size" => Size,
    "name" => Name,
    "@type" => Type,
    "mediaType" => MediaType,
    "target" => Target,
    "created" => Created,
    "modified" => Modified,
    "accessed" => Accessed,
    "changed" => Changed,
    "executable" => Executable,
    "role" => Role,
    "myRights" => MyRights,
    "shareWith" => ShareWith,
    "isSubscribed" => IsSubscribed,
    "metadata" => Metadata,
    "privateMetadata" => PrivateMetadata,
    rights FileNodeRight {
        "mayRead" => MayRead,
        "mayAddChildren" => MayAddChildren,
        "mayRename" => MayRename,
        "mayDelete" => MayDelete,
        "mayModifyContent" => MayModifyContent,
        "mayShare" => MayShare,
        "maySetMetadata" => MaySetMetadata,
    }
    dynamic {
        IdValue(id) => Text::Id(*id),
        Pointer(pointer) => Text::Display(pointer),
    }
});

shared_property!(FileNodeProperty, FileNodeRight);

static_names!(FileNodeNodeType {
    "File" => File,
    "Directory" => Directory,
    "SymLink" => SymLink,
});

impl FromStr for FileNodeNodeType {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        FileNodeNodeType::parse(s).ok_or(())
    }
}

impl Display for FileNodeNodeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for FileNodeNodeType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

static_names!(FileNodeRole {
    "root" => Root,
    "home" => Home,
    "temp" => Temp,
    "trash" => Trash,
    "documents" => Documents,
    "downloads" => Downloads,
    "music" => Music,
    "pictures" => Pictures,
    "videos" => Videos,
});

impl FromStr for FileNodeRole {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        FileNodeRole::parse(s).ok_or(())
    }
}

impl Display for FileNodeRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Element for FileNodeValue {
    type Property = FileNodeProperty;

    fn try_parse<P>(key: &Key<'_, Self::Property>, value: &str) -> Option<Self> {
        if let Key::Property(prop) = key {
            match prop.patch_or_prop() {
                FileNodeProperty::Id | FileNodeProperty::ParentId => {
                    parse_ref(value, FileNodeValue::Id, FileNodeValue::IdReference)
                }
                FileNodeProperty::BlobId => parse_ref(
                    value,
                    |id| FileNodeValue::BlobId(Box::new(id)),
                    FileNodeValue::IdReference,
                ),
                FileNodeProperty::Created
                | FileNodeProperty::Modified
                | FileNodeProperty::Accessed
                | FileNodeProperty::Changed => {
                    UTCDate::from_str(value).ok().map(FileNodeValue::Date)
                }
                _ => None,
            }
        } else {
            None
        }
    }

    value_text!(Date);
}

impl FileNodeValue {
    pub fn text(&self) -> Text<'_> {
        match self {
            FileNodeValue::Id(id) => Text::Id(*id),
            FileNodeValue::Date(utcdate) => Text::Display(utcdate),
            FileNodeValue::BlobId(blob_id) => Text::Display(blob_id),
            FileNodeValue::IdReference(r) => Text::Reference(r),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct FileNodeSetArguments {
    pub on_destroy_remove_children: Option<bool>,
    pub on_exists: OnExists,
    pub compare_case_insensitively: Option<bool>,
}

pub type FileNodeCopyArguments = FileNodeSetArguments;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OnExists {
    #[default]
    Reject,
    Replace,
    Rename,
}

impl<'de> serde::Deserialize<'de> for OnExists {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let Some(value) = Option::<CowStr<'_>>::deserialize(deserializer)? else {
            return Ok(OnExists::Reject);
        };
        hashify::fnc_map!(value.0.as_bytes(),
            b"replace" => Ok(OnExists::Replace),
            b"rename" => Ok(OnExists::Rename),
            _ => Err(serde::de::Error::custom(format!(
                "Invalid onExists value: {:?}",
                value.0
            )))
        )
    }
}

impl<'x> DeserializeArguments<'x> for FileNodeSetArguments {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'x>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"onDestroyRemoveChildren" => {
                self.on_destroy_remove_children = map.next_value()?;
            },
            b"onExists" => {
                self.on_exists = map.next_value()?;
            },
            b"compareCaseInsensitively" => {
                self.compare_case_insensitively = map.next_value()?;
            },
            _ => {
                let _ = map.next_value::<serde::de::IgnoredAny>()?;
            }
        );

        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct FileNodeGetArguments {
    pub fetch_parents: Option<bool>,
}

impl<'x> DeserializeArguments<'x> for FileNodeGetArguments {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'x>,
    {
        if key == "fetchParents" {
            self.fetch_parents = map.next_value()?;
        } else {
            let _ = map.next_value::<serde::de::IgnoredAny>()?;
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct FileNodeQueryArguments {
    pub depth: Option<u32>,
}

impl<'x> DeserializeArguments<'x> for FileNodeQueryArguments {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'x>,
    {
        if key == "depth" {
            self.depth = map.next_value()?;
        } else {
            let _ = map.next_value::<serde::de::IgnoredAny>()?;
        }

        Ok(())
    }
}

impl JmapObject for FileNode {
    type Property = FileNodeProperty;

    type Element = FileNodeValue;

    type Id = Id;

    type Filter = FileNodeFilter;

    type Comparator = FileNodeComparator;

    type GetArguments = FileNodeGetArguments;

    type SetArguments<'de> = FileNodeSetArguments;

    type QueryArguments = FileNodeQueryArguments;

    type CopyArguments = FileNodeCopyArguments;

    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = FileNodeProperty::Id;
    const HAS_PARENT: bool = true;
}

impl JmapSharedObject for FileNode {
    type Right = FileNodeRight;

    const SHARE_WITH_PROPERTY: Self::Property = FileNodeProperty::ShareWith;
}

impl JmapRight for FileNodeRight {
    fn to_acl(&self) -> &'static [Acl] {
        match self {
            FileNodeRight::MayRead => &[Acl::Read, Acl::ReadItems],
            FileNodeRight::MayAddChildren => &[Acl::AddItems],
            FileNodeRight::MayRename => &[Acl::Modify],
            FileNodeRight::MayDelete => &[Acl::RemoveItems],
            FileNodeRight::MayModifyContent => &[Acl::ModifyItems],
            FileNodeRight::MayShare => &[Acl::Share],
            FileNodeRight::MaySetMetadata => &[Acl::ModifyMetadata],
        }
    }

    fn all_rights() -> &'static [Self] {
        Self::ALL
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileNodeFilter {
    IsTopLevel(bool),
    ParentId(MaybeInvalid<Id>),
    AncestorId(MaybeInvalid<Id>),
    DescendantId(MaybeInvalid<Id>),
    NodeType(String),
    Role(String),
    HasAnyRole(bool),
    BlobId(MaybeInvalid<BlobId>),
    IsExecutable(bool),
    CreatedBefore(UTCDate),
    CreatedAfter(UTCDate),
    ModifiedBefore(UTCDate),
    ModifiedAfter(UTCDate),
    AccessedBefore(UTCDate),
    AccessedAfter(UTCDate),
    MinSize(u64),
    MaxSize(u64),
    Name(String),
    NameMatch(GlobPattern),
    MediaType(String),
    MediaTypeMatch(GlobPattern),
    Text(String),
    Body(String),
    Metadata(MetadataFilter),
    _T(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileNodeComparator {
    Id,
    Name,
    Size,
    Created,
    Modified,
    MediaType,
    NodeType,
    Tree,
    _T(String),
}

impl<'de> DeserializeArguments<'de> for FileNodeFilter {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"isTopLevel" => {
                *self = FileNodeFilter::IsTopLevel(map.next_value()?);
            },
            b"parentId" => {
                *self = FileNodeFilter::ParentId(map.next_value()?);
            },
            b"ancestorId" => {
                *self = FileNodeFilter::AncestorId(map.next_value()?);
            },
            b"descendantId" => {
                *self = FileNodeFilter::DescendantId(map.next_value()?);
            },
            b"nodeType" => {
                *self = FileNodeFilter::NodeType(map.next_value()?);
            },
            b"role" => {
                *self = FileNodeFilter::Role(map.next_value()?);
            },
            b"hasAnyRole" => {
                *self = FileNodeFilter::HasAnyRole(map.next_value()?);
            },
            b"blobId" => {
                *self = FileNodeFilter::BlobId(map.next_value()?);
            },
            b"isExecutable" => {
                *self = FileNodeFilter::IsExecutable(map.next_value()?);
            },
            b"createdBefore" => {
                *self = FileNodeFilter::CreatedBefore(map.next_value()?);
            },
            b"createdAfter" => {
                *self = FileNodeFilter::CreatedAfter(map.next_value()?);
            },
            b"modifiedBefore" => {
                *self = FileNodeFilter::ModifiedBefore(map.next_value()?);
            },
            b"modifiedAfter" => {
                *self = FileNodeFilter::ModifiedAfter(map.next_value()?);
            },
            b"accessedBefore" => {
                *self = FileNodeFilter::AccessedBefore(map.next_value()?);
            },
            b"accessedAfter" => {
                *self = FileNodeFilter::AccessedAfter(map.next_value()?);
            },
            b"minSize" => {
                *self = FileNodeFilter::MinSize(map.next_value()?);
            },
            b"maxSize" => {
                *self = FileNodeFilter::MaxSize(map.next_value()?);
            },
            b"name" => {
                *self = FileNodeFilter::Name(map.next_value()?);
            },
            b"nameMatch" => {
                *self = FileNodeFilter::NameMatch(next_pattern(map)?);
            },
            b"mediaType" => {
                *self = FileNodeFilter::MediaType(map.next_value()?);
            },
            b"mediaTypeMatch" => {
                *self = FileNodeFilter::MediaTypeMatch(next_pattern(map)?);
            },
            b"body" => {
                *self = FileNodeFilter::Body(map.next_value()?);
            },
            b"text" => {
                *self = FileNodeFilter::Text(map.next_value()?);
            },
            _ => {
                *self = match MetadataFilter::try_deserialize(key, map)? {
                    Some(filter) => FileNodeFilter::Metadata(filter),
                    None => {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        FileNodeFilter::_T(key.to_string())
                    }
                };
            }
        );

        Ok(())
    }
}

fn next_pattern<'de, A>(map: &mut A) -> Result<GlobPattern, A::Error>
where
    A: serde::de::MapAccess<'de>,
{
    map.next_value::<CowStr<'_>>()
        .map(|pattern| GlobPattern::wildcards(&pattern.0))
}

impl<'de> DeserializeArguments<'de> for FileNodeComparator {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        if key == "property" {
            let value = map.next_value::<CowStr>()?.0;
            hashify::fnc_map!(value.as_bytes(),
                b"id" => {
                    *self = FileNodeComparator::Id;
                },
                b"name" => {
                    *self = FileNodeComparator::Name;
                },
                b"size" => {
                    *self = FileNodeComparator::Size;
                },
                b"created" => {
                    *self = FileNodeComparator::Created;
                },
                b"modified" => {
                    *self = FileNodeComparator::Modified;
                },
                b"mediaType" => {
                    *self = FileNodeComparator::MediaType;
                },
                b"nodeType" => {
                    *self = FileNodeComparator::NodeType;
                },
                b"tree" => {
                    *self = FileNodeComparator::Tree;
                },
                _ => {
                    *self = FileNodeComparator::_T(value.into_owned());
                }
            );
        } else {
            let _ = map.next_value::<serde::de::IgnoredAny>()?;
        }

        Ok(())
    }
}

impl Default for FileNodeFilter {
    fn default() -> Self {
        FileNodeFilter::_T("".to_string())
    }
}

impl Default for FileNodeComparator {
    fn default() -> Self {
        FileNodeComparator::_T("".to_string())
    }
}

impl From<Id> for FileNodeValue {
    fn from(id: Id) -> Self {
        FileNodeValue::Id(id)
    }
}

jmap_object_ids!(FileNodeValue { id Id blob BlobId reference IdReference });

impl FileNodeFilter {
    pub fn into_string(self) -> Cow<'static, str> {
        match self {
            FileNodeFilter::IsTopLevel(_) => "isTopLevel",
            FileNodeFilter::ParentId(_) => "parentId",
            FileNodeFilter::AncestorId(_) => "ancestorId",
            FileNodeFilter::DescendantId(_) => "descendantId",
            FileNodeFilter::NodeType(_) => "nodeType",
            FileNodeFilter::Role(_) => "role",
            FileNodeFilter::HasAnyRole(_) => "hasAnyRole",
            FileNodeFilter::BlobId(_) => "blobId",
            FileNodeFilter::IsExecutable(_) => "isExecutable",
            FileNodeFilter::CreatedBefore(_) => "createdBefore",
            FileNodeFilter::CreatedAfter(_) => "createdAfter",
            FileNodeFilter::ModifiedBefore(_) => "modifiedBefore",
            FileNodeFilter::ModifiedAfter(_) => "modifiedAfter",
            FileNodeFilter::AccessedBefore(_) => "accessedBefore",
            FileNodeFilter::AccessedAfter(_) => "accessedAfter",
            FileNodeFilter::MinSize(_) => "minSize",
            FileNodeFilter::MaxSize(_) => "maxSize",
            FileNodeFilter::Name(_) => "name",
            FileNodeFilter::NameMatch(_) => "nameMatch",
            FileNodeFilter::MediaType(_) => "mediaType",
            FileNodeFilter::MediaTypeMatch(_) => "mediaTypeMatch",
            FileNodeFilter::Text(_) => "text",
            FileNodeFilter::Body(_) => "body",
            FileNodeFilter::Metadata(filter) => filter.as_str(),
            FileNodeFilter::_T(s) => return s.into(),
        }
        .into()
    }
}

impl FileNodeComparator {
    pub fn as_str(&self) -> &str {
        match self {
            FileNodeComparator::Id => "id",
            FileNodeComparator::Name => "name",
            FileNodeComparator::Size => "size",
            FileNodeComparator::Created => "created",
            FileNodeComparator::Modified => "modified",
            FileNodeComparator::MediaType => "mediaType",
            FileNodeComparator::NodeType => "nodeType",
            FileNodeComparator::Tree => "tree",
            FileNodeComparator::_T(s) => s.as_ref(),
        }
    }
}

impl serde::Serialize for FileNodeComparator {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl Display for FileNodeProperty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_cow())
    }
}
