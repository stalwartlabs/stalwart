/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jmap_proto::{
    error::set::SetError,
    object::metadata::{MetadataProperty, MetadataRoot},
};
use jmap_tools::{Element, JsonPointer, JsonPointerItem, Key, Null, Property, Value};
use std::{cmp::Ordering, mem};
use types::metadata::{EncodedJson, JsonError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum PatchMode {
    Create,
    #[default]
    Update,
}

#[derive(Debug, Default)]
pub struct MetadataPatches {
    mode: PatchMode,
    pub(super) patches: Vec<Patch>,
}

#[derive(Debug)]
pub(super) struct Patch {
    pub key: PatchKey,
    pub value: PatchValue,
}

#[derive(Debug)]
pub(super) struct PatchKey {
    pub root: MetadataRoot,
    pub namespace: Option<String>,
    pub pointer: JsonPointer<Null>,
}

#[derive(Debug)]
pub(super) enum PatchValue {
    Remove,
    Set(Result<EncodedJson, InvalidValue>),
    Replace(Vec<Member>),
    Clear,
}

#[derive(Debug)]
pub(super) struct Member {
    pub namespace: String,
    pub value: Result<EncodedJson, InvalidValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct InvalidValue {
    pub error: JsonError,
    pub depth: u32,
}

pub(super) trait EncodeValue {
    fn encode_json(&self) -> Result<EncodedJson, InvalidValue>;

    fn nested_depth(&self, nesting: u32) -> u32;

    fn depth(&self) -> u32 {
        self.nested_depth(0)
    }
}

trait RootError {
    fn error<P: MetadataProperty>(self, description: &'static str) -> SetError<P>;

    fn namespace_error<P: MetadataProperty>(
        self,
        namespace: &str,
        description: &'static str,
    ) -> SetError<P>;
}

const MAX_VALUE_NESTING: u32 = 128;
const UNSUPPORTED: &str = "Metadata is not supported on this object.";

impl MetadataPatches {
    pub fn for_create() -> Self {
        MetadataPatches {
            mode: PatchMode::Create,
            patches: Vec::new(),
        }
    }

    pub fn for_update() -> Self {
        MetadataPatches {
            mode: PatchMode::Update,
            patches: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.patches.is_empty()
    }

    pub fn has_shared(&self) -> bool {
        self.has_root(MetadataRoot::Shared)
    }

    pub fn has_private(&self) -> bool {
        self.has_root(MetadataRoot::Private)
    }

    pub(super) fn creates_without_shared(&self) -> bool {
        self.mode == PatchMode::Create
            && self
                .patches
                .iter()
                .all(|patch| patch.key.root != MetadataRoot::Shared || patch.value.is_removal())
    }

    fn has_root(&self, root: MetadataRoot) -> bool {
        self.patches.iter().any(|patch| patch.key.root == root)
    }

    pub(super) fn reject_unsupported<P, E>(object: &Value<'_, P, E>) -> Result<(), SetError<P>>
    where
        P: MetadataProperty,
        E: Element<Property = P>,
    {
        if !P::has_metadata(object) {
            return Ok(());
        }
        Err(SetError::invalid_properties()
            .with_properties(
                object
                    .as_object()
                    .into_iter()
                    .flat_map(|object| object.keys())
                    .filter_map(|key| key.as_property())
                    .filter(|property| property.metadata_root().is_some())
                    .cloned(),
            )
            .with_description(UNSUPPORTED))
    }

    pub(super) fn extract<P, E>(
        mut self,
        object: &mut Value<'_, P, E>,
    ) -> Result<Option<Self>, SetError<P>>
    where
        P: MetadataProperty,
        E: Element<Property = P>,
    {
        if !P::has_metadata(object) {
            return Ok(None);
        }
        let Value::Object(object) = object else {
            return Ok(None);
        };
        let entries = mem::take(object.as_mut_vec());
        let remaining = object.as_mut_vec();
        remaining.reserve(entries.len());
        for (key, value) in entries {
            match key {
                Key::Property(property) if property.metadata_root().is_some() => {
                    self.push(&property, value)?
                }
                key => remaining.push((key, value)),
            }
        }
        Ok(Some(self))
    }

    pub fn push<P, E>(&mut self, property: &P, value: Value<'_, P, E>) -> Result<(), SetError<P>>
    where
        P: MetadataProperty,
        E: Element<Property = P>,
    {
        let key = if let Some(root) = property.as_metadata_root() {
            PatchKey::root(root)
        } else if let Some((root, pointer)) = property.metadata_pointer() {
            PatchKey::parse(root, pointer)?
        } else {
            return Err(SetError::invalid_properties()
                .with_property(property.clone())
                .with_description("Not a metadata property."));
        };
        let root = key.root;

        let value = match (key.namespace.as_deref(), value) {
            (None, Value::Null) if self.mode == PatchMode::Create => {
                return Err(root.error("Metadata must be an object on create."));
            }
            (None, Value::Null) => PatchValue::Replace(Vec::new()),
            (None, Value::Object(members)) => {
                let mut namespaces = Vec::with_capacity(members.len());
                for (namespace, value) in members.into_vec() {
                    let namespace = namespace.to_string().into_owned();
                    if !value.is_object() {
                        return Err(
                            root.namespace_error(&namespace, "Namespace values must be objects.")
                        );
                    }
                    namespaces.push(Member {
                        value: value.encode_json(),
                        namespace,
                    });
                }
                PatchValue::Replace(namespaces)
            }
            (None, _) => return Err(root.error("Metadata must be an object.")),
            (Some(_), _) if self.mode == PatchMode::Create => {
                return Err(root.error("Metadata patches are not allowed on create."));
            }
            (Some(_), Value::Null) => PatchValue::Remove,
            (Some(namespace), value) if key.pointer.is_empty() && !value.is_object() => {
                return Err(root.namespace_error(namespace, "Namespace values must be objects."));
            }
            (Some(_), value) => PatchValue::Set(value.encode_json()),
        };

        self.patches.push(Patch { key, value });
        Ok(())
    }
}

impl PatchValue {
    pub(super) fn is_removal(&self) -> bool {
        match self {
            PatchValue::Remove | PatchValue::Clear => true,
            PatchValue::Replace(members) => members.is_empty(),
            PatchValue::Set(_) => false,
        }
    }
}

impl PatchKey {
    fn root(root: MetadataRoot) -> Self {
        PatchKey {
            root,
            namespace: None,
            pointer: JsonPointer::new(Vec::new()),
        }
    }

    fn parse<P: MetadataProperty>(
        root: MetadataRoot,
        pointer: &JsonPointer<P>,
    ) -> Result<Self, SetError<P>> {
        let mut segments = pointer.as_slice().iter().skip(1).map(|item| match item {
            JsonPointerItem::Key(key) => Ok(key.to_string().into_owned()),
            _ => Err(SetError::invalid_patch()
                .with_property(Key::Owned(pointer.to_string()))
                .with_description(format!(
                    "Invalid {} patch pointer {pointer}.",
                    root.as_str()
                ))),
        });
        let namespace = segments.next().transpose()?;
        let items = segments
            .map(|segment| segment.map(|segment| JsonPointerItem::Key(Key::Owned(segment))))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(PatchKey {
            root,
            namespace,
            pointer: JsonPointer::new(items),
        })
    }

    pub fn cmp_path(&self, other: &Self) -> Ordering {
        self.root
            .cmp(&other.root)
            .then_with(|| self.namespace.cmp(&other.namespace))
            .then_with(|| self.pointer.cmp(&other.pointer))
    }

    pub fn is_prefix_of(&self, other: &Self) -> bool {
        self.root == other.root
            && match (&self.namespace, &other.namespace) {
                (None, _) => true,
                (Some(namespace), Some(other_namespace)) => {
                    namespace == other_namespace
                        && other
                            .pointer
                            .as_slice()
                            .starts_with(self.pointer.as_slice())
                }
                (Some(_), None) => false,
            }
    }

    pub fn is_deep(&self) -> bool {
        !self.pointer.is_empty()
    }

    pub fn to_path(&self) -> String {
        let mut path = JsonPointer::<Null>::encode(
            [self.root.as_str()]
                .into_iter()
                .chain(self.namespace.as_deref()),
        );
        if !self.pointer.is_empty() {
            path.push('/');
            path.push_str(&self.pointer.to_string());
        }
        path
    }
}

impl<P: Property, E: Element<Property = P>> EncodeValue for Value<'_, P, E> {
    fn encode_json(&self) -> Result<EncodedJson, InvalidValue> {
        EncodedJson::encode(self).map_err(|error| InvalidValue {
            error,
            depth: self.depth(),
        })
    }

    fn nested_depth(&self, nesting: u32) -> u32 {
        if nesting >= MAX_VALUE_NESTING {
            return nesting;
        }
        match self {
            Value::Object(object) => {
                1 + object
                    .values()
                    .map(|value| value.nested_depth(nesting + 1))
                    .max()
                    .unwrap_or_default()
            }
            Value::Array(items) => items
                .iter()
                .map(|value| value.nested_depth(nesting + 1))
                .max()
                .unwrap_or_default(),
            _ => 0,
        }
    }
}

impl RootError for MetadataRoot {
    fn error<P: MetadataProperty>(self, description: &'static str) -> SetError<P> {
        SetError::invalid_properties()
            .with_property(P::from_metadata_root(self))
            .with_description(description)
    }

    fn namespace_error<P: MetadataProperty>(
        self,
        namespace: &str,
        description: &'static str,
    ) -> SetError<P> {
        SetError::invalid_properties()
            .with_property(Key::Owned(self.namespace_path(namespace)))
            .with_description(description)
    }
}
