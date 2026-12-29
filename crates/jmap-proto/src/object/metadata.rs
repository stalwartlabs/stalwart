/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::object::pointer::PointerProperty;
use jmap_tools::{Element, JsonPointer, JsonPointerItem, Null, Property, Value};
use serde::de::{Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::{borrow::Cow, fmt, str::FromStr};
use types::metadata::{MetadataScope, Namespace};

#[derive(
    rkyv::Archive,
    rkyv::Serialize,
    rkyv::Deserialize,
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
)]
pub enum MetadataRoot {
    Shared,
    Private,
}

pub trait MetadataProperty: PointerProperty {
    fn as_metadata_root(&self) -> Option<MetadataRoot>;

    fn from_metadata_root(root: MetadataRoot) -> Self;

    fn from_metadata_selector(selector: &str) -> Option<Self> {
        MetadataRoot::from_selector(selector)
            .map(|_| Self::from_pointer(JsonPointer::parse(selector)))
    }

    fn metadata_pointer(&self) -> Option<(MetadataRoot, &JsonPointer<Self>)> {
        let pointer = self.as_pointer()?;
        let root = pointer.first()?.as_property_key()?.as_metadata_root()?;
        Some((root, pointer))
    }

    fn metadata_root(&self) -> Option<MetadataRoot> {
        self.as_metadata_root()
            .or_else(|| self.metadata_pointer().map(|(root, _)| root))
    }

    fn has_metadata<E: Element<Property = Self>>(object: &Value<'_, Self, E>) -> bool {
        object.as_object().is_some_and(|object| {
            object
                .keys()
                .any(|key| key.as_property().and_then(Self::metadata_root).is_some())
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Selection {
    #[default]
    None,
    All,
    Namespaces(Vec<Box<str>>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetadataSelection {
    pub shared: Selection,
    pub private: Selection,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MetadataPath {
    pub namespace: Box<str>,
    pub keys: Box<[Box<str>]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetadataFilter {
    Condition {
        root: MetadataRoot,
        path: MetadataPath,
        condition: MetadataCondition,
    },
    Invalid {
        root: MetadataRoot,
        name: &'static str,
        reason: &'static str,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetadataCondition {
    Exists,
    TextContains(String),
    TextEquals(String),
}

enum FilterArgument<'de> {
    String(Cow<'de, str>),
    TextMatch(Result<(MetadataPath, String), &'static str>),
    Other,
}

struct FilterArgumentVisitor;

static_names!(MetadataRoot {
    "metadata" => Shared,
    "privateMetadata" => Private,
});

impl MetadataRoot {
    pub fn from_selector(value: &str) -> Option<Self> {
        value
            .split_once('/')
            .and_then(|(root, _)| MetadataRoot::parse(root))
    }

    pub fn namespace_path(self, name: &str) -> String {
        JsonPointer::<Null>::encode([self.as_str(), name])
    }
}

impl From<MetadataRoot> for MetadataScope {
    fn from(root: MetadataRoot) -> Self {
        match root {
            MetadataRoot::Shared => MetadataScope::Shared,
            MetadataRoot::Private => MetadataScope::Private,
        }
    }
}

impl Selection {
    pub fn storable(mut self) -> Self {
        if let Selection::Namespaces(names) = &mut self {
            names.retain(|name| Namespace::parse(name).is_ok());
        }
        self
    }

    pub fn is_none(&self) -> bool {
        matches!(self, Selection::None)
    }

    pub fn contains(&self, namespace: &str) -> bool {
        match self {
            Selection::None => false,
            Selection::All => true,
            Selection::Namespaces(namespaces) => namespaces
                .binary_search_by(|ns| (**ns).cmp(namespace))
                .is_ok(),
        }
    }

    fn select_all(&mut self) {
        *self = Selection::All;
    }

    fn select_namespace(&mut self, namespace: Box<str>) {
        match self {
            Selection::None => *self = Selection::Namespaces(vec![namespace]),
            Selection::All => {}
            Selection::Namespaces(namespaces) => namespaces.push(namespace),
        }
    }

    fn normalize(&mut self) {
        if let Selection::Namespaces(namespaces) = self {
            namespaces.sort_unstable();
            namespaces.dedup();
        }
    }
}

impl MetadataSelection {
    pub fn all() -> Self {
        MetadataSelection {
            shared: Selection::All,
            private: Selection::All,
        }
    }

    pub fn is_none(&self) -> bool {
        self.shared.is_none() && self.private.is_none()
    }

    pub fn extract<P: MetadataProperty>(properties: &mut Vec<P>) -> trc::Result<Self> {
        let mut selection = MetadataSelection::default();
        let mut result = Ok(());

        properties.retain(|property| {
            if let Some(root) = property.as_metadata_root() {
                selection.root_mut(root).select_all();
                false
            } else if let Some((root, pointer)) = property.metadata_pointer() {
                match MetadataSelection::namespace(pointer) {
                    Ok(namespace) => selection.root_mut(root).select_namespace(namespace),
                    Err(err) => result = Err(err),
                }
                false
            } else {
                true
            }
        });

        result.map(|_| {
            selection.shared.normalize();
            selection.private.normalize();
            selection
        })
    }

    pub fn root(&self, root: MetadataRoot) -> &Selection {
        match root {
            MetadataRoot::Shared => &self.shared,
            MetadataRoot::Private => &self.private,
        }
    }

    fn root_mut(&mut self, root: MetadataRoot) -> &mut Selection {
        match root {
            MetadataRoot::Shared => &mut self.shared,
            MetadataRoot::Private => &mut self.private,
        }
    }

    fn namespace<P: Property>(pointer: &JsonPointer<P>) -> trc::Result<Box<str>> {
        let [_, namespace] = pointer.as_slice() else {
            return Err(trc::JmapEvent::InvalidArguments.into_err().details(format!(
                "Metadata subselector {pointer} must have exactly two segments"
            )));
        };
        let JsonPointerItem::Key(key) = namespace else {
            return Err(trc::JmapEvent::InvalidArguments
                .into_err()
                .details(format!("Invalid metadata subselector {pointer}")));
        };

        Ok(key.to_string().into())
    }
}

impl MetadataPath {
    fn unescape(segment: &str) -> Option<Box<str>> {
        if segment.contains('~') {
            JsonPointer::<Null>::unescape(segment).map(String::into_boxed_str)
        } else {
            Some(segment.into())
        }
    }
}

impl FromStr for MetadataPath {
    type Err = &'static str;

    fn from_str(path: &str) -> Result<Self, Self::Err> {
        let unescape =
            |segment| MetadataPath::unescape(segment).ok_or("invalid escape in metadata path");
        let (namespace, keys) = match path.split_once('/') {
            Some((namespace, keys)) => (namespace, keys.split('/').map(unescape).collect()),
            None => (path, Ok(Box::default())),
        };

        Ok(MetadataPath {
            namespace: unescape(namespace)?,
            keys: keys?,
        })
    }
}

impl MetadataFilter {
    pub fn try_deserialize<'de, A>(key: &str, map: &mut A) -> Result<Option<Self>, A::Error>
    where
        A: MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"metadataExists" => MetadataFilter::deserialize_exists(
                MetadataRoot::Shared,
                "metadataExists",
                map,
            ),
            b"privateMetadataExists" => MetadataFilter::deserialize_exists(
                MetadataRoot::Private,
                "privateMetadataExists",
                map,
            ),
            b"metadataTextContains" => MetadataFilter::deserialize_text(
                MetadataRoot::Shared,
                "metadataTextContains",
                MetadataCondition::TextContains,
                map,
            ),
            b"privateMetadataTextContains" => MetadataFilter::deserialize_text(
                MetadataRoot::Private,
                "privateMetadataTextContains",
                MetadataCondition::TextContains,
                map,
            ),
            b"metadataTextEquals" => MetadataFilter::deserialize_text(
                MetadataRoot::Shared,
                "metadataTextEquals",
                MetadataCondition::TextEquals,
                map,
            ),
            b"privateMetadataTextEquals" => MetadataFilter::deserialize_text(
                MetadataRoot::Private,
                "privateMetadataTextEquals",
                MetadataCondition::TextEquals,
                map,
            ),
            _ => Ok(None),
        )
    }

    fn deserialize_exists<'de, A>(
        root: MetadataRoot,
        name: &'static str,
        map: &mut A,
    ) -> Result<Option<Self>, A::Error>
    where
        A: MapAccess<'de>,
    {
        let filter = match map.next_value::<FilterArgument>()? {
            FilterArgument::String(path) => {
                MetadataPath::from_str(&path).map(|path| MetadataFilter::Condition {
                    root,
                    path,
                    condition: MetadataCondition::Exists,
                })
            }
            FilterArgument::TextMatch(_) | FilterArgument::Other => {
                Err("expected a metadata path string")
            }
        };
        Ok(Some(filter.unwrap_or_else(|reason| {
            MetadataFilter::Invalid { root, name, reason }
        })))
    }

    fn deserialize_text<'de, A>(
        root: MetadataRoot,
        name: &'static str,
        condition: fn(String) -> MetadataCondition,
        map: &mut A,
    ) -> Result<Option<Self>, A::Error>
    where
        A: MapAccess<'de>,
    {
        let filter = match map.next_value::<FilterArgument>()? {
            FilterArgument::TextMatch(text_match) => {
                text_match.map(|(path, value)| MetadataFilter::Condition {
                    root,
                    path,
                    condition: condition(value),
                })
            }
            FilterArgument::String(_) | FilterArgument::Other => {
                Err("expected a MetadataTextMatch object")
            }
        };
        Ok(Some(filter.unwrap_or_else(|reason| {
            MetadataFilter::Invalid { root, name, reason }
        })))
    }

    pub fn root(&self) -> MetadataRoot {
        match self {
            MetadataFilter::Condition { root, .. } | MetadataFilter::Invalid { root, .. } => *root,
        }
    }

    #[cold]
    pub fn unsupported(&self) -> trc::Error {
        trc::JmapEvent::UnsupportedFilter
            .into_err()
            .details(self.as_str())
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            MetadataFilter::Invalid { name, .. } => name,
            MetadataFilter::Condition {
                root, condition, ..
            } => match (root, condition) {
                (MetadataRoot::Shared, MetadataCondition::Exists) => "metadataExists",
                (MetadataRoot::Shared, MetadataCondition::TextContains(_)) => {
                    "metadataTextContains"
                }
                (MetadataRoot::Shared, MetadataCondition::TextEquals(_)) => "metadataTextEquals",
                (MetadataRoot::Private, MetadataCondition::Exists) => "privateMetadataExists",
                (MetadataRoot::Private, MetadataCondition::TextContains(_)) => {
                    "privateMetadataTextContains"
                }
                (MetadataRoot::Private, MetadataCondition::TextEquals(_)) => {
                    "privateMetadataTextEquals"
                }
            },
        }
    }
}

impl<'de> serde::Deserialize<'de> for FilterArgument<'de> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(FilterArgumentVisitor)
    }
}

impl<'de> Visitor<'de> for FilterArgumentVisitor {
    type Value = FilterArgument<'de>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a metadata filter argument")
    }

    fn visit_borrowed_str<E: Error>(self, value: &'de str) -> Result<Self::Value, E> {
        Ok(FilterArgument::String(Cow::Borrowed(value)))
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(FilterArgument::String(Cow::Owned(value.into())))
    }

    fn visit_string<E: Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(FilterArgument::String(Cow::Owned(value)))
    }

    fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
        Ok(FilterArgument::Other)
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(FilterArgument::Other)
    }

    fn visit_i64<E: Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(FilterArgument::Other)
    }

    fn visit_u64<E: Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(FilterArgument::Other)
    }

    fn visit_f64<E: Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(FilterArgument::Other)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        IgnoredAny.visit_seq(seq).map(|_| FilterArgument::Other)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut path = None;
        let mut value = None;
        let mut error = None;

        while let Some(key) = map.next_key::<FilterArgument>()? {
            let argument = map.next_value::<FilterArgument>()?;
            let field = match &key {
                FilterArgument::String(key) => hashify::fnc_map!(key.as_bytes(),
                    b"path" => Some(&mut path),
                    b"value" => Some(&mut value),
                    _ => None,
                ),
                FilterArgument::TextMatch(_) | FilterArgument::Other => None,
            };
            match (field, argument) {
                (Some(field), FilterArgument::String(text)) if field.is_none() => {
                    *field = Some(text);
                }
                (Some(field), _) if field.is_none() => {
                    error.get_or_insert("MetadataTextMatch path and value must be strings");
                }
                _ => {
                    error.get_or_insert("unexpected or duplicate MetadataTextMatch field");
                }
            }
        }

        Ok(FilterArgument::TextMatch(match (error, path, value) {
            (Some(reason), _, _) => Err(reason),
            (None, Some(path), Some(value)) => {
                MetadataPath::from_str(&path).map(|path| (path, value.into_owned()))
            }
            (None, _, _) => Err("MetadataTextMatch requires a path and a value"),
        }))
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap-proto/src/object/metadata/tests.rs"]
mod tests;
