/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::filter::{FileResource, FileResources};
use common::{GroupwareResourceRef, GroupwareResources};
use encodify::base32::U64Text;
use jmap_proto::{method::query::Comparator, object::file_node::FileNodeComparator};
use std::cmp::Ordering;
use store::roaring::RoaringBitmap;
use types::id::Id;

pub(super) struct NodeSort {
    comparators: Vec<(Comparator<FileNodeComparator>, Collation)>,
}

impl NodeSort {
    pub(super) fn parse(comparators: Vec<Comparator<FileNodeComparator>>) -> trc::Result<Self> {
        let comparators = comparators
            .into_iter()
            .map(|comparator| {
                if matches!(comparator.property, FileNodeComparator::_T(_)) {
                    return Err(trc::JmapEvent::UnsupportedSort
                        .into_err()
                        .details(comparator.property.as_str().to_string()));
                }
                match Collation::parse(comparator.collation.as_deref()) {
                    Some(collation) => Ok((comparator, collation)),
                    None => Err(trc::JmapEvent::UnsupportedSort
                        .into_err()
                        .details(comparator.collation.unwrap_or_default())),
                }
            })
            .collect::<trc::Result<_>>()?;
        Ok(NodeSort { comparators })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.comparators.is_empty()
    }

    pub(super) fn entries<'x>(
        &self,
        cache: &'x GroupwareResources,
        readable: Option<&RoaringBitmap>,
        document_ids: &RoaringBitmap,
    ) -> Vec<SortEntry<'x>> {
        let sorts_by = |property: fn(&FileNodeComparator) -> bool| {
            self.comparators
                .iter()
                .any(|(comparator, _)| property(&comparator.property))
        };
        let has_tree = sorts_by(|property| matches!(property, FileNodeComparator::Tree));
        let has_id = sorts_by(|property| matches!(property, FileNodeComparator::Id));
        let mut entries = document_ids
            .iter()
            .filter_map(|document_id| cache.resources.find_any(document_id))
            .map(|resource| SortEntry {
                readable: readable.is_none_or(|readable| readable.contains(resource.document_id())),
                id: has_id.then(|| Id::from(resource.document_id()).text()),
                tree: if has_tree {
                    cache.tree_path(&resource)
                } else {
                    Vec::new()
                },
                resource,
            })
            .collect::<Vec<_>>();
        entries.sort_unstable_by(|a, b| {
            self.comparators
                .iter()
                .map(|(comparator, collation)| a.compare(b, comparator, *collation))
                .find(|ordering| ordering.is_ne())
                .unwrap_or_else(|| a.document_id().cmp(&b.document_id()))
        });
        entries
    }
}

pub(super) struct SortEntry<'x> {
    resource: GroupwareResourceRef<'x>,
    readable: bool,
    id: Option<U64Text>,
    tree: Vec<&'x str>,
}

impl<'x> SortEntry<'x> {
    pub(super) fn document_id(&self) -> u32 {
        self.resource.document_id()
    }

    fn readable<T>(&self, value: impl FnOnce(&GroupwareResourceRef<'x>) -> Option<T>) -> Option<T> {
        self.readable.then(|| value(&self.resource)).flatten()
    }

    fn compare(
        &self,
        other: &Self,
        comparator: &Comparator<FileNodeComparator>,
        collation: Collation,
    ) -> Ordering {
        let ordering = match comparator.property {
            FileNodeComparator::Id => self
                .id
                .as_ref()
                .map(U64Text::as_str)
                .cmp(&other.id.as_ref().map(U64Text::as_str)),
            FileNodeComparator::Name => collation.compare(
                self.resource.container_name().unwrap_or_default(),
                other.resource.container_name().unwrap_or_default(),
            ),
            FileNodeComparator::Size => self
                .readable(GroupwareResourceRef::size)
                .cmp(&other.readable(GroupwareResourceRef::size)),
            FileNodeComparator::Created => self
                .readable(GroupwareResourceRef::created_at)
                .cmp(&other.readable(GroupwareResourceRef::created_at)),
            FileNodeComparator::Modified => self
                .readable(GroupwareResourceRef::modified_at)
                .cmp(&other.readable(GroupwareResourceRef::modified_at)),
            FileNodeComparator::NodeType => {
                self.resource.kind_rank().cmp(&other.resource.kind_rank())
            }
            FileNodeComparator::MediaType => self
                .readable(FileResource::file_media_type)
                .cmp(&other.readable(FileResource::file_media_type)),
            FileNodeComparator::Tree => {
                return self
                    .tree
                    .iter()
                    .zip(other.tree.iter())
                    .map(|(x, y)| collation.compare(x, y).then_with(|| x.cmp(y)))
                    .find(|ordering| *ordering != Ordering::Equal)
                    .map(|ordering| {
                        if comparator.is_ascending {
                            ordering
                        } else {
                            ordering.reverse()
                        }
                    })
                    .unwrap_or_else(|| self.tree.len().cmp(&other.tree.len()));
            }
            FileNodeComparator::_T(_) => Ordering::Equal,
        };
        if comparator.is_ascending {
            ordering
        } else {
            ordering.reverse()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Collation {
    Octet,
    AsciiCasemap,
    UnicodeCasemap,
    AsciiNumeric,
}

impl Collation {
    fn parse(collation: Option<&str>) -> Option<Self> {
        match collation {
            None => Some(Collation::AsciiCasemap),
            Some(collation) => hashify::map!(collation.as_bytes(), Collation,
                "i;octet" => Collation::Octet,
                "i;ascii-casemap" => Collation::AsciiCasemap,
                "i;unicode-casemap" => Collation::UnicodeCasemap,
                "i;ascii-numeric" => Collation::AsciiNumeric,
            )
            .copied(),
        }
    }

    fn compare(self, a: &str, b: &str) -> Ordering {
        match self {
            Collation::Octet => a.cmp(b),
            Collation::AsciiCasemap => a
                .bytes()
                .map(|c| c.to_ascii_uppercase())
                .cmp(b.bytes().map(|c| c.to_ascii_uppercase())),
            Collation::UnicodeCasemap if a.is_ascii() && b.is_ascii() => {
                Collation::AsciiCasemap.compare(a, b)
            }
            Collation::UnicodeCasemap => a
                .chars()
                .flat_map(char::to_uppercase)
                .cmp(b.chars().flat_map(char::to_uppercase)),
            Collation::AsciiNumeric => match (leading_number(a), leading_number(b)) {
                (Some(a), Some(b)) => a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            },
        }
    }
}

fn leading_number(value: &str) -> Option<&str> {
    let digits = value
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .filter(|digits| !digits.is_empty())?;
    Some(digits.trim_start_matches('0'))
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/jmap/src/file/query/sort/tests.rs"]
mod tests;
