/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use rkyv::{
    Archive, Archived, Deserialize, Place, Serialize,
    rancor::Fallible,
    ser::{Allocator, Writer},
    vec::{ArchivedVec, VecResolver},
    with::{ArchiveWith, DeserializeWith, SerializeWith},
};
use smallvec::SmallVec;

pub struct Unboxed;

impl<T: Archive> ArchiveWith<Box<T>> for Unboxed {
    type Archived = T::Archived;
    type Resolver = T::Resolver;

    fn resolve_with(field: &Box<T>, resolver: Self::Resolver, out: Place<Self::Archived>) {
        T::resolve(field, resolver, out);
    }
}

impl<T: Serialize<S>, S: Fallible + ?Sized> SerializeWith<Box<T>, S> for Unboxed {
    fn serialize_with(field: &Box<T>, serializer: &mut S) -> Result<Self::Resolver, S::Error> {
        T::serialize(field, serializer)
    }
}

impl<T, D> DeserializeWith<T::Archived, Box<T>, D> for Unboxed
where
    T: Archive,
    T::Archived: Deserialize<T, D>,
    D: Fallible + ?Sized,
{
    fn deserialize_with(field: &T::Archived, deserializer: &mut D) -> Result<Box<T>, D::Error> {
        field.deserialize(deserializer).map(Box::new)
    }
}

pub struct InlineVec;

impl<T: Archive, const N: usize> ArchiveWith<SmallVec<T, N>> for InlineVec {
    type Archived = ArchivedVec<Archived<T>>;
    type Resolver = VecResolver;

    fn resolve_with(field: &SmallVec<T, N>, resolver: Self::Resolver, out: Place<Self::Archived>) {
        ArchivedVec::resolve_from_slice(field.as_slice(), resolver, out);
    }
}

impl<T, S, const N: usize> SerializeWith<SmallVec<T, N>, S> for InlineVec
where
    T: Serialize<S>,
    S: Fallible + Allocator + Writer + ?Sized,
{
    fn serialize_with(
        field: &SmallVec<T, N>,
        serializer: &mut S,
    ) -> Result<Self::Resolver, S::Error> {
        ArchivedVec::serialize_from_slice(field.as_slice(), serializer)
    }
}

impl<T, D, const N: usize> DeserializeWith<ArchivedVec<Archived<T>>, SmallVec<T, N>, D>
    for InlineVec
where
    T: Archive,
    Archived<T>: Deserialize<T, D>,
    D: Fallible + ?Sized,
{
    fn deserialize_with(
        field: &ArchivedVec<Archived<T>>,
        deserializer: &mut D,
    ) -> Result<SmallVec<T, N>, D::Error> {
        let mut items = SmallVec::with_capacity(field.len());
        for item in field.iter() {
            items.push(item.deserialize(deserializer)?);
        }
        Ok(items)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/calcard/src/common/archive/tests.rs"]
mod tests;
