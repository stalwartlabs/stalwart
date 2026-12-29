/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jmap_proto::{
    error::set::SetError,
    method::set::SetResponse,
    object::{IdValue, JmapObject, JmapObjectId},
    references::resolve::ResolveCreatedReference,
};
use jmap_tools::{Element, Key, Property, Value};
use types::id::Id;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchTarget {
    Create,
    Update(Id),
}

pub trait PatchObject<T: JmapObject> {
    type Context<'x>: Copy;

    fn apply_property(
        &mut self,
        target: PatchTarget,
        property: T::Property,
        value: Value<'_, T::Property, T::Element>,
        cx: Self::Context<'_>,
    ) -> Result<(), SetError<T::Property>>;

    fn apply_patch(
        &mut self,
        target: PatchTarget,
        object: Value<'_, T::Property, T::Element>,
        response: &SetResponse<T>,
        cx: Self::Context<'_>,
    ) -> Result<(), SetError<T::Property>> {
        for (property, mut value) in object.into_expanded_object() {
            response.resolve_self_references(&mut value, 0, false)?;
            match property {
                Key::Property(property) => self.apply_property(target, property, value, cx)?,
                property => {
                    return Err(SetError::invalid_property(
                        property.into_owned(),
                        "Invalid property.",
                    ));
                }
            }
        }
        Ok(())
    }
}

impl PatchTarget {
    pub fn is_create(self) -> bool {
        matches!(self, PatchTarget::Create)
    }

    pub fn check_id<P: Property, E: Element + JmapObjectId>(
        self,
        property: P,
        value: &Value<'_, P, E>,
    ) -> Result<(), SetError<P>> {
        match self {
            PatchTarget::Update(id) if value.is_id(id) => Ok(()),
            _ => Err(SetError::invalid_property(
                property,
                "The id property is immutable.",
            )),
        }
    }
}
