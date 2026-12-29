/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jmap_proto::error::set::{SetError, SetErrorType};
use jmap_tools::{JsonPointer, JsonPointerItem, Key};
use registry::{
    jmap::{JmapValue, JsonPointerPatch, MaybeUnpatched, RegistryJsonPatch},
    schema::prelude::Property,
    types::{ObjectImpl, datetime::UTCDateTime},
};
use std::str::FromStr;

#[derive(Clone, Copy, Default)]
pub(crate) struct PatchOptions {
    can_set_account: bool,
    refuses_unpatched: bool,
}

pub(crate) trait PatchObject {
    fn set_from(
        &mut self,
        value: JmapValue<'_>,
        options: PatchOptions,
    ) -> Result<(), SetError<Property>>;

    fn update_from(
        &mut self,
        value: JmapValue<'_>,
        options: PatchOptions,
    ) -> Result<(), SetError<Property>>;

    fn update_only(
        &mut self,
        value: JmapValue<'_>,
        allowed: &[Property],
    ) -> Result<(), SetError<Property>>;
}

pub(crate) trait CheckObject {
    fn check(&self) -> Result<(), SetError<Property>>;
}

impl PatchOptions {
    pub const REFUSING_UNPATCHED: Self = PatchOptions {
        can_set_account: false,
        refuses_unpatched: true,
    };

    pub fn with_can_set_account(mut self, can_set_account: bool) -> Self {
        self.can_set_account = can_set_account;
        self
    }

    pub fn patch(
        self,
        object: &mut impl RegistryJsonPatch,
        ptr: &JsonPointer<Property>,
        value: JmapValue<'_>,
        is_create: bool,
    ) -> Result<(), SetError<Property>> {
        match object.patch(
            JsonPointerPatch::new(ptr)
                .with_create(is_create)
                .with_can_set_account(self.can_set_account),
            value,
        ) {
            Ok(MaybeUnpatched::Unpatched { .. } | MaybeUnpatched::UnpatchedMany { .. })
                if self.refuses_unpatched =>
            {
                Err(SetError::invalid_properties().with_description("Cannot set property."))
            }
            Ok(_) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

impl<T: RegistryJsonPatch> PatchObject for T {
    fn set_from(
        &mut self,
        value: JmapValue<'_>,
        options: PatchOptions,
    ) -> Result<(), SetError<Property>> {
        options.patch(self, &JsonPointer::new(vec![]), value, true)
    }

    fn update_from(
        &mut self,
        value: JmapValue<'_>,
        options: PatchOptions,
    ) -> Result<(), SetError<Property>> {
        value
            .into_expanded_object()
            .try_for_each(|(key, value)| options.patch(self, &JsonPointer::from(key), value, false))
    }

    fn update_only(
        &mut self,
        value: JmapValue<'_>,
        allowed: &[Property],
    ) -> Result<(), SetError<Property>> {
        value.into_expanded_object().try_for_each(|(key, value)| {
            let ptr = JsonPointer::from(key.clone());
            match ptr.first() {
                Some(JsonPointerItem::Key(Key::Property(property)))
                    if allowed.contains(property) =>
                {
                    PatchOptions::default().patch(self, &ptr, value, false)
                }
                _ => Err(SetError::invalid_properties().with_property(key.into_owned())),
            }
        })
    }
}

impl<T: ObjectImpl> CheckObject for T {
    fn check(&self) -> Result<(), SetError<Property>> {
        let mut errors = Vec::new();
        if self.validate(&mut errors) {
            Ok(())
        } else {
            Err(SetError::new(SetErrorType::ValidationFailed).with_validation_errors(errors))
        }
    }
}

pub(crate) fn parse_future_date(
    property: Property,
    value: &str,
) -> Result<UTCDateTime, SetError<Property>> {
    UTCDateTime::from_str(value)
        .ok()
        .filter(|date| *date > UTCDateTime::now())
        .ok_or_else(|| {
            SetError::invalid_patch()
                .with_property(property)
                .with_description("Invalid value for property")
        })
}
