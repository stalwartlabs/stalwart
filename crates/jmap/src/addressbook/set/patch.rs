/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::api::acl::JmapRights;
use groupware::contact::AddressBook;
use jmap_proto::{
    error::set::SetError,
    object::{
        IdValue,
        addressbook::{self, AddressBookProperty, AddressBookValue},
    },
};
use jmap_tools::{JsonPointerItem, Key, Value};
use types::id::Id;

pub(super) trait AddressBookPatch {
    fn apply_patch(
        &mut self,
        expected_id: Option<Id>,
        updates: Value<'_, AddressBookProperty, AddressBookValue>,
        personal_id: u32,
    ) -> Result<bool, SetError<AddressBookProperty>>;
}

impl AddressBookPatch for AddressBook {
    fn apply_patch(
        &mut self,
        expected_id: Option<Id>,
        updates: Value<'_, AddressBookProperty, AddressBookValue>,
        personal_id: u32,
    ) -> Result<bool, SetError<AddressBookProperty>> {
        let mut has_acl_changes = false;

        for (property, value) in updates.into_expanded_object() {
            let Key::Property(property) = property else {
                return Err(SetError::invalid_properties()
                    .with_property(property.to_owned())
                    .with_description("Invalid property."));
            };

            match (property, value) {
                (AddressBookProperty::Name, Value::Str(value))
                    if (1..=255).contains(&value.len()) =>
                {
                    self.preferences_mut(personal_id).name = value.into_owned();
                }
                (AddressBookProperty::Description, Value::Str(value)) if value.len() < 255 => {
                    self.preferences_mut(personal_id).description = value.into_owned().into();
                }
                (AddressBookProperty::Description, Value::Null) => {
                    self.preferences_mut(personal_id).description = None;
                }
                (AddressBookProperty::SortOrder, Value::Number(value))
                    if let Some(sort_order) = value
                        .as_u64()
                        .and_then(|sort_order| u32::try_from(sort_order).ok())
                        .filter(|sort_order| *sort_order < 1 << 31) =>
                {
                    self.preferences_mut(personal_id).sort_order = sort_order;
                }
                (AddressBookProperty::IsSubscribed, Value::Bool(subscribe)) => {
                    if subscribe {
                        if !self.subscribers.contains(&personal_id) {
                            self.subscribers.push(personal_id);
                        }
                    } else {
                        self.subscribers.retain(|id| *id != personal_id);
                    }
                }
                (AddressBookProperty::ShareWith, value) => {
                    self.acls = JmapRights::acl_set::<addressbook::AddressBook>(value)?;
                    has_acl_changes = true;
                }
                (AddressBookProperty::Pointer(pointer), value)
                    if matches!(
                        pointer.first(),
                        Some(JsonPointerItem::Key(Key::Property(
                            AddressBookProperty::ShareWith
                        )))
                    ) =>
                {
                    let mut pointer = pointer.iter();
                    pointer.next();

                    self.acls = JmapRights::acl_patch::<addressbook::AddressBook>(
                        std::mem::take(&mut self.acls),
                        pointer,
                        value,
                    )?;
                    has_acl_changes = true;
                }
                (AddressBookProperty::Id, value) => {
                    if !expected_id.is_some_and(|expected| value.is_id(expected)) {
                        return Err(SetError::invalid_properties()
                            .with_property(AddressBookProperty::Id)
                            .with_description("The id property is immutable."));
                    }
                }
                (property, _) => {
                    return Err(SetError::invalid_properties()
                        .with_property(property.clone())
                        .with_description("Field could not be set."));
                }
            }
        }

        if self.preferences(personal_id).name.is_empty() {
            return Err(SetError::invalid_properties()
                .with_property(AddressBookProperty::Name)
                .with_description("Missing name."));
        }

        Ok(has_acl_changes)
    }
}
