/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{api::parent_ids::ParentIds, contact::error::ContactRejection};
use calcard::jscontact::{JSContact, JSContactProperty, JSContactValue};
use common::DavName;
use jmap_proto::{error::set::SetError, object::IdValue};
use jmap_tools::{JsonPointerHandler, JsonPointerItem, Key, Value};
use types::{blob::BlobId, id::Id};

pub(super) struct CardPatch {
    pub(super) id: Option<Id>,
}

impl CardPatch {
    pub(super) fn apply<'x>(
        &self,
        updates: Value<'x, JSContactProperty<Id>, JSContactValue<Id, BlobId>>,
        addressbooks: &mut Vec<DavName>,
        js_contact: &mut JSContact<'x, Id, BlobId>,
    ) -> Result<(), SetError<JSContactProperty<Id>>> {
        for (property, value) in updates.into_expanded_object() {
            let Key::Property(property) = property else {
                return Err(SetError::invalid_properties()
                    .with_property(property.to_owned())
                    .with_description("Invalid property."));
            };

            match (property, value) {
                (JSContactProperty::AddressBookIds, value) => {
                    addressbooks
                        .patch_parent_ids(None, value)
                        .map_err(ContactRejection::from)?;
                }
                (JSContactProperty::Pointer(pointer), value) => {
                    if matches!(
                        pointer.first(),
                        Some(JsonPointerItem::Key(Key::Property(
                            JSContactProperty::AddressBookIds
                        )))
                    ) {
                        let mut pointer = pointer.iter();
                        pointer.next();
                        addressbooks
                            .patch_parent_ids(pointer.next(), value)
                            .map_err(ContactRejection::from)?;
                    } else if !js_contact.0.patch_jptr(pointer.iter(), value) {
                        let error = if self.id.is_some() {
                            SetError::invalid_patch()
                        } else {
                            SetError::invalid_properties()
                        };
                        return Err(error
                            .with_property(JSContactProperty::Pointer(pointer))
                            .with_description("Patch operation failed."));
                    }
                }
                (JSContactProperty::Id, value) => {
                    if !self.id.is_some_and(|expected| value.is_id(expected)) {
                        return Err(SetError::invalid_properties()
                            .with_property(JSContactProperty::Id)
                            .with_description("The id property is immutable."));
                    }
                }
                (property, value) => {
                    if let Value::Object(entries) = &mut js_contact.0 {
                        entries.insert(property, value);
                    }
                }
            }
        }

        if addressbooks.is_empty() {
            return Err(SetError::invalid_properties()
                .with_property(JSContactProperty::AddressBookIds)
                .with_description("Contact has to belong to at least one address book."));
        }

        Ok(())
    }
}
