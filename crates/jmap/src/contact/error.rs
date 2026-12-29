/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::api::{parent_ids::InvalidParentIds, set::SetFailure};
use calcard::jscontact::JSContactProperty;
use jmap_proto::error::set::SetError;
use types::id::Id;

#[derive(Debug, Clone)]
pub(crate) enum ContactRejection {
    TooManyContacts,
    TooManyAddressBooks { max: usize },
    TooLarge { size: usize, max: usize },
    DuplicateUid { uid: String, document_id: u32 },
    CreatedUid { uid: String, address_book_id: u32 },
    InvalidAddressBookIds,
    UidChanged,
    UnknownAddressBook(u32),
    AddNotAllowed(u32),
    RemoveNotAllowed(u32),
    ModifyNotAllowed(u32),
}

impl From<InvalidParentIds> for ContactRejection {
    fn from(_: InvalidParentIds) -> Self {
        ContactRejection::InvalidAddressBookIds
    }
}

impl From<ContactRejection> for SetError<JSContactProperty<Id>> {
    fn from(rejection: ContactRejection) -> Self {
        match rejection {
            ContactRejection::TooManyContacts => SetError::over_quota().with_description(concat!(
                "There are too many contact cards, ",
                "please delete some before adding a new one."
            )),
            ContactRejection::TooManyAddressBooks { max } => SetError::invalid_properties()
                .with_property(JSContactProperty::AddressBookIds)
                .with_description(format!(
                    "A contact card cannot belong to more than {max} address books."
                )),
            ContactRejection::TooLarge { size, max } => SetError::too_large().with_description(
                format!("Contact size {size} exceeds the maximum allowed size of {max} bytes."),
            ),
            ContactRejection::DuplicateUid { uid, document_id } => SetError::invalid_properties()
                .with_property(JSContactProperty::Uid)
                .with_description(format!(
                    "Contact with UID {uid} already exists with id {}.",
                    Id::from(document_id)
                )),
            ContactRejection::CreatedUid {
                uid,
                address_book_id,
            } => SetError::invalid_properties()
                .with_property(JSContactProperty::Uid)
                .with_description(format!(
                    "Contact with UID {uid} is already created in address book {}.",
                    Id::from(address_book_id)
                )),
            ContactRejection::InvalidAddressBookIds => SetError::invalid_properties()
                .with_property(JSContactProperty::AddressBookIds)
                .with_description("Invalid patch operation for addressBookIds."),
            ContactRejection::UidChanged => SetError::invalid_property(
                JSContactProperty::Uid,
                "You cannot change the UID of a contact.",
            ),
            ContactRejection::UnknownAddressBook(address_book_id) => SetError::invalid_property(
                JSContactProperty::AddressBookIds,
                format!(
                    "addressBookId {} does not exist.",
                    Id::from(address_book_id)
                ),
            ),
            ContactRejection::AddNotAllowed(address_book_id) => SetError::forbidden()
                .with_description(format!(
                    "You are not allowed to add contacts to address book {}.",
                    Id::from(address_book_id)
                )),
            ContactRejection::RemoveNotAllowed(address_book_id) => SetError::forbidden()
                .with_description(format!(
                    "You are not allowed to remove contacts from address book {}.",
                    Id::from(address_book_id)
                )),
            ContactRejection::ModifyNotAllowed(address_book_id) => SetError::forbidden()
                .with_description(format!(
                    "You are not allowed to modify address book {}.",
                    Id::from(address_book_id)
                )),
        }
    }
}

impl From<ContactRejection> for SetFailure<JSContactProperty<Id>> {
    fn from(rejection: ContactRejection) -> Self {
        SetFailure::Rejected(rejection.into())
    }
}
