/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::api::set::SetFailure;
use jmap_proto::error::set::{InvalidProperty, SetError, SetErrorType};
use jmap_tools::Key;
use registry::{
    schema::{enums::Permission, prelude::Property},
    types::{EnumImpl, error::Error},
};
use scheduling::{poll::PollRefusal, registry::HookError};
use std::fmt::Write;
use store::registry::write::RegistryWriteResult;
use types::id::Id;

const MAX_LISTED_PERMISSIONS: usize = 5;

pub(crate) trait IntoSetError {
    fn into_set_error(self) -> SetError<Property>;
}

pub(crate) trait IntoWritten {
    fn into_written(self) -> Result<Id, SetError<Property>>;
}

trait RefusalType {
    fn set_error_type(self) -> SetErrorType;
}

impl IntoWritten for RegistryWriteResult {
    fn into_written(self) -> Result<Id, SetError<Property>> {
        Err(match self {
            RegistryWriteResult::Success(id) => return Ok(id),
            RegistryWriteResult::CannotDeleteLinked {
                object_id,
                linked_objects,
            } => SetError::new(SetErrorType::ObjectIsLinked)
                .with_object_id(object_id)
                .with_linked_objects(linked_objects),
            RegistryWriteResult::InvalidSingletonId => SetError::invalid_properties()
                .with_property(Property::Id)
                .with_description("Invalid singleton id"),
            RegistryWriteResult::CannotDeleteSingleton => {
                SetError::forbidden().with_description("Singleton objects cannot be deleted")
            }
            RegistryWriteResult::InvalidForeignKey { object_id } => {
                SetError::new(SetErrorType::InvalidForeignKey).with_object_id(object_id)
            }
            RegistryWriteResult::ForeignKeyOutOfScope { object_id, scope } => {
                SetError::new(SetErrorType::InvalidForeignKey)
                    .with_description(format!(
                        "{object_id} is not assigned to the same {scope} as this object."
                    ))
                    .with_object_id(object_id)
            }
            RegistryWriteResult::PrimaryKeyConflict {
                property,
                existing_id,
            } => SetError::new(SetErrorType::PrimaryKeyViolation)
                .with_property(match property {
                    Property::BookingSlug | Property::BookingPageSlug | Property::PollSlug => {
                        Property::Slug
                    }
                    property => property,
                })
                .with_object_id(existing_id),
            RegistryWriteResult::ValidationError { errors } => {
                SetError::new(SetErrorType::ValidationFailed).with_validation_errors(errors)
            }
            RegistryWriteResult::NotSupported => SetError::forbidden()
                .with_description("The requested action is not supported by the registry store"),
            RegistryWriteResult::NotFound { .. } => SetError::not_found(),
        })
    }
}

impl IntoSetError for Error {
    fn into_set_error(self) -> SetError<Property> {
        match self {
            Error::Validation { object_id, errors } => {
                SetError::new(SetErrorType::ValidationFailed)
                    .with_validation_errors(errors)
                    .with_object_id(object_id)
            }
            Error::Build { object_id, message } => SetError::new(SetErrorType::ValidationFailed)
                .with_description(message)
                .with_object_id(object_id),
            Error::Internal { object_id, error } => SetError::new(SetErrorType::Forbidden)
                .with_description(error.to_string())
                .with_object_id_opt(object_id),
            Error::NotFound { object_id } => {
                SetError::new(SetErrorType::NotFound).with_object_id(object_id)
            }
        }
    }
}

impl IntoSetError for Vec<Permission> {
    fn into_set_error(self) -> SetError<Property> {
        let mut description = String::from("You are not authorized to grant permissions: ");
        for (pos, permission) in self.iter().take(MAX_LISTED_PERMISSIONS).enumerate() {
            if pos > 0 {
                description.push_str(", ");
            }
            description.push_str(permission.as_str());
        }
        if self.len() > MAX_LISTED_PERMISSIONS {
            let _ = write!(
                description,
                " and {} more",
                self.len() - MAX_LISTED_PERMISSIONS
            );
        }
        SetError::forbidden().with_description(description)
    }
}

impl IntoSetError for HookError {
    fn into_set_error(self) -> SetError<Property> {
        match self {
            HookError::Forbidden(property) => {
                let err = SetError::forbidden();
                match property {
                    Some(property) => err.with_property(property),
                    None => err,
                }
            }
            HookError::Blocked(description) => SetError::forbidden().with_description(description),
            HookError::InvalidProperty(property, description) => SetError::invalid_properties()
                .with_property(property)
                .with_description(description),
            HookError::Refused(description, refusal) => {
                SetError::new(refusal.set_error_type()).with_description(description)
            }
            HookError::InvalidItem(property, index, item, description) => {
                SetError::invalid_properties()
                    .with_property(InvalidProperty::Path(vec![
                        Key::Property(property),
                        Key::Owned(index.to_string()),
                        Key::Property(item),
                    ]))
                    .with_description(description)
            }
            HookError::InvalidForeignKey(property) => {
                SetError::new(SetErrorType::InvalidForeignKey).with_property(property)
            }
            HookError::Duplicate(property, existing) => SetError::already_exists()
                .with_property(property)
                .with_existing_id(existing),
            HookError::OverQuota => SetError::over_quota(),
        }
    }
}

impl From<HookError> for SetFailure<Property> {
    fn from(err: HookError) -> Self {
        SetFailure::Rejected(err.into_set_error())
    }
}

impl RefusalType for PollRefusal {
    fn set_error_type(self) -> SetErrorType {
        match self {
            PollRefusal::NotOpen => SetErrorType::PollNotOpen,
            PollRefusal::TooSoon => SetErrorType::PollReminderTooSoon,
            PollRefusal::AllAnswered => SetErrorType::PollAllAnswered,
            PollRefusal::NoMail => SetErrorType::PollMailDisabled,
            PollRefusal::Finalizing => SetErrorType::PollFinalizing,
            PollRefusal::OutcomeChanged => SetErrorType::PollOutcomeChanged,
            PollRefusal::DeadlinePassed => SetErrorType::PollDeadlinePassed,
            PollRefusal::InviteLimit => SetErrorType::InvitationLimit,
            PollRefusal::ChoicePassed => SetErrorType::PollChoicePassed,
        }
    }
}
