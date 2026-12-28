/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use groupware::{
    calendar::{ParticipantIdentities, ParticipantIdentity, ParticipantIdentityChangeType},
    strip_mailto_scheme,
};
use jmap_proto::{
    error::set::{SetError, SetErrorType},
    method::set::SetResponse,
    object::{
        IdValue,
        participant_identity::{self, ParticipantIdentityProperty, ParticipantIdentityValue},
    },
};
use jmap_tools::{Key, Value};
use types::id::Id;
use utils::sanitize_email;

type IdentityResponse = SetResponse<participant_identity::ParticipantIdentity>;
type IdentityError = SetError<ParticipantIdentityProperty>;
type IdentityObject<'x> = Value<'x, ParticipantIdentityProperty, ParticipantIdentityValue>;

pub struct IdentityEditor<'x> {
    identities: ParticipantIdentities,
    addresses: &'x [String],
    max_identities: usize,
    previous_default: u32,
    created: Vec<u32>,
}

#[derive(Default)]
pub struct ServerSetIdentity {
    name: Option<String>,
    calendar_address: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityRejection {
    NotShared,
    AddressInUse,
    AddressNotAllowed,
    TooMany,
}

impl<'x> IdentityEditor<'x> {
    pub fn new(
        identities: ParticipantIdentities,
        addresses: &'x [String],
        max_identities: usize,
    ) -> Self {
        IdentityEditor {
            previous_default: identities.default,
            identities,
            addresses,
            max_identities,
            created: Vec::new(),
        }
    }

    pub fn create(
        &mut self,
        object: IdentityObject<'_>,
    ) -> Result<(u32, ServerSetIdentity), IdentityError> {
        let omits_name = object
            .as_object_and_get(&Key::Property(ParticipantIdentityProperty::Name))
            .is_none();
        let mut identity = ParticipantIdentity::default();
        let calendar_address = identity.apply_patch(None, object, self.addresses)?;
        self.assert_is_unused(&identity.calendar_address, None)?;
        if self.identities.identities.len() >= self.max_identities {
            return Err(IdentityRejection::TooMany.into());
        }

        identity.id = self
            .identities
            .identities
            .iter()
            .map(|identity| identity.id)
            .max()
            .unwrap_or_default()
            + 1;
        let document_id = identity.id;
        self.identities.identities.push(identity);
        self.created.push(document_id);
        Ok((
            document_id,
            ServerSetIdentity {
                name: omits_name.then(|| self.identities.default_name.clone()),
                calendar_address,
            },
        ))
    }

    pub fn update(
        &mut self,
        id: Id,
        object: IdentityObject<'_>,
    ) -> Result<ServerSetIdentity, IdentityError> {
        let document_id = id.document_id();
        let mut updated = self
            .identities
            .identities
            .iter()
            .find(|identity| identity.id == document_id)
            .cloned()
            .ok_or_else(SetError::not_found)?;
        let calendar_address = updated.apply_patch(Some(id), object, self.addresses)?;
        self.assert_is_unused(&updated.calendar_address, Some(document_id))?;

        if let Some(identity) = self
            .identities
            .identities
            .iter_mut()
            .find(|identity| identity.id == document_id)
        {
            *identity = updated;
        }
        Ok(ServerSetIdentity {
            name: None,
            calendar_address,
        })
    }

    pub fn destroy(&mut self, ids: Vec<Id>, response: &mut IdentityResponse) {
        for id in ids {
            if self.contains(id.document_id()) {
                response.destroyed.push(id);
            } else {
                response.not_destroyed.append(id, SetError::not_found());
            }
        }
        if !response.destroyed.is_empty() {
            self.identities.identities.retain(|identity| {
                !response
                    .destroyed
                    .iter()
                    .any(|id| id.document_id() == identity.id)
            });
        }
    }

    pub fn set_default(&mut self, requested: Option<u32>, response: &mut IdentityResponse) {
        if let Some(requested) =
            requested.filter(|requested| !response.has_failures() && self.contains(*requested))
        {
            self.identities.default = requested;
        } else if !self.contains(self.identities.default)
            && let Some(first) = self.identities.identities.first()
        {
            self.identities.default = first.id;
        }

        let default = self.identities.default;
        let mut report = |document_id: u32| {
            response.add_server_set_property(
                Id::from(document_id),
                ParticipantIdentityProperty::IsDefault,
                document_id == default,
            );
        };
        for &document_id in self.created.iter().filter(|id| **id != default) {
            report(document_id);
        }
        if default != self.previous_default {
            report(default);
            if self.contains(self.previous_default) {
                report(self.previous_default);
            }
        }
    }

    pub fn into_changed(mut self, response: &IdentityResponse) -> ParticipantIdentities {
        let mut updated = response
            .updated
            .keys()
            .map(|id| id.document_id())
            .filter(|id| !self.created.contains(id) && self.contains(*id))
            .collect::<Vec<_>>();
        updated.sort_unstable();
        updated.dedup();

        self.identities.begin_changes();
        for (document_ids, change_type) in [
            (self.created, ParticipantIdentityChangeType::Created),
            (updated, ParticipantIdentityChangeType::Updated),
        ] {
            for document_id in document_ids {
                self.identities.record_change(document_id, change_type);
            }
        }
        for id in &response.destroyed {
            self.identities
                .record_change(id.document_id(), ParticipantIdentityChangeType::Destroyed);
        }
        self.identities
    }

    fn contains(&self, document_id: u32) -> bool {
        self.identities
            .identities
            .iter()
            .any(|identity| identity.id == document_id)
    }

    fn assert_is_unused(
        &self,
        calendar_address: &str,
        owner: Option<u32>,
    ) -> Result<(), IdentityRejection> {
        if self.identities.identities.iter().any(|identity| {
            Some(identity.id) != owner && identity.calendar_address == calendar_address
        }) {
            Err(IdentityRejection::AddressInUse)
        } else {
            Ok(())
        }
    }
}

impl ServerSetIdentity {
    pub fn into_properties(
        self,
    ) -> impl Iterator<Item = (ParticipantIdentityProperty, IdentityObject<'static>)> {
        [
            (ParticipantIdentityProperty::Name, self.name),
            (
                ParticipantIdentityProperty::CalendarAddress,
                self.calendar_address,
            ),
        ]
        .into_iter()
        .filter_map(|(property, value)| Some((property, Value::Str(value?.into()))))
    }
}

impl From<IdentityRejection> for IdentityError {
    fn from(rejection: IdentityRejection) -> Self {
        match rejection {
            IdentityRejection::NotShared => SetError::forbidden().with_description(
                "Participant identities can only be changed in your own account.",
            ),
            IdentityRejection::AddressInUse => {
                SetError::forbidden().with_description("Calendar address already in use.")
            }
            IdentityRejection::AddressNotAllowed => SetError::forbidden()
                .with_description("Calendar address not configured for this account."),
            IdentityRejection::TooMany => {
                SetError::new(SetErrorType::OverQuota).with_description(concat!(
                    "There are too many identities, ",
                    "please delete some before adding a new one."
                ))
            }
        }
    }
}

trait ParticipantIdentityPatch {
    fn apply_patch(
        &mut self,
        expected_id: Option<Id>,
        update: IdentityObject<'_>,
        addresses: &[String],
    ) -> Result<Option<String>, IdentityError>;
}

impl ParticipantIdentityPatch for ParticipantIdentity {
    fn apply_patch(
        &mut self,
        expected_id: Option<Id>,
        update: IdentityObject<'_>,
        addresses: &[String],
    ) -> Result<Option<String>, IdentityError> {
        let mut normalized_address = None;
        for (property, value) in update.into_expanded_object() {
            let Key::Property(property) = property else {
                return Err(SetError::invalid_property(
                    property.to_owned(),
                    "Invalid property.",
                ));
            };

            match (property, value) {
                (ParticipantIdentityProperty::Name, Value::Str(value)) if value.len() < 255 => {
                    self.name = value.into_owned().into();
                }
                (ParticipantIdentityProperty::CalendarAddress, Value::Str(value)) => {
                    if self.calendar_address != value {
                        let Some(email) = sanitize_email(strip_mailto_scheme(&value)) else {
                            return Err(SetError::invalid_property(
                                ParticipantIdentityProperty::CalendarAddress,
                                "Invalid or missing calendar address.",
                            ));
                        };
                        if !addresses.contains(&email) {
                            return Err(IdentityRejection::AddressNotAllowed.into());
                        }
                        self.calendar_address = format!("mailto:{email}");
                        normalized_address =
                            (self.calendar_address != value).then(|| self.calendar_address.clone());
                    }
                }
                (ParticipantIdentityProperty::Id, value) => {
                    if !expected_id.is_some_and(|expected| value.is_id(expected)) {
                        return Err(SetError::invalid_property(
                            ParticipantIdentityProperty::Id,
                            "The id property is immutable.",
                        ));
                    }
                }
                (property, _) => {
                    return Err(SetError::invalid_property(
                        property,
                        "Field could not be set.",
                    ));
                }
            }
        }

        if self.calendar_address.is_empty() {
            Err(SetError::invalid_property(
                ParticipantIdentityProperty::CalendarAddress,
                "Missing calendar address.",
            ))
        } else {
            Ok(normalized_address)
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap/src/participant_identity/edit/tests.rs"]
mod tests;
