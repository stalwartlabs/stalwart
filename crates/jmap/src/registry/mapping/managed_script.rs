/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{error::IntoSetError, mapping::RegistrySetResponse};
use email::sieve::rules::{
    RuleError,
    managed::{ManagedScriptState, ManagedSieveScript, SaveError},
};
use jmap_proto::{error::set::SetError, types::state::State};
use jmap_tools::{Map, Value};
use registry::{jmap::RegistryValue, schema::prelude::Property};
use std::mem;
use types::id::Id;

pub(super) type ServerSetProperties = Map<'static, Property, RegistryValue>;

pub(super) enum Outcome {
    Created(String, Id, ServerSetProperties),
    NotCreated(String, SetError<Property>),
    Updated(Id, ServerSetProperties),
    NotUpdated(Id, SetError<Property>),
    Destroyed(Id),
    NotDestroyed(Id, SetError<Property>),
}

#[derive(Default)]
pub(super) struct ScriptChanges {
    pub outcomes: Vec<Outcome>,
    pub has_changes: bool,
}

impl ScriptChanges {
    pub fn with_capacity(capacity: usize) -> Self {
        ScriptChanges {
            outcomes: Vec::with_capacity(capacity),
            has_changes: false,
        }
    }

    pub fn created(
        &mut self,
        client_id: String,
        result: Result<(u64, ServerSetProperties), SetError<Property>>,
    ) {
        self.has_changes |= result.is_ok();
        self.outcomes.push(match result {
            Ok((id, properties)) => Outcome::Created(client_id, Id::from(id), properties),
            Err(err) => Outcome::NotCreated(client_id, err),
        });
    }

    pub fn updated(&mut self, id: Id, result: Result<ServerSetProperties, SetError<Property>>) {
        self.has_changes |= result.is_ok();
        self.outcomes.push(match result {
            Ok(properties) => Outcome::Updated(id, properties),
            Err(err) => Outcome::NotUpdated(id, err),
        });
    }

    pub fn destroyed(&mut self, id: Id, was_found: bool) {
        self.has_changes |= was_found;
        self.outcomes.push(if was_found {
            Outcome::Destroyed(id)
        } else {
            Outcome::NotDestroyed(id, SetError::not_found())
        });
    }

    fn fail_applied(&mut self, error: SetError<Property>) {
        for outcome in &mut self.outcomes {
            *outcome = match mem::replace(outcome, Outcome::Destroyed(Id::default())) {
                Outcome::Created(client_id, ..) => Outcome::NotCreated(client_id, error.clone()),
                Outcome::Updated(id, _) => Outcome::NotUpdated(id, error.clone()),
                Outcome::Destroyed(id) => Outcome::NotDestroyed(id, error.clone()),
                failed => failed,
            };
        }
    }
}

impl IntoSetError for RuleError {
    fn into_set_error(self) -> SetError<Property> {
        SetError::invalid_properties().with_description(self.to_string())
    }
}

impl RegistrySetResponse<'_> {
    pub(super) async fn save_script(
        mut self,
        state: ManagedScriptState,
        mut changes: ScriptChanges,
    ) -> trc::Result<Self> {
        if changes.has_changes {
            match self
                .server
                .managed_script_save(self.access_token, self.account_id, state)
                .await?
            {
                Ok(change_id) => {
                    if let Some(change_id) = change_id {
                        self.response.new_state = Some(State::Exact(change_id));
                    }
                }
                Err(SaveError::Conflict) => {
                    changes.fail_applied(SetError::forbidden().with_description(
                        "Another process modified the mail rules, please try again.",
                    ));
                }
                Err(SaveError::Invalid(err)) => changes.fail_applied(err.into_set_error()),
            }
        }
        self.record_script_changes(changes);
        Ok(self)
    }

    fn record_script_changes(&mut self, changes: ScriptChanges) {
        for outcome in changes.outcomes {
            match outcome {
                Outcome::Created(client_id, id, properties) => {
                    let mut created = Map::with_capacity(properties.len() + 1);
                    created.insert_unchecked(Property::Id, Value::Element(RegistryValue::Id(id)));
                    created.as_mut_vec().extend(properties.into_vec());
                    self.response
                        .created
                        .insert(client_id, Value::Object(created));
                }
                Outcome::NotCreated(client_id, err) => {
                    self.response.not_created.append(client_id, err)
                }
                Outcome::Updated(id, properties) => self.response.updated.append(
                    id,
                    (!properties.is_empty()).then_some(Value::Object(properties)),
                ),
                Outcome::NotUpdated(id, err) => self.response.not_updated.append(id, err),
                Outcome::Destroyed(id) => self.response.destroyed.push(id),
                Outcome::NotDestroyed(id, err) => self.response.not_destroyed.append(id, err),
            }
        }
    }
}
