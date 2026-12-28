/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jmap_proto::{
    method::set::SetResponse,
    object::sieve::{Sieve, SieveProperty, SieveSetArguments},
    request::reference::MaybeIdReference,
};
use jmap_tools::{Map, Value};
use store::write::{BatchBuilder, PendingId, Slot};
use types::{
    collection::{Collection, SyncCollection},
    field::PrincipalField,
    id::Id,
};

#[derive(Debug, Clone, Copy)]
pub(super) struct ActiveState {
    script_id: PendingId,
    is_active: bool,
}

#[derive(Debug, Clone, Copy)]
enum Requested {
    Nothing,
    Unresolved,
    Script(PendingId),
}

#[derive(Debug, Clone, Copy)]
enum Deactivate {
    No,
    Always,
    IfActive(u32),
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Activation {
    requested: Requested,
    deactivate: Deactivate,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ActiveScriptChange {
    activated: Option<PendingId>,
    deactivated: Option<u32>,
}

impl ActiveState {
    pub fn new(script_id: impl Into<PendingId>, is_active: bool) -> Self {
        ActiveState {
            script_id: script_id.into(),
            is_active,
        }
    }
}

impl Activation {
    pub fn new(arguments: &SieveSetArguments, is_available: impl Fn(&Id) -> bool) -> Self {
        Activation {
            requested: match &arguments.on_success_activate_script {
                Some(MaybeIdReference::Id(id)) if is_available(id) => {
                    Requested::Script(PendingId::Assigned(id.document_id()))
                }
                Some(MaybeIdReference::Id(_)) | None => Requested::Nothing,
                Some(_) => Requested::Unresolved,
            },
            deactivate: if arguments.on_success_deactivate_script == Some(true) {
                Deactivate::Always
            } else {
                Deactivate::No
            },
        }
    }

    pub fn activate(&mut self, slot: Slot) {
        self.requested = Requested::Script(PendingId::Slot(slot));
    }

    pub fn with_active_states(mut self, states: &[ActiveState], active_id: Option<u32>) -> Self {
        let [state] = states else {
            return self;
        };
        let active_id = active_id.filter(|id| state.script_id == PendingId::Assigned(*id));
        match (state.is_active, active_id) {
            (true, None) if matches!(self.requested, Requested::Nothing) => {
                self.requested = Requested::Script(state.script_id);
            }
            (false, Some(active_id)) if matches!(self.deactivate, Deactivate::No) => {
                self.deactivate = Deactivate::IfActive(active_id);
            }
            _ => {}
        }
        self
    }

    pub fn write(
        self,
        account_id: u32,
        active_id: Option<u32>,
        batch: &mut BatchBuilder,
    ) -> Option<ActiveScriptChange> {
        let activated = match self.requested {
            Requested::Script(script_id) => Some(script_id),
            Requested::Nothing | Requested::Unresolved => None,
        };
        if activated.is_none() && matches!(self.deactivate, Deactivate::No) {
            return None;
        }

        batch
            .with_account_id(account_id)
            .with_collection(Collection::Principal)
            .with_document(0);
        let deactivated = match (activated, self.deactivate) {
            (Some(script_id), _) => {
                batch.set(PrincipalField::ActiveScriptId, script_id);
                active_id.filter(|id| PendingId::Assigned(*id) != script_id)
            }
            (None, Deactivate::IfActive(document_id)) => {
                batch.clear_if_equals(PrincipalField::ActiveScriptId, document_id);
                Some(document_id)
            }
            (None, _) => {
                batch.clear(PrincipalField::ActiveScriptId);
                active_id
            }
        };

        let newly_activated = activated
            .and_then(PendingId::assigned)
            .filter(|document_id| active_id != Some(*document_id));
        for document_id in [deactivated, newly_activated].into_iter().flatten() {
            batch
                .with_account_id(account_id)
                .with_collection(Collection::SieveScript)
                .with_document(document_id)
                .log_item_update(SyncCollection::SieveScript, None);
        }

        Some(ActiveScriptChange {
            activated,
            deactivated,
        })
    }
}

impl ActiveScriptChange {
    pub fn activates(&self, slot: Slot) -> bool {
        self.activated == Some(PendingId::Slot(slot))
    }

    pub fn report(self, response: &mut SetResponse<Sieve>) {
        for (document_id, is_active) in [
            (self.activated.and_then(PendingId::assigned), true),
            (self.deactivated, false),
        ] {
            let Some(document_id) = document_id else {
                continue;
            };
            match response
                .updated
                .get_mut_or_insert_with(Id::from(document_id), || None)
            {
                Some(Value::Object(properties)) => {
                    properties.insert(SieveProperty::IsActive, is_active);
                }
                entry => {
                    *entry = Some(Value::Object(
                        Map::with_capacity(1).with_key_value(SieveProperty::IsActive, is_active),
                    ));
                }
            }
        }
    }
}
