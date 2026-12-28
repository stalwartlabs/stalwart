/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{
    error::IntoSetError,
    mapping::{
        RegistryGetResponse, RegistryQueryResponse, RegistrySetResponse,
        managed_script::{ScriptChanges, ServerSetProperties},
    },
    patch::{CheckObject, PatchObject, PatchOptions},
    query::RegistryQueryFilters,
};
use email::sieve::rules::{
    ManagedRule, ManagedScript, active_redirects, is_same_redirects, managed::ManagedSieveScript,
};
use jmap_proto::{error::set::SetError, method::query::QueryResponse};
use jmap_tools::{Key, Value};
use patch::RulePatches;
use registry::{
    jmap::{IntoValue, JmapValue},
    schema::{enums::Permission, prelude::Property, structs::MailRule},
};
use types::id::Id;

mod patch;

#[derive(Clone, Copy)]
struct Forwarding {
    is_allowed: bool,
    max_addresses: usize,
}

struct RuleWriter<'x> {
    script: &'x mut ManagedScript,
    forwarding: Forwarding,
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn mail_rules(mut self) -> trc::Result<Self> {
        let script = self.server.managed_script_read(self.account_id).await?;
        let mut ids = self.take_ids();
        for ManagedRule { id, rule } in script.rules {
            let id = Id::from(id);
            if ids.take(id) {
                self.insert(id, rule.into_value());
            }
        }
        self.not_found_ids(ids);
        Ok(self)
    }
}

impl RegistrySetResponse<'_> {
    pub(crate) async fn mail_rules(mut self) -> trc::Result<Self> {
        let can_forward = [
            Permission::JmapSieveScriptCreate,
            Permission::JmapSieveScriptUpdate,
            Permission::SievePutScript,
        ]
        .into_iter()
        .any(|permission| self.access_token.has_permission(permission));
        let runtime = &self.server.core.sieve.untrusted_runtime;
        let forwarding = Forwarding {
            is_allowed: can_forward,
            max_addresses: runtime.max_redirects().min(runtime.max_out_messages()),
        };

        let mut state = self.server.managed_script_load(self.account_id).await?;
        let mut changes = ScriptChanges::with_capacity(
            self.create.len() + self.update.len() + self.destroy.len(),
        );
        let mut writer = RuleWriter {
            script: &mut state.script,
            forwarding,
        };
        for (client_id, value) in self.create.drain() {
            changes.created(client_id, writer.create(value));
        }
        for (id, value) in self.update.drain(..) {
            changes.updated(id, writer.update(id.id(), value));
        }
        for id in self.destroy.drain(..) {
            changes.destroyed(id, writer.script.remove(id.id()).is_ok());
        }
        self.save_script(state, changes).await
    }
}

impl RegistryQueryResponse<'_> {
    pub(crate) async fn mail_rules(mut self) -> trc::Result<QueryResponse> {
        let account_id = self.request.account_id.document_id();
        self.request.extract_filters(|_, _, _| false)?;
        let params = self
            .request
            .extract_parameters(self.server.core.jmap.query_max_results, None)?;

        let mut matches = self
            .server
            .managed_script_read(account_id)
            .await?
            .rules
            .into_iter()
            .map(|rule| (rule.id, rule.rule.position))
            .collect::<Vec<_>>();
        match params.sort_by {
            Property::Id => matches.sort_unstable_by_key(|(id, _)| *id),
            Property::Position => matches.sort_unstable_by_key(|(id, position)| (*position, *id)),
            _ => return Err(params.unsupported_sort()),
        }
        if !params.sort_ascending {
            matches.reverse();
        }

        self.respond(matches.into_iter().map(|(id, _)| id), None)
    }
}

impl RuleWriter<'_> {
    fn create(
        &mut self,
        value: JmapValue<'_>,
    ) -> Result<(u64, ServerSetProperties), SetError<Property>> {
        let [omits_enabled, omits_position] =
            [Property::IsEnabled, Property::Position].map(|property| {
                value
                    .as_object()
                    .is_some_and(|object| !object.contains_key(&Key::Property(property)))
            });
        let sent_name = value
            .as_object()
            .and_then(|object| object.get(&Key::Property(Property::Name)))
            .cloned();
        let mut rule = MailRule::default();
        rule.set_from(value, PatchOptions::REFUSING_UNPATCHED)?;
        self.forwarding.validate(&rule, None)?;

        let id = self.script.next_id();
        self.script
            .upsert(ManagedRule { id, rule })
            .map_err(IntoSetError::into_set_error)?;
        let mut properties = ServerSetProperties::with_capacity(5);
        if let Some(ManagedRule { rule, .. }) = self.script.rule(id) {
            if omits_enabled {
                properties.insert_unchecked(Property::IsEnabled, rule.is_enabled.into_value());
            }
            if omits_position {
                properties.insert_unchecked(Property::Position, rule.position.into_value());
            }
            if sent_name.as_ref().and_then(Value::as_str).as_deref() != Some(&*rule.name) {
                properties.insert_unchecked(Property::Name, rule.name.clone().into_value());
            }
            properties.insert_unchecked(Property::Conditions, rule.conditions.clone().into_value());
            properties.insert_unchecked(Property::Actions, rule.actions.clone().into_value());
        }
        Ok((id, properties))
    }

    fn update(
        &mut self,
        id: u64,
        value: JmapValue<'_>,
    ) -> Result<ServerSetProperties, SetError<Property>> {
        let current = self.script.rule(id).ok_or_else(SetError::not_found)?;
        let mut patches = RulePatches::parse(value)?;
        let mut rule = current.rule.clone();
        patches.apply(&mut rule)?;
        self.forwarding.validate(&rule, Some(&current.rule))?;

        let requested = rule.clone();
        self.script
            .upsert(ManagedRule { id, rule })
            .map_err(IntoSetError::into_set_error)?;
        Ok(self
            .script
            .rule(id)
            .map(|stored| patches.changed_properties(&requested, &stored.rule))
            .unwrap_or_else(ServerSetProperties::new))
    }
}

impl Forwarding {
    fn validate(
        self,
        rule: &MailRule,
        current: Option<&MailRule>,
    ) -> Result<(), SetError<Property>> {
        rule.check()?;
        let redirect = active_redirects(rule);
        let addresses = redirect.map_or(0, |redirect| redirect.addresses.len());
        if addresses == 0
            || current.is_some_and(|current| is_same_redirects(active_redirects(current), redirect))
        {
            Ok(())
        } else if !self.is_allowed {
            Err(SetError::forbidden()
                .with_description("Forwarding rules require permission to write Sieve scripts."))
        } else if addresses > self.max_addresses {
            Err(SetError::invalid_properties().with_description(format!(
                "The rule forwards to {addresses} addresses, but the server forwards a message to at most {} (maxRedirects and maxOutMessages).",
                self.max_addresses
            )))
        } else {
            Ok(())
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../../stalwart-tests/unit/jmap/src/registry/mapping/mail_rule/tests.rs"]
mod tests;
