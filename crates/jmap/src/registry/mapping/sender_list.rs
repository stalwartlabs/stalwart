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
use email::sieve::rules::{RuleError, SenderListKind, managed::ManagedSieveScript};
use jmap_proto::{error::set::SetError, method::query::QueryResponse};
use registry::{
    jmap::{IntoValue, JmapValue},
    schema::{
        prelude::Property,
        structs::{BlockedSender, SafeSender},
    },
};
use store::registry::RegistryFilterOp;
use types::id::Id;

trait ParseSender {
    fn parse_address(self, value: JmapValue<'_>) -> Result<String, SetError<Property>>;
}

trait ParseEntry: Sized {
    fn parse_entry(value: JmapValue<'_>) -> Result<Self, SetError<Property>>;
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn sender_list(mut self, kind: SenderListKind) -> trc::Result<Self> {
        let script = self.server.managed_script_read(self.account_id).await?;
        let mut ids = self.take_ids();
        for entry in script.into_senders(kind) {
            let id = Id::from(entry.id);
            if ids.take(id) {
                let address = entry.entry;
                self.insert(
                    id,
                    match kind {
                        SenderListKind::Blocked => BlockedSender { address }.into_value(),
                        SenderListKind::Safe => SafeSender { address }.into_value(),
                    },
                );
            }
        }
        self.not_found_ids(ids);
        Ok(self)
    }
}

impl RegistrySetResponse<'_> {
    pub(crate) async fn sender_list(mut self, kind: SenderListKind) -> trc::Result<Self> {
        self.fail_all_update("Entries cannot be changed, remove the entry and add a new one.");

        let mut state = self.server.managed_script_load(self.account_id).await?;
        let list = state.script.senders_mut(kind);
        let mut changes = ScriptChanges::with_capacity(self.create.len() + self.destroy.len());
        for id in self.destroy.drain(..) {
            changes.destroyed(id, list.remove(id.id()).is_some());
        }
        for (client_id, value) in self.create.drain() {
            let result = kind.parse_address(value).and_then(|address| {
                list.insert(&address)
                    .map(|id| (id, ServerSetProperties::new()))
                    .map_err(|err| match err {
                        RuleError::EntryExists(id) => SetError::already_exists()
                            .with_existing_id(Id::from(id))
                            .with_description(err.to_string()),
                        RuleError::TooManyEntries => {
                            SetError::over_quota().with_description(err.to_string())
                        }
                        err => err.into_set_error().with_property(Property::Address),
                    })
            });
            changes.created(client_id, result);
        }
        self.save_script(state, changes).await
    }
}

impl RegistryQueryResponse<'_> {
    pub(crate) async fn sender_list(mut self, kind: SenderListKind) -> trc::Result<QueryResponse> {
        let mut needle = None;
        self.request.extract_filters(|property, op, value| {
            if property == Property::Address
                && op == RegistryFilterOp::Equal
                && needle.is_none()
                && let Some(value) = value.as_str()
            {
                needle = Some(value.trim().to_lowercase());
                true
            } else {
                false
            }
        })?;
        let has_sort = self
            .request
            .sort
            .as_ref()
            .is_some_and(|sort| !sort.is_empty());
        let params = self
            .request
            .extract_parameters(self.server.core.jmap.query_max_results, None)?;
        let (sort_by_id, is_ascending) = match params.sort_by {
            Property::Id if has_sort => (true, params.sort_ascending),
            Property::Id => (false, true),
            Property::Address => (false, params.sort_ascending),
            _ => return Err(params.unsupported_sort()),
        };

        let script = self
            .server
            .managed_script_read(self.request.account_id.document_id())
            .await?;
        let mut matches = script
            .senders(kind)
            .iter()
            .filter(|entry| {
                needle
                    .as_deref()
                    .is_none_or(|needle| entry.entry.contains(needle))
            })
            .map(|entry| entry.id)
            .collect::<Vec<_>>();
        if sort_by_id {
            matches.sort_unstable();
        }
        if !is_ascending {
            matches.reverse();
        }

        self.respond(matches, None)
    }
}

impl ParseSender for SenderListKind {
    fn parse_address(self, value: JmapValue<'_>) -> Result<String, SetError<Property>> {
        match self {
            SenderListKind::Blocked => BlockedSender::parse_entry(value).map(|entry| entry.address),
            SenderListKind::Safe => SafeSender::parse_entry(value).map(|entry| entry.address),
        }
    }
}

impl<T: PatchObject + CheckObject + Default> ParseEntry for T {
    fn parse_entry(value: JmapValue<'_>) -> Result<Self, SetError<Property>> {
        let mut entry = T::default();
        entry.set_from(value, PatchOptions::REFUSING_UNPATCHED)?;
        entry.check()?;
        Ok(entry)
    }
}
