/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    server_set::CreatedValue,
    writer::{Current, MailboxWriter},
};
use crate::api::{acl::JmapRights, set::PatchTarget};
use common::{
    sharing::EffectiveAcl,
    storage::parent_ref::{CreateResolver, ParentRef},
};
use email::{cache::mailbox::MailboxCacheAccess, mailbox::Mailbox};
use jmap_proto::{
    error::set::SetError,
    method::set::SetResponse,
    object::mailbox::{self, MailboxProperty, MailboxValue},
    references::resolve::ResolveCreatedReference,
};
use jmap_tools::{Key, Map, Value};
use std::mem;
use types::{collection::Collection, id::Id, special_use::SpecialUse};

const SERVER_SET_MISMATCH: &str = "Server-set property does not match the current value.";
const INVALID_VALUE: &str = "Invalid property or value.";
const SORT_ORDER_LIMIT: u32 = 1 << 31;

pub(super) struct MailboxPatch {
    pub mailbox: Mailbox,
    pub parent: ParentRef,
    pub has_acl_changes: bool,
    pub adjusted_name: Option<CreatedValue>,
}

impl MailboxWriter<'_> {
    pub(super) fn parse(
        &self,
        object: Map<'_, MailboxProperty, MailboxValue>,
        current: Option<&Current>,
        response: &SetResponse<mailbox::Mailbox>,
    ) -> Result<MailboxPatch, SetError<MailboxProperty>> {
        let mailbox = current.map_or_else(
            || Mailbox::new(String::new()),
            |current| current.mailbox.inner.clone(),
        );
        let mut patch = MailboxPatch {
            parent: ParentRef::from_stored(mailbox.parent_id),
            mailbox,
            has_acl_changes: false,
            adjusted_name: None,
        };
        let resolver = current
            .is_none()
            .then(|| CreateResolver::new(&self.created_slots));

        for (property, mut value) in object.into_vec() {
            match &resolver {
                Some(resolver) => resolver.resolve_self_references(&mut value, 0, false)?,
                None => response.resolve_self_references(&mut value, 0, false)?,
            }
            match property {
                Key::Property(property) => {
                    self.apply_property(&mut patch, property, value, current, resolver.as_ref())?;
                }
                property => {
                    return Err(SetError::invalid_property(
                        property.into_owned(),
                        INVALID_VALUE,
                    ));
                }
            }
        }
        patch.mailbox.parent_id = patch.parent.as_stored();

        Ok(patch)
    }

    fn apply_property(
        &self,
        patch: &mut MailboxPatch,
        property: MailboxProperty,
        value: Value<'_, MailboxProperty, MailboxValue>,
        current: Option<&Current>,
        resolver: Option<&CreateResolver<'_>>,
    ) -> Result<(), SetError<MailboxProperty>> {
        let mailbox = &mut patch.mailbox;
        match (property, value) {
            (MailboxProperty::Name, Value::Str(value)) => {
                let name = value.trim();
                self.validate_name(name)?;
                if name.len() != value.len() {
                    patch.adjusted_name = Some(Value::Str(name.to_string().into()));
                }
                mailbox.name = name.into();
            }
            (MailboxProperty::ParentId, Value::Element(MailboxValue::Id(id))) => {
                patch.parent = self.parse_parent(id, resolver)?;
            }
            (MailboxProperty::ParentId, Value::Null) => {
                patch.parent = ParentRef::ROOT;
            }
            (MailboxProperty::IsSubscribed, Value::Bool(subscribe)) => {
                let account_id = self
                    .access_token
                    .personal_id(self.account_id, Collection::Mailbox);
                if !subscribe {
                    mailbox.subscribers.retain(|id| *id != account_id);
                } else if !mailbox.subscribers.contains(&account_id) {
                    mailbox.subscribers.push(account_id);
                }
            }
            (MailboxProperty::Role, Value::Element(MailboxValue::Role(role))) => {
                mailbox.set_role(role);
            }
            (MailboxProperty::Role, Value::Null) => {
                mailbox.set_role(SpecialUse::None);
            }
            (MailboxProperty::SortOrder, Value::Number(value))
                if let Some(sort_order) = value
                    .as_u64()
                    .and_then(|sort_order| u32::try_from(sort_order).ok())
                    .filter(|sort_order| *sort_order < SORT_ORDER_LIMIT) =>
            {
                mailbox.sort_order = Some(sort_order);
            }
            (MailboxProperty::ShareWith, value) => {
                mailbox.acls = JmapRights::acl_set::<mailbox::Mailbox>(value)?;
                patch.has_acl_changes = true;
            }
            (MailboxProperty::Pointer(pointer), value)
                if pointer.starts_with(&MailboxProperty::ShareWith) =>
            {
                let mut path = pointer.iter();
                path.next();
                mailbox.acls = JmapRights::acl_patch::<mailbox::Mailbox>(
                    mem::take(&mut mailbox.acls),
                    path,
                    value,
                )?;
                patch.has_acl_changes = true;
            }
            (MailboxProperty::Id, value) => {
                current
                    .map_or(PatchTarget::Create, |current| {
                        PatchTarget::Update(Id::from(current.document_id))
                    })
                    .check_id(MailboxProperty::Id, &value)?;
            }
            (MailboxProperty::MyRights, value) if let Some(current) = current => {
                if !self.has_rights(current, &value) {
                    return Err(SetError::invalid_property(
                        MailboxProperty::MyRights,
                        SERVER_SET_MISMATCH,
                    ));
                }
            }
            (
                property @ (MailboxProperty::TotalEmails
                | MailboxProperty::UnreadEmails
                | MailboxProperty::TotalThreads
                | MailboxProperty::UnreadThreads),
                Value::Number(value),
            ) if let Some(current) = current => {
                if value.as_u64() != Some(self.counter(current.document_id, &property) as u64) {
                    return Err(SetError::invalid_property(property, SERVER_SET_MISMATCH));
                }
            }
            (property, _) => return Err(SetError::invalid_property(property, INVALID_VALUE)),
        }

        Ok(())
    }

    fn validate_name(&self, name: &str) -> Result<(), SetError<MailboxProperty>> {
        if name.is_empty() {
            return Err(SetError::invalid_property(
                MailboxProperty::Name,
                "Mailbox name cannot be empty.",
            ));
        }
        self.server
            .core
            .email
            .validate_mailbox_name(name)
            .map_err(|err| SetError::invalid_property(MailboxProperty::Name, err.description()))
    }

    fn parse_parent(
        &self,
        id: Id,
        resolver: Option<&CreateResolver<'_>>,
    ) -> Result<ParentRef, SetError<MailboxProperty>> {
        let missing =
            || SetError::invalid_properties().with_description("Parent ID does not exist.");
        let parent = ParentRef::from_client_id(id, resolver).ok_or_else(missing)?;
        match parent.document_id() {
            Some(_) if self.will_destroy.contains(&id) => {
                Err(SetError::will_destroy().with_description("Parent ID will be destroyed."))
            }
            Some(document_id) if !self.cache.has_mailbox_id(&document_id) => Err(missing()),
            _ => Ok(parent),
        }
    }

    fn has_rights(
        &self,
        current: &Current,
        value: &Value<'_, MailboxProperty, MailboxValue>,
    ) -> bool {
        let rights = if self.is_shared {
            JmapRights::rights::<mailbox::Mailbox>(
                current.mailbox.inner.acls.effective_acl(self.access_token),
            )
        } else {
            JmapRights::all_rights::<mailbox::Mailbox>()
        };
        match (value, &rights) {
            (Value::Object(requested), Value::Object(rights)) => {
                requested.len() == rights.len()
                    && requested
                        .iter()
                        .all(|(right, value)| rights.get(right) == Some(value))
            }
            _ => false,
        }
    }

    fn counter(&self, document_id: u32, property: &MailboxProperty) -> usize {
        self.counters
            .get(&document_id)
            .map_or(0, |counters| match property {
                MailboxProperty::TotalEmails => counters.total,
                MailboxProperty::UnreadEmails => counters.unread,
                MailboxProperty::TotalThreads => counters.threads.len(),
                _ => counters.unread_threads.len(),
            })
    }
}
