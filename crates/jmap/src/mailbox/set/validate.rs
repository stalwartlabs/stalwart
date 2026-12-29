/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    patch::MailboxPatch,
    writer::{Current, MailboxWriter, NameClaim},
};
use crate::api::acl::JmapAcl;
use common::{
    sharing::{EffectiveAcl, grants::ShareUpdate},
    storage::parent_ref::ParentRef,
};
use email::{
    cache::mailbox::MailboxCacheAccess,
    mailbox::{
        index::FoldedName,
        role::{RoleChange, RoleChangeError},
    },
};
use jmap_proto::{
    error::set::SetError,
    object::mailbox::{self, MailboxProperty, MailboxValue},
};
use jmap_tools::{Key, Map};
use types::{
    acl::{Acl, AclGrant},
    collection::Collection,
    id::Id,
    special_use::SpecialUse,
};
use utils::map::bitmap::Bitmap;

const TOO_DEEP: &str = "Mailbox parent-child relationship is too deep.";

pub(super) trait MailboxChanges {
    fn is_subscription_only(&self) -> bool;

    fn changes_sharing(&self) -> bool;

    fn check_rights(
        &self,
        acl: Bitmap<Acl>,
        has_metadata: bool,
    ) -> Result<(), SetError<MailboxProperty>>;
}

impl MailboxChanges for Map<'_, MailboxProperty, MailboxValue> {
    fn is_subscription_only(&self) -> bool {
        self.keys().all(|key| {
            matches!(
                key,
                Key::Property(
                    MailboxProperty::IsSubscribed
                        | MailboxProperty::Id
                        | MailboxProperty::MyRights
                        | MailboxProperty::TotalEmails
                        | MailboxProperty::UnreadEmails
                        | MailboxProperty::TotalThreads
                        | MailboxProperty::UnreadThreads
                )
            )
        })
    }

    fn changes_sharing(&self) -> bool {
        self.keys().any(|key| match key {
            Key::Property(MailboxProperty::ShareWith) => true,
            Key::Property(MailboxProperty::Pointer(pointer)) => {
                pointer.starts_with(&MailboxProperty::ShareWith)
            }
            _ => false,
        })
    }

    fn check_rights(
        &self,
        acl: Bitmap<Acl>,
        has_metadata: bool,
    ) -> Result<(), SetError<MailboxProperty>> {
        let is_readable = acl.contains(Acl::Read);
        let description = if has_metadata && !is_readable {
            return Err(SetError::not_found());
        } else if self.is_subscription_only() {
            if is_readable {
                return Ok(());
            }
            "You are not allowed to access this mailbox."
        } else if !acl.contains(Acl::Modify) {
            "You are not allowed to modify this mailbox."
        } else if !acl.contains(Acl::Share) && self.changes_sharing() {
            "You are not allowed to change the permissions of this mailbox."
        } else {
            return Ok(());
        };
        Err(SetError::forbidden().with_description(description))
    }
}

impl MailboxWriter<'_> {
    pub(super) fn check_parent(
        &self,
        parent: ParentRef,
        current: Option<&Current>,
    ) -> Result<Option<usize>, SetError<MailboxProperty>> {
        if current.is_some_and(|current| {
            ParentRef::from_stored(current.mailbox.inner.parent_id) == parent
        }) {
            return Ok(None);
        }

        let invalid_parent =
            |description| SetError::invalid_property(MailboxProperty::ParentId, description);
        let max_level = self.server.core.email.mailbox_max_depth;
        if let Some(slot) = parent.slot() {
            let level = self.created_levels.get(&slot).map_or(1, |level| level + 1);
            return if level <= max_level {
                Ok(Some(level))
            } else {
                Err(invalid_parent(TOO_DEEP))
            };
        }

        let mut ancestor = parent.document_id();
        for level in 1..=max_level {
            let Some(ancestor_id) = ancestor else {
                return if level == 1 && self.is_shared {
                    Err(SetError::forbidden()
                        .with_description("You are not allowed to create root folders."))
                } else {
                    Ok(Some(level))
                };
            };
            if current.is_some_and(|current| current.document_id == ancestor_id) {
                return Err(invalid_parent("Mailbox cannot be a parent of itself."));
            }
            let mailbox = self
                .cache
                .mailbox_by_id(&ancestor_id)
                .ok_or_else(|| invalid_parent("Mailbox parent does not exist."))?;
            if level == 1
                && self.is_shared
                && !mailbox
                    .acls
                    .as_slice()
                    .effective_acl(self.access_token)
                    .contains(Acl::CreateChild)
            {
                return Err(SetError::forbidden().with_description(
                    "You are not allowed to create sub mailboxes under this mailbox.",
                ));
            }
            ancestor = match self.moved.get(&ancestor_id) {
                Some(parent_id) => *parent_id,
                None => mailbox.parent_id(),
            };
        }

        Err(invalid_parent(TOO_DEEP))
    }

    pub(super) fn check_role(
        &self,
        patch: &MailboxPatch,
        current: Option<&Current>,
    ) -> Result<Option<SpecialUse>, SetError<MailboxProperty>> {
        let role = patch.mailbox.role();
        let (change, is_changed) = match current {
            Some(current) => {
                let current_role = current.mailbox.inner.role();
                (
                    RoleChange::Update {
                        document_id: current.document_id,
                        current: current_role,
                        role,
                    },
                    current_role != role,
                )
            }
            None => (RoleChange::Create { role }, true),
        };
        let new_role = Some(role).filter(|role| is_changed && *role != SpecialUse::None);
        change
            .validate(&self.cache)
            .and_then(|()| match new_role {
                Some(role) if self.claimed_roles.contains(&role) => {
                    Err(RoleChangeError::InUse(role))
                }
                new_role => Ok(new_role),
            })
            .map_err(|err| SetError::invalid_property(MailboxProperty::Role, err.to_string()))
    }

    pub(super) fn claim_name(
        &self,
        patch: &MailboxPatch,
        current: Option<&Current>,
    ) -> Result<Option<NameClaim>, SetError<MailboxProperty>> {
        let name = &patch.mailbox.name;
        if name.is_empty() {
            return Err(SetError::invalid_property(
                MailboxProperty::Name,
                "Mailbox name cannot be empty.",
            ));
        }
        if current.is_some_and(|current| {
            current.mailbox.inner.name == *name
                && current.mailbox.inner.parent_id == patch.mailbox.parent_id
        }) {
            return Ok(None);
        }

        let folded_name = FoldedName::new(name);
        let existing_id = patch.parent.cache_id().and_then(|parent_id| {
            self.cache
                .mailboxes
                .items
                .iter()
                .find(|mailbox| {
                    current.is_none_or(|current| current.document_id != mailbox.document_id)
                        && mailbox.parent_id() == parent_id
                        && folded_name.matches(&mailbox.name)
                })
                .map(|mailbox| mailbox.document_id)
        });
        let claim = (patch.parent, folded_name.into_string());
        let err = match (existing_id, self.claimed_names.get(&claim)) {
            (Some(existing_id), _) => {
                SetError::already_exists().with_existing_id(Id::from(existing_id))
            }
            (None, Some(Some(claimed_id))) => {
                SetError::already_exists().with_existing_id(Id::from(*claimed_id))
            }
            (None, Some(None)) => {
                SetError::invalid_properties().with_property(MailboxProperty::Name)
            }
            (None, None) => return Ok(Some(claim)),
        };
        Err(err.with_description(format!("A mailbox with name '{name}' already exists.")))
    }

    pub(super) async fn check_sharing(
        &self,
        patch: &MailboxPatch,
        current: Option<&Current>,
    ) -> Result<(), SetError<MailboxProperty>> {
        if !patch.has_acl_changes || patch.mailbox.acls.is_empty() {
            return Ok(());
        }

        let current_acls = current.map_or(&[] as &[AclGrant], |current| {
            current.mailbox.inner.acls.as_slice()
        });
        let actor = self.is_shared.then(|| match current {
            Some(_) => current_acls.effective_acl(self.access_token),
            None => patch
                .parent
                .document_id()
                .and_then(|parent_id| self.cache.mailbox_by_id(&parent_id))
                .map(|parent| parent.acls.as_slice().effective_acl(self.access_token))
                .unwrap_or_default(),
        });
        self.server
            .validate_sharing::<mailbox::Mailbox, _>(
                self.access_token,
                ShareUpdate {
                    collection: Collection::Mailbox,
                    owner_id: self.account_id,
                    actor,
                    current: current_acls,
                    max_shares: self.server.core.groupware.max_shares_per_item,
                },
                &patch.mailbox.acls,
            )
            .await
    }
}
