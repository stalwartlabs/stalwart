/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::patch::{EmailPatch, EmailPatchError, EmailPatchValue};
use common::{MAX_RECEIVED_AT, MessageStoreCache, Server, auth::AccessToken};
use email::cache::{email::MessageAccess, mailbox::MailboxCacheAccess};
use jmap_proto::{
    error::set::SetError,
    object::email::{EmailProperty, EmailValue},
    types::date::UTCDate,
};
use jmap_tools::Value;
use types::{acl::Acl, id::Id, keyword::Keyword};

type EmailField<'x> = (EmailProperty, Value<'x, EmailProperty, EmailValue>);

#[derive(Default)]
pub(super) struct Placement {
    pub mailbox_ids: Vec<u32>,
    pub keywords: Vec<Keyword>,
    pub received_at: Option<u64>,
}

pub(super) trait MailboxAccess {
    fn message_access(
        &self,
        access_token: &AccessToken,
        account_id: u32,
        acl: Acl,
    ) -> MessageAccess;

    fn check_target(
        &self,
        mailbox_id: u32,
        can_add: &MessageAccess,
    ) -> Result<(), SetError<EmailProperty>>;
}

pub(super) trait ReceivedAt {
    fn received_at(&self) -> u64;
}

impl Placement {
    pub fn apply<'x>(
        &mut self,
        property: EmailProperty,
        value: Value<'x, EmailProperty, EmailValue>,
    ) -> Result<Option<EmailField<'x>>, SetError<EmailProperty>> {
        match (property, value) {
            (EmailProperty::MailboxIds, ids @ Value::Object(_)) => {
                self.mailbox_ids = ids.into_mailbox_ids().collect();
            }
            (EmailProperty::Keywords, keywords @ Value::Object(_)) => {
                self.keywords = keywords.into_keywords()?;
            }
            (EmailProperty::Pointer(pointer), value) => match EmailPatch::parse(&pointer, value) {
                Ok(patch) => self.patch(patch),
                Err(_) => return Err(SetError::invalid_properties().with_pointer(pointer)),
            },
            (EmailProperty::ReceivedAt, Value::Element(EmailValue::Date(date))) => {
                self.received_at = Some(date.received_at());
            }
            field => return Ok(Some(field)),
        }
        Ok(None)
    }

    pub fn check(
        &self,
        server: &Server,
        cache: &MessageStoreCache,
        can_add: &MessageAccess,
    ) -> Result<(), SetError<EmailProperty>> {
        if self.mailbox_ids.is_empty() {
            return Err(SetError::invalid_property(
                EmailProperty::MailboxIds,
                "Message has to belong to at least one mailbox.",
            ));
        }
        for mailbox_id in &self.mailbox_ids {
            cache.check_target(*mailbox_id, can_add)?;
        }
        server
            .core
            .email
            .limits
            .validate_email(self.mailbox_ids.len(), &self.keywords)
            .map_err(SetError::from)
    }

    fn patch(&mut self, patch: EmailPatch) {
        match patch {
            EmailPatch::SetKeyword(keyword) => {
                if !self.keywords.contains(&keyword) {
                    self.keywords.push(keyword);
                }
            }
            EmailPatch::RemoveKeyword(keyword) => {
                self.keywords.retain(|current| *current != keyword);
            }
            EmailPatch::AddMailbox(mailbox_id) => {
                if !self.mailbox_ids.contains(&mailbox_id) {
                    self.mailbox_ids.push(mailbox_id);
                }
            }
            EmailPatch::RemoveMailbox(mailbox_id) => {
                self.mailbox_ids.retain(|current| *current != mailbox_id);
            }
        }
    }
}

impl MailboxAccess for MessageStoreCache {
    fn message_access(
        &self,
        access_token: &AccessToken,
        account_id: u32,
        acl: Acl,
    ) -> MessageAccess {
        if access_token.is_member(account_id) {
            MessageAccess::All
        } else {
            MessageAccess::Mailboxes(self.shared_mailboxes(access_token, acl))
        }
    }

    fn check_target(
        &self,
        mailbox_id: u32,
        can_add: &MessageAccess,
    ) -> Result<(), SetError<EmailProperty>> {
        if !self.has_mailbox_id(&mailbox_id) {
            Err(SetError::invalid_property(
                EmailProperty::MailboxIds,
                format!("mailboxId {} does not exist.", Id::from(mailbox_id)),
            ))
        } else if !can_add.allows_mailbox(mailbox_id) {
            Err(SetError::forbidden().with_description(format!(
                "You are not allowed to add messages to mailbox {}.",
                Id::from(mailbox_id)
            )))
        } else {
            Ok(())
        }
    }
}

impl ReceivedAt for UTCDate {
    fn received_at(&self) -> u64 {
        self.timestamp().clamp(0, MAX_RECEIVED_AT as i64) as u64
    }
}
