/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jmap_proto::{
    method::set::SetRequest,
    object::mailbox::{self, MailboxProperty, MailboxValue},
    request::MaybeInvalid,
};
use jmap_tools::{Key, Map, Value};

pub(super) type CreatedValue = Value<'static, MailboxProperty, MailboxValue>;

#[derive(Clone, Copy)]
pub(super) struct Omitted {
    parent_id: bool,
    role: bool,
    sort_order: bool,
    is_subscribed: bool,
}

impl Omitted {
    pub fn from_create(object: &Map<'_, MailboxProperty, MailboxValue>) -> Self {
        let mut omitted = Omitted {
            parent_id: true,
            role: true,
            sort_order: true,
            is_subscribed: true,
        };
        for key in object.keys() {
            match key {
                Key::Property(MailboxProperty::ParentId) => omitted.parent_id = false,
                Key::Property(MailboxProperty::Role) => omitted.role = false,
                Key::Property(MailboxProperty::SortOrder) => omitted.sort_order = false,
                Key::Property(MailboxProperty::IsSubscribed) => omitted.is_subscribed = false,
                _ => {}
            }
        }
        omitted
    }

    pub fn server_set(
        self,
        my_rights: CreatedValue,
    ) -> impl Iterator<Item = (MailboxProperty, CreatedValue)> {
        [
            (MailboxProperty::TotalEmails, Value::Number(0u64.into())),
            (MailboxProperty::UnreadEmails, Value::Number(0u64.into())),
            (MailboxProperty::TotalThreads, Value::Number(0u64.into())),
            (MailboxProperty::UnreadThreads, Value::Number(0u64.into())),
            (MailboxProperty::MyRights, my_rights),
        ]
        .into_iter()
        .chain(
            [
                (self.parent_id, MailboxProperty::ParentId, Value::Null),
                (self.role, MailboxProperty::Role, Value::Null),
                (
                    self.sort_order,
                    MailboxProperty::SortOrder,
                    Value::Number(0u64.into()),
                ),
                (
                    self.is_subscribed,
                    MailboxProperty::IsSubscribed,
                    Value::Bool(false),
                ),
            ]
            .into_iter()
            .filter_map(|(is_omitted, property, value)| is_omitted.then_some((property, value))),
        )
    }
}

pub(super) struct RequestedCounters {
    pub mailbox_ids: Vec<u32>,
    pub threads: bool,
}

pub(super) trait MailboxSetRequest {
    fn changes_names(&self) -> bool;

    fn requested_counters(&self) -> RequestedCounters;
}

impl MailboxSetRequest for SetRequest<'_, mailbox::Mailbox> {
    fn changes_names(&self) -> bool {
        self.has_creates()
            || self
                .update
                .iter()
                .flat_map(|update| update.iter())
                .filter_map(|(_, object)| object.as_object())
                .flat_map(|object| object.keys())
                .any(|key| {
                    matches!(
                        key,
                        Key::Property(MailboxProperty::Name | MailboxProperty::ParentId)
                    )
                })
    }

    fn requested_counters(&self) -> RequestedCounters {
        let mut requested = RequestedCounters {
            mailbox_ids: Vec::new(),
            threads: false,
        };
        for (id, object) in self.update.iter().flat_map(|update| update.iter()) {
            let (MaybeInvalid::Value(id), Value::Object(object)) = (id, object) else {
                continue;
            };
            let mut has_counters = false;
            for key in object.keys() {
                match key {
                    Key::Property(MailboxProperty::TotalEmails | MailboxProperty::UnreadEmails) => {
                        has_counters = true;
                    }
                    Key::Property(
                        MailboxProperty::TotalThreads | MailboxProperty::UnreadThreads,
                    ) => {
                        has_counters = true;
                        requested.threads = true;
                    }
                    _ => {}
                }
            }
            if has_counters {
                requested.mailbox_ids.push(id.document_id());
            }
        }
        requested
    }
}
