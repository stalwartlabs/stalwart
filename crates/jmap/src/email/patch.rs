/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jmap_proto::{
    error::set::SetError,
    object::email::{EmailProperty, EmailValue},
};
use jmap_tools::{JsonPointer, JsonPointerItem, Key, Value};
use types::keyword::Keyword;

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap/src/email/patch.rs"]
mod tests;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum EmailPatch {
    SetKeyword(Keyword),
    RemoveKeyword(Keyword),
    AddMailbox(u32),
    RemoveMailbox(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InvalidEmailPatch {
    Path,
    Value,
}

pub(super) trait EmailPatchValue {
    fn into_keywords(self) -> Result<Vec<Keyword>, SetError<EmailProperty>>;

    fn into_mailbox_ids(self) -> impl Iterator<Item = u32>;
}

pub(super) trait EmailPatchError {
    fn invalid_keywords() -> Self;

    fn conflicting_patch(property: EmailProperty) -> Self;

    fn with_pointer(self, pointer: JsonPointer<EmailProperty>) -> Self;
}

impl EmailPatch {
    pub fn parse(
        pointer: &JsonPointer<EmailProperty>,
        value: Value<'_, EmailProperty, EmailValue>,
    ) -> Result<Self, InvalidEmailPatch> {
        let mut path = pointer.iter();
        let (Some(JsonPointerItem::Key(Key::Property(property))), Some(item), None) =
            (path.next(), path.next(), path.next())
        else {
            return Err(InvalidEmailPatch::Path);
        };
        if !matches!(
            property,
            EmailProperty::Keywords | EmailProperty::MailboxIds
        ) || matches!(item, JsonPointerItem::Invalid(_))
        {
            return Err(InvalidEmailPatch::Path);
        }
        let is_set = match value {
            Value::Bool(is_set) => is_set,
            Value::Null => false,
            _ => return Err(InvalidEmailPatch::Value),
        };
        match (property, item) {
            (
                EmailProperty::Keywords,
                JsonPointerItem::Key(Key::Property(EmailProperty::Keyword(keyword))),
            ) => Ok(if is_set {
                EmailPatch::SetKeyword(keyword.clone())
            } else {
                EmailPatch::RemoveKeyword(keyword.clone())
            }),
            (
                EmailProperty::MailboxIds,
                JsonPointerItem::Key(Key::Property(EmailProperty::IdValue(id))),
            ) => Ok(if is_set {
                EmailPatch::AddMailbox(id.document_id())
            } else {
                EmailPatch::RemoveMailbox(id.document_id())
            }),
            _ => Err(InvalidEmailPatch::Value),
        }
    }
}

impl EmailPatchValue for Value<'_, EmailProperty, EmailValue> {
    fn into_keywords(self) -> Result<Vec<Keyword>, SetError<EmailProperty>> {
        self.into_expanded_boolean_set()
            .map(|keyword| keyword.try_into_property()?.try_into_keyword())
            .collect::<Option<Vec<_>>>()
            .ok_or_else(SetError::invalid_keywords)
    }

    fn into_mailbox_ids(self) -> impl Iterator<Item = u32> {
        self.into_expanded_boolean_set()
            .filter_map(|id| Some(id.try_into_property()?.try_into_id()?.document_id()))
    }
}

impl EmailPatchError for SetError<EmailProperty> {
    #[cold]
    fn invalid_keywords() -> Self {
        SetError::invalid_property(EmailProperty::Keywords, "Invalid keyword.")
    }

    #[cold]
    fn conflicting_patch(property: EmailProperty) -> Self {
        SetError::invalid_patch()
            .with_property(property)
            .with_description("A property cannot be replaced and patched in the same update.")
    }

    #[cold]
    fn with_pointer(self, pointer: JsonPointer<EmailProperty>) -> Self {
        self.with_property(EmailProperty::Pointer(pointer))
            .with_description("Invalid patch value")
    }
}
