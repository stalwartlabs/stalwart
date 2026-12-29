/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    ItemError,
    attach::printable,
    create::{CLASS_NOTE, address},
    edit::CarriedEdit,
};
use crate::{
    eas::convert::compose::{HeaderEdit, IMPORTANCE_HIGH, IMPORTANCE_LOW, NewBody, Overrides},
    mail::FlagEdit,
};
use exchange_proto::ews::{
    schema::{BodyType, Importance, UnindexedField},
    types::{address::EmailAddress, item::Item, value::XBinary},
};
use mail_builder::headers::address::Address;
use mail_parser::{AddressList, MessageRef};
use std::borrow::Cow;

#[derive(Clone, Copy)]
pub(crate) enum ChangeKind {
    Set,
    Append,
    Delete,
}

#[derive(Clone, Copy)]
enum RecipientEdit<'x> {
    Replace(&'x [EmailAddress<'x>]),
    Append(&'x [EmailAddress<'x>]),
}

#[derive(Default)]
pub(crate) struct ContentEdit<'x> {
    subject: Option<Option<Cow<'x, str>>>,
    in_reply_to: Option<Option<Cow<'x, str>>>,
    body: Option<NewBody<'x>>,
    to: Option<RecipientEdit<'x>>,
    cc: Option<RecipientEdit<'x>>,
    bcc: Option<RecipientEdit<'x>>,
    importance: Option<Importance>,
    read_receipt: Option<bool>,
    delivery_receipt: Option<bool>,
    mime: Option<&'x XBinary<'x>>,
    class: Option<&'x str>,
}

#[derive(Default)]
pub(crate) struct DraftEdit<'x> {
    pub content: ContentEdit<'x>,
    pub flags: FlagEdit,
    pub expected_change: Option<u64>,
    pub carried: Vec<CarriedEdit>,
}

impl<'x> ContentEdit<'x> {
    pub fn is_empty(&self) -> bool {
        self.subject.is_none()
            && self.in_reply_to.is_none()
            && self.body.is_none()
            && self.to.is_none()
            && self.cc.is_none()
            && self.bcc.is_none()
            && self.read_receipt.is_none()
            && self.delivery_receipt.is_none()
            && self.mime.is_none()
    }

    pub fn mime(&self) -> Option<&'x XBinary<'x>> {
        self.mime
    }

    pub fn class(&self) -> Option<&'x str> {
        self.class
    }

    pub fn requests_receipt(&self) -> bool {
        self.read_receipt == Some(true) || self.delivery_receipt == Some(true)
    }

    pub fn apply(
        &mut self,
        field: UnindexedField,
        kind: ChangeKind,
        value: Option<&'x Item<'x>>,
    ) -> Result<bool, ItemError> {
        match field {
            UnindexedField::ItemSubject => {
                let subject = match (kind, value) {
                    (ChangeKind::Set, Some(value)) => Some(printable(
                        value
                            .fields()
                            .subject
                            .as_deref()
                            .ok_or(ItemError::InvalidPropertySet)?,
                    )),
                    (ChangeKind::Delete, _) => None,
                    (ChangeKind::Append, _) => return Err(ItemError::InvalidPropertyAppend),
                    (ChangeKind::Set, None) => return Err(ItemError::InvalidPropertySet),
                };
                set_once(&mut self.subject, subject)?;
            }
            UnindexedField::ItemInReplyTo => {
                let in_reply_to = match (kind, value) {
                    (ChangeKind::Set, Some(value)) => Some(
                        value
                            .fields()
                            .in_reply_to
                            .as_deref()
                            .ok_or(ItemError::InvalidPropertySet)?
                            .trim(),
                    )
                    .filter(|id| !id.is_empty())
                    .map(printable),
                    (ChangeKind::Delete, _) => None,
                    (ChangeKind::Append, _) => return Err(ItemError::InvalidPropertyAppend),
                    (ChangeKind::Set, None) => return Err(ItemError::InvalidPropertySet),
                };
                set_once(&mut self.in_reply_to, in_reply_to)?;
            }
            UnindexedField::ItemItemClass => match (kind, value) {
                (ChangeKind::Set, Some(value)) => {
                    let class = value
                        .fields()
                        .item_class
                        .as_deref()
                        .ok_or(ItemError::InvalidPropertySet)?;
                    if !class.is_empty() && !class.eq_ignore_ascii_case(CLASS_NOTE) {
                        set_once(&mut self.class, class)?;
                    }
                }
                (ChangeKind::Append, _) => return Err(ItemError::InvalidPropertyAppend),
                _ => return Err(ItemError::InvalidPropertySet),
            },
            UnindexedField::ItemBody => {
                let body = match (kind, value) {
                    (ChangeKind::Set, Some(value)) => {
                        let body = value
                            .fields()
                            .body
                            .as_ref()
                            .ok_or(ItemError::InvalidPropertySet)?;
                        match body.body_type {
                            BodyType::Html => NewBody::Html(body.text.as_ref()),
                            _ => NewBody::Text(body.text.as_ref()),
                        }
                    }
                    (ChangeKind::Delete, _) => NewBody::Text(""),
                    (ChangeKind::Append, _) => return Err(ItemError::InvalidPropertyAppend),
                    (ChangeKind::Set, None) => return Err(ItemError::InvalidPropertySet),
                };
                set_once(&mut self.body, body)?;
            }
            UnindexedField::ItemImportance => {
                let importance = match (kind, value) {
                    (ChangeKind::Set, Some(value)) => value
                        .fields()
                        .importance
                        .ok_or(ItemError::InvalidPropertySet)?,
                    (ChangeKind::Delete, _) => Importance::Normal,
                    (ChangeKind::Append, _) => return Err(ItemError::InvalidPropertyAppend),
                    (ChangeKind::Set, None) => return Err(ItemError::InvalidPropertySet),
                };
                set_once(&mut self.importance, importance)?;
            }
            UnindexedField::ItemSensitivity => match (kind, value) {
                (ChangeKind::Set, Some(value)) if value.fields().sensitivity.is_some() => {}
                (ChangeKind::Delete, _) => {}
                (ChangeKind::Append, _) => return Err(ItemError::InvalidPropertyAppend),
                (ChangeKind::Set, _) => return Err(ItemError::InvalidPropertySet),
            },
            UnindexedField::MessageToRecipients
            | UnindexedField::MessageCcRecipients
            | UnindexedField::MessageBccRecipients => {
                let list = match (kind, value) {
                    (ChangeKind::Delete, _) => &[][..],
                    (_, Some(value)) => {
                        let fields = value
                            .message_fields()
                            .ok_or(ItemError::InvalidPropertySet)?;
                        let list = match field {
                            UnindexedField::MessageToRecipients => &fields.to_recipients,
                            UnindexedField::MessageCcRecipients => &fields.cc_recipients,
                            _ => &fields.bcc_recipients,
                        };
                        list.as_ref()
                            .ok_or(ItemError::InvalidPropertySet)?
                            .0
                            .as_slice()
                    }
                    _ => return Err(ItemError::InvalidPropertySet),
                };
                for mailbox in list {
                    address(mailbox)?;
                }
                let edit = match kind {
                    ChangeKind::Set | ChangeKind::Delete => RecipientEdit::Replace(list),
                    ChangeKind::Append => RecipientEdit::Append(list),
                };
                let target = match field {
                    UnindexedField::MessageToRecipients => &mut self.to,
                    UnindexedField::MessageCcRecipients => &mut self.cc,
                    _ => &mut self.bcc,
                };
                set_once(target, edit)?;
            }
            UnindexedField::MessageIsReadReceiptRequested
            | UnindexedField::MessageIsDeliveryReceiptRequested => {
                let requested = match (kind, value) {
                    (ChangeKind::Set, Some(value)) => {
                        let fields = value
                            .message_fields()
                            .ok_or(ItemError::InvalidPropertySet)?;
                        match field {
                            UnindexedField::MessageIsReadReceiptRequested => {
                                fields.is_read_receipt_requested
                            }
                            _ => fields.is_delivery_receipt_requested,
                        }
                        .ok_or(ItemError::InvalidPropertySet)?
                    }
                    (ChangeKind::Delete, _) => false,
                    (ChangeKind::Append, _) => return Err(ItemError::InvalidPropertyAppend),
                    (ChangeKind::Set, None) => return Err(ItemError::InvalidPropertySet),
                };
                let target = match field {
                    UnindexedField::MessageIsReadReceiptRequested => &mut self.read_receipt,
                    _ => &mut self.delivery_receipt,
                };
                set_once(target, requested)?;
            }
            UnindexedField::ItemMimeContent => {
                let mime = match (kind, value) {
                    (ChangeKind::Set, Some(value)) => value
                        .fields()
                        .mime_content
                        .as_ref()
                        .map(|mime| &mime.content)
                        .ok_or(ItemError::InvalidPropertySet)?,
                    (ChangeKind::Append, _) => return Err(ItemError::InvalidPropertyAppend),
                    _ => return Err(ItemError::InvalidPropertySet),
                };
                set_once(&mut self.mime, mime)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    pub fn overrides<'y>(
        &'y self,
        original: MessageRef<'y>,
        owner: Option<&Address<'y>>,
    ) -> Result<Overrides<'y>, ItemError>
    where
        'x: 'y,
    {
        Ok(Overrides {
            subject: match &self.subject {
                None => HeaderEdit::Keep,
                Some(None) => HeaderEdit::Remove,
                Some(Some(subject)) => HeaderEdit::Set(subject.as_ref()),
            },
            in_reply_to: match &self.in_reply_to {
                None => HeaderEdit::Keep,
                Some(None) => HeaderEdit::Remove,
                Some(Some(id)) => HeaderEdit::Set(id.as_ref()),
            },
            to: recipients(self.to, original.to())?,
            cc: recipients(self.cc, original.cc())?,
            bcc: recipients(self.bcc, original.bcc())?,
            importance: match self.importance {
                None => HeaderEdit::Keep,
                Some(Importance::Normal) => HeaderEdit::Remove,
                Some(Importance::High) => HeaderEdit::Set(IMPORTANCE_HIGH),
                Some(Importance::Low) => HeaderEdit::Set(IMPORTANCE_LOW),
            },
            read_receipt: receipt(self.read_receipt, original, owner)?,
            delivery_receipt: receipt(self.delivery_receipt, original, owner)?,
            body: self.body,
        })
    }
}

fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), ItemError> {
    match slot {
        Some(_) => Err(ItemError::InvalidPropertySet),
        empty => {
            *empty = Some(value);
            Ok(())
        }
    }
}

pub(super) fn sender_address(message: MessageRef<'_>) -> Option<Address<'_>> {
    message
        .from()
        .or_else(|| message.sender())
        .and_then(|list| list.first())
        .and_then(|mailbox| {
            mailbox
                .address()
                .filter(|email| !email.is_empty())
                .map(|email| Address::new_address(mailbox.name(), email))
        })
}

fn receipt<'y>(
    requested: Option<bool>,
    original: MessageRef<'y>,
    owner: Option<&Address<'y>>,
) -> Result<HeaderEdit<Address<'y>>, ItemError> {
    match requested {
        None => Ok(HeaderEdit::Keep),
        Some(false) => Ok(HeaderEdit::Remove),
        Some(true) => sender_address(original)
            .or_else(|| owner.cloned())
            .map(HeaderEdit::Set)
            .ok_or(ItemError::NoAddress),
    }
}

fn recipients<'y>(
    edit: Option<RecipientEdit<'y>>,
    current: Option<AddressList<'y>>,
) -> Result<HeaderEdit<Address<'y>>, ItemError> {
    let (kept, added) = match edit {
        None => return Ok(HeaderEdit::Keep),
        Some(RecipientEdit::Replace(list)) => (None, list),
        Some(RecipientEdit::Append(list)) => (current, list),
    };
    let mut addresses = Vec::with_capacity(
        kept.as_ref()
            .map_or(0, |kept| kept.mailboxes().size_hint().0)
            .saturating_add(added.len()),
    );
    if let Some(kept) = kept {
        addresses.extend(kept.mailboxes().filter_map(|mailbox| {
            mailbox
                .address()
                .filter(|email| !email.is_empty())
                .map(|email| Address::new_address(mailbox.name(), email))
        }));
    }
    for mailbox in added {
        addresses.push(address(mailbox)?);
    }
    Ok(if addresses.is_empty() {
        HeaderEdit::Remove
    } else {
        HeaderEdit::Set(Address::new_list(addresses))
    })
}
