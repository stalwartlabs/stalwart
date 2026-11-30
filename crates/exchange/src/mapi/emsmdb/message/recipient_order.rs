/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::store::{ExchangeProperty, object::ArchivedExchangeObject};
use exchange_proto::{
    convert::{
        model::{MessageContent, PropBag as ContentBag},
        tags::recipient_type,
    },
    mapi::prop::{OwnedPropValue, PropKeyRef, PropType, tags},
};
use std::mem;

const KEY_RECIPIENT_ORDER: u8 = 4;
const HEADER_KINDS: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
enum HeaderKind {
    To,
    Cc,
    Bcc,
}

impl HeaderKind {
    fn of(recipient: &ContentBag) -> Option<Self> {
        match recipient.get(PropKeyRef::Tag(tags::RECIPIENT_TYPE.id()), PropType::I32) {
            Some(OwnedPropValue::I32(kind)) => match kind & recipient_type::MASK {
                recipient_type::TO => Some(HeaderKind::To),
                recipient_type::CC => Some(HeaderKind::Cc),
                recipient_type::BCC => Some(HeaderKind::Bcc),
                _ => None,
            },
            _ => None,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(HeaderKind::To),
            1 => Some(HeaderKind::Cc),
            2 => Some(HeaderKind::Bcc),
            _ => None,
        }
    }
}

pub fn is_recipient_order_entry(key: &[u8]) -> bool {
    key == [KEY_RECIPIENT_ORDER]
}

pub fn push_recipient_order(content: &MessageContent, properties: &mut Vec<ExchangeProperty>) {
    let mut kinds = content.recipients.iter().filter_map(HeaderKind::of);
    let mut previous = HeaderKind::To;
    if kinds.all(|kind| {
        let grouped = kind >= previous;
        previous = kind;
        grouped
    }) {
        return;
    }
    properties.push(ExchangeProperty {
        key: vec![KEY_RECIPIENT_ORDER],
        value: content
            .recipients
            .iter()
            .filter_map(HeaderKind::of)
            .map(|kind| kind as u8)
            .collect(),
    });
}

pub fn merge_recipient_order(row: &ArchivedExchangeObject, content: &mut MessageContent) {
    let Some(entry) = row.properties_in_set(&[KEY_RECIPIENT_ORDER]).next() else {
        return;
    };
    let order = entry.value.as_slice();
    if order.len() != content.recipients.len() {
        return;
    }
    let mut stored = [0usize; HEADER_KINDS];
    for byte in order {
        let Some(kind) = HeaderKind::from_byte(*byte) else {
            return;
        };
        stored[kind as usize] += 1;
    }
    let mut imported = [0usize; HEADER_KINDS];
    let mut previous = HeaderKind::To;
    for recipient in &content.recipients {
        let Some(kind) = HeaderKind::of(recipient).filter(|kind| *kind >= previous) else {
            return;
        };
        previous = kind;
        imported[kind as usize] += 1;
    }
    if stored != imported {
        return;
    }
    let [to, cc, _] = imported;
    let mut next = [0, to, to + cc];
    let mut rows = mem::take(&mut content.recipients);
    content.recipients.reserve_exact(rows.len());
    content.recipients.extend(order.iter().filter_map(|byte| {
        let cursor = next.get_mut(usize::from(*byte))?;
        let position = *cursor;
        *cursor += 1;
        rows.get_mut(position).map(mem::take)
    }));
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../../stalwart-tests/unit/exchange/src/mapi/emsmdb/message/recipient_order/tests.rs"]
mod tests;
