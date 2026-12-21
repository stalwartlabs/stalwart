/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    props::{AbValue, EntryIdForm, i32_of},
    table::{ORGANIZATION_MID, ROOMS_CONTAINER_DN},
};
use crate::identity::{ORG_DN, org_dn};
use exchange_proto::{
    common::Guid,
    ids::entryid::{AddressBookEntryId, EntryId, EphemeralEntryId, provider},
    mapi::{
        nspi::tags::{
            DT_ORGANIZATION, MAPI_MAILUSER, MAPPING_SIGNATURE, OBJECT_DISTINGUISHED_NAME,
            ROOM_CONTAINERS,
        },
        prop::{PropTag, tags},
    },
};
use std::borrow::Cow;

const CONTAINER_GUID_PREFIX: &str = "/guid=";

const ORGANIZATION_PROPS: &[PropTag] = &[
    tags::ENTRY_ID,
    tags::RECORD_KEY,
    MAPPING_SIGNATURE,
    tags::OBJECT_TYPE,
    tags::DISPLAY_TYPE,
    tags::DISPLAY_NAME,
    tags::ADDRESS_TYPE,
    tags::EMAIL_ADDRESS,
    OBJECT_DISTINGUISHED_NAME,
    ROOM_CONTAINERS,
];

pub struct Organization {
    dn: Box<str>,
    room_containers: [Box<str>; 1],
    permanent_id: Box<[u8]>,
    ephemeral_id: Box<[u8]>,
}

impl Organization {
    pub fn new(server_guid: &Guid) -> Option<Self> {
        let org = org_dn()?;
        let rooms = ROOMS_CONTAINER_DN.strip_prefix(CONTAINER_GUID_PREFIX)?;
        let dn = org.dn();
        let mut permanent_id = Vec::with_capacity(32 + dn.len());
        let mut ephemeral_id = Vec::with_capacity(32);
        EntryId::AddressBook(AddressBookEntryId {
            flags: 0,
            display_type: DT_ORGANIZATION,
            dn: Cow::Borrowed(dn.as_bytes()),
        })
        .encode(&mut permanent_id)
        .and_then(|_| {
            EntryId::Ephemeral(EphemeralEntryId {
                server: *server_guid,
                display_type: DT_ORGANIZATION,
                mid: ORGANIZATION_MID,
            })
            .encode(&mut ephemeral_id)
        })
        .ok()?;
        Some(Organization {
            room_containers: [org.object_dn(rooms).into_boxed_str()],
            dn: dn.into_boxed_str(),
            permanent_id: permanent_id.into_boxed_slice(),
            ephemeral_id: ephemeral_id.into_boxed_slice(),
        })
    }

    pub fn tags() -> impl Iterator<Item = PropTag> {
        ORGANIZATION_PROPS.iter().copied()
    }

    pub fn value(&self, tag: PropTag, form: EntryIdForm) -> Option<AbValue<'_>> {
        let value = match tag.id().0 {
            0x0FFF => AbValue::Binary(match form {
                EntryIdForm::Permanent => &self.permanent_id,
                EntryIdForm::Ephemeral => &self.ephemeral_id,
            }),
            0x0FF9 => AbValue::Binary(&self.permanent_id),
            0x0FF8 => AbValue::Binary(provider::ADDRESS_BOOK.as_bytes()),
            0x0FFE => AbValue::I32(i32_of(MAPI_MAILUSER)),
            0x3900 => AbValue::I32(i32_of(DT_ORGANIZATION)),
            0x3001 => AbValue::Text(ORG_DN),
            0x3002 => AbValue::Text("EX"),
            0x3003 | 0x803C => AbValue::Text(&self.dn),
            0x8C96 => AbValue::Texts(&self.room_containers),
            _ => return None,
        };
        value.fits(tag.ptype()).then_some(value)
    }
}
