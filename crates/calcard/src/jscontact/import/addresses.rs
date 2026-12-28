/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::jsprop::text::PointerString,
    jscontact::{
        JSContactId, JSContactProperty,
        import::{EntryState, ExtractedParams, ImportedValue, State, structured::StructuredValue},
    },
    vcard::{VCardParameter, VCardParameterName, VCardProperty},
};
use jmap_tools::{Key, Map, Property, Value};
use std::mem;

impl<I, B> State<I, B>
where
    I: JSContactId,
    B: JSContactId,
{
    pub(super) fn import_address(&mut self, entry: &mut EntryState) {
        let mut params = ExtractedParams::default();
        params.extract(
            &mut entry.entry,
            &[
                VCardParameterName::Language,
                VCardParameterName::Phonetic,
                VCardParameterName::Script,
                VCardParameterName::Label,
                VCardParameterName::Geo,
                VCardParameterName::Tz,
                VCardParameterName::Cc,
                VCardParameterName::PropId,
                VCardParameterName::Altid,
                VCardParameterName::Pref,
                VCardParameterName::Type,
                VCardParameterName::Jscomps,
            ],
            self.default_language.as_deref(),
        );
        let prop_id = params.prop_id.take();
        let alt_id = params.alt_id.take();

        let mut localization = None;
        if let Some(language) = params.language.take() {
            match self.find_patched_id(
                &entry.entry.name,
                &entry.entry,
                prop_id.as_deref(),
                alt_id.as_deref(),
            ) {
                Some(address_id) => {
                    let path = String::from_pointer([
                        JSContactProperty::Addresses::<I>.to_cow().as_ref(),
                        address_id,
                        JSContactProperty::Components::<I>.to_cow().as_ref(),
                    ]);
                    localization = Some((language, path, address_id.to_string()));
                }
                None => entry.entry.params.push(VCardParameter::language(language)),
            }
        }

        let mut address = StructuredValue::address(entry, mem::take(&mut params.jscomps));
        let members = params.members(&entry.entry.name);

        if let Some((language, path, address_id)) = localization {
            entry.set_converted_to_localization::<I>(&language, &path);
            let addresses = self
                .entries
                .get_mut_object_or_insert(JSContactProperty::Addresses);
            let default = self
                .named_keys
                .position(&JSContactProperty::Addresses, addresses, &address_id)
                .and_then(|position| addresses.as_vec().get(position))
                .and_then(|(_, address)| address.as_object());
            let order = address.take_order_patches(default);
            self.localize(language, path, address.into_components(), members, order);
            return;
        }

        let mut object = Vec::with_capacity(members.len() + address.members_len());
        members.append_to(&mut object);
        let mut object = Map::from(object);
        address.append_to(&mut object);

        let addresses = self
            .entries
            .get_mut_object_or_insert(JSContactProperty::Addresses);
        let is_own_id = prop_id.is_some();
        let prop_id = self
            .named_keys
            .next_key(&JSContactProperty::Addresses, addresses, prop_id);
        entry.set_converted_to_member(
            &JSContactProperty::<I>::Addresses,
            &prop_id,
            &[JSContactProperty::Components],
        );
        self.prop_ids.track(
            &entry.entry,
            JSContactProperty::Addresses,
            alt_id,
            &prop_id,
            is_own_id,
        );
        addresses.insert_unchecked(Key::Owned(prop_id), Value::Object(object));
    }

    pub(super) fn import_address_member(
        &mut self,
        entry: &mut EntryState,
        member: JSContactProperty<I>,
        value: ImportedValue<I, B>,
    ) {
        entry.set_map_name();

        let address_id = self
            .find_prop_key(
                &VCardProperty::Adr,
                entry.entry.group.as_deref(),
                entry.entry.alt_id(),
            )
            .map(|key| key.prop_id.clone());
        let key = Key::Property(member.clone());
        let addresses = self
            .entries
            .get_mut_object_or_insert(JSContactProperty::Addresses);
        let position = address_id.as_deref().and_then(|address_id| {
            self.named_keys
                .position(&JSContactProperty::Addresses, addresses, address_id)
        });

        if let Some(address_id) = address_id
            && let Some(address) = position
                .and_then(|position| addresses.as_mut_vec().get_mut(position))
                .and_then(|(_, address)| address.as_object_mut())
                .filter(|address| !address.contains_key(&key))
        {
            entry.set_converted_to_member(
                &JSContactProperty::<I>::Addresses,
                &address_id,
                &[member],
            );
            address.insert_unchecked(key, value);
        } else {
            let mut params = ExtractedParams::default();
            params.extract(&mut entry.entry, &[VCardParameterName::PropId], None);
            let address_id = self.named_keys.next_key(
                &JSContactProperty::Addresses,
                addresses,
                params.prop_id.take(),
            );
            entry.set_converted_to_member(
                &JSContactProperty::<I>::Addresses,
                &address_id,
                &[member],
            );
            addresses.insert_unchecked(
                Key::Owned(address_id),
                Value::Object(Map::from(vec![(key, value)])),
            );
        }
    }
}
