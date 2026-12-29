/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    jscontact::{
        JSContactId, JSContactProperty,
        import::{EntryState, ExtractedParams, State, structured::StructuredValue},
    },
    vcard::{VCardParameter, VCardParameterName},
};
use jmap_tools::{Key, Property};
use std::mem;

impl<I, B> State<I, B>
where
    I: JSContactId,
    B: JSContactId,
{
    pub(super) fn import_full_name(&mut self, entry: &mut EntryState) {
        let is_translation = entry
            .non_default_language(self.default_language.as_deref())
            .is_some();
        if self.has_fn && (!is_translation || self.has_fn_localization) {
            return;
        }
        let Some(text) = entry.take_text() else {
            return;
        };

        let mut params = ExtractedParams::default();
        params.extract(
            &mut entry.entry,
            &[VCardParameterName::Language],
            self.default_language.as_deref(),
        );
        if let Some(language) = params.language.take() {
            let path = format!(
                "{}/{}",
                JSContactProperty::Name::<I>.to_cow(),
                JSContactProperty::Full::<I>.to_cow()
            );
            entry.set_converted_to_localization::<I>(&language, &path);
            self.has_fn_localization = true;
            self.localizations
                .upsert(language, Vec::new, |patches| patches.push((path, text)));
        } else {
            self.has_fn = true;
            self.entries
                .get_mut_object_or_insert(JSContactProperty::Name)
                .insert(Key::Property(JSContactProperty::Full), text);
            entry.set_converted_to_path(&[JSContactProperty::<I>::Name, JSContactProperty::Full]);
        }
    }

    pub(super) fn import_name(&mut self, entry: &mut EntryState) {
        let is_translation = entry
            .non_default_language(self.default_language.as_deref())
            .is_some();
        if self.name_alt_id.as_deref() != entry.entry.alt_id()
            || (self.has_n && (!is_translation || self.has_n_localization))
        {
            return;
        }

        let mut params = ExtractedParams::default();
        params.extract(
            &mut entry.entry,
            &[
                VCardParameterName::Language,
                VCardParameterName::Phonetic,
                VCardParameterName::Script,
                VCardParameterName::SortAs,
                VCardParameterName::Jscomps,
            ],
            self.default_language.as_deref(),
        );
        let mut language = params.language.take();
        if !self.has_n
            && let Some(language) = language.take()
        {
            entry.entry.params.push(VCardParameter::language(language));
        }
        let mut name = StructuredValue::name(entry, mem::take(&mut params.jscomps));
        let members = params.members(&entry.entry.name);

        if let Some(language) = language {
            let path = format!(
                "{}/{}",
                JSContactProperty::Name::<I>.to_cow(),
                JSContactProperty::Components::<I>.to_cow(),
            );
            entry.set_converted_to_localization::<I>(&language, &path);
            self.has_n_localization = true;
            let default = self
                .entries
                .get_mut(&JSContactProperty::Name)
                .and_then(|name| name.as_object());
            let order = name.take_order_patches(default);
            self.localize(language, path, name.into_components(), members, order);
        } else {
            self.has_n = true;
            if !members.is_empty() || !name.is_empty() {
                let object = self
                    .entries
                    .get_mut_object_or_insert(JSContactProperty::Name);
                members.append_to(object.as_mut_vec());
                name.append_to(object);
            }
            entry.set_converted_to_path(&[
                JSContactProperty::<I>::Name,
                JSContactProperty::Components,
            ]);
        }
    }
}
