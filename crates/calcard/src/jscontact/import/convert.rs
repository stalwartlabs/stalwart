/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        blob::{BlobIdGenerator, BlobIds, NoBlobIds},
        export::ImportError,
    },
    jscontact::{
        JSContact, JSContactId, JSContactProperty,
        import::{EntryState, ImportOptions, State, named::NamedProperty},
    },
    vcard::{VCard, VCardProperty},
};
use jmap_tools::{Key, Value};

impl VCard {
    pub fn into_jscontact<I, B>(self) -> JSContact<'static, I, B>
    where
        I: JSContactId,
        B: JSContactId,
    {
        self.convert_jscontact::<I, B, NoBlobIds>(ImportOptions::default())
            .0
    }

    pub fn into_jscontact_with<I, B, G>(
        self,
        options: ImportOptions<G>,
    ) -> Result<JSContact<'static, I, B>, ImportError>
    where
        I: JSContactId,
        B: JSContactId,
        G: BlobIdGenerator<B>,
    {
        match self.convert_jscontact(options) {
            (js_contact, false) => Ok(js_contact),
            (_, true) => Err(ImportError::BlobIdFailed),
        }
    }

    fn convert_jscontact<I, B, G>(
        self,
        mut options: ImportOptions<G>,
    ) -> (JSContact<'static, I, B>, bool)
    where
        I: JSContactId,
        B: JSContactId,
        G: BlobIdGenerator<B>,
    {
        let include_vcard_parameters = options.include_vcard_parameters;
        let mut blob_ids = options.blob_ids::<B>();
        if let Some(blob_ids) = &mut blob_ids {
            blob_ids.expect_sizes(self.blob_binaries().map(<[u8]>::len));
        }
        let js_contact = self.build_jscontact(include_vcard_parameters, &mut blob_ids);
        let has_failed = blob_ids.is_some_and(|blob_ids| blob_ids.has_failed());

        (js_contact, has_failed)
    }

    fn build_jscontact<I, B>(
        mut self,
        include_vcard_parameters: bool,
        blob_ids: &mut Option<BlobIds<'_, B>>,
    ) -> JSContact<'static, I, B>
    where
        I: JSContactId,
        B: JSContactId,
    {
        let mut state = State::new(&mut self, include_vcard_parameters);

        for entry in self.entries {
            let mut entry = EntryState::new(entry, state.include_vcard_converted);

            match &entry.entry.name {
                VCardProperty::Kind => {
                    state.import_root(&mut entry, JSContactProperty::Kind, EntryState::take_kind);
                }
                VCardProperty::Language => {
                    state.import_root(
                        &mut entry,
                        JSContactProperty::Language,
                        EntryState::take_text,
                    );
                }
                VCardProperty::Prodid => {
                    state.import_root(&mut entry, JSContactProperty::ProdId, EntryState::take_text);
                }
                VCardProperty::Uid => {
                    state.import_root(&mut entry, JSContactProperty::Uid, EntryState::take_text);
                }
                VCardProperty::Created => {
                    state.import_root(&mut entry, JSContactProperty::Created, |entry| {
                        entry.timestamp()
                    });
                }
                VCardProperty::Rev => {
                    state.import_root(&mut entry, JSContactProperty::Updated, |entry| {
                        entry.timestamp()
                    });
                }
                VCardProperty::Fn => state.import_full_name(&mut entry),
                VCardProperty::N => state.import_name(&mut entry),
                VCardProperty::Nickname => {
                    state.import_nicknames(entry);
                    continue;
                }
                VCardProperty::Gramgender => state.import_gram_gender(&mut entry),
                VCardProperty::Birthplace | VCardProperty::Deathplace => {
                    state.import_place(&mut entry);
                }
                VCardProperty::Adr => state.import_address(&mut entry),
                VCardProperty::Tz => {
                    if let Some(time_zone) = entry.take_time_zone() {
                        state.import_address_member(
                            &mut entry,
                            JSContactProperty::TimeZone,
                            time_zone,
                        );
                    }
                }
                VCardProperty::Geo => {
                    if let Some(coordinates) = entry.take_text() {
                        state.import_address_member(
                            &mut entry,
                            JSContactProperty::Coordinates,
                            coordinates,
                        );
                    }
                }
                VCardProperty::Photo | VCardProperty::Logo | VCardProperty::Sound => {
                    state.import_media(&mut entry, blob_ids.as_mut());
                }
                VCardProperty::Impp => {
                    entry.set_map_name();
                    state.import_named(&mut entry, None);
                }
                VCardProperty::Socialprofile => {
                    if entry.take_text_value_type() || entry.move_username_to_value() {
                        state.import_named_as(&mut entry, NamedProperty::service_user(), None);
                    } else {
                        state.import_named(&mut entry, None);
                    }
                }
                VCardProperty::Role => {
                    let organization_id = state
                        .find_prop_key(
                            &VCardProperty::Org,
                            entry.entry.group.as_deref(),
                            entry.entry.alt_id(),
                        )
                        .map(|organization| {
                            (
                                Key::Property(JSContactProperty::OrganizationId),
                                Value::Str(organization.prop_id.clone().into()),
                            )
                        });
                    state.import_named(&mut entry, organization_id);
                }
                VCardProperty::Org => {
                    let units = entry.organization_units();
                    state.import_named(&mut entry, units);
                }
                VCardProperty::Member => {
                    state.import_keys(&mut entry, JSContactProperty::Members);
                }
                VCardProperty::Categories => {
                    state.import_keys(&mut entry, JSContactProperty::Keywords);
                }
                VCardProperty::Related => state.import_related(&mut entry),
                VCardProperty::Other(name)
                    if name.eq_ignore_ascii_case("X-ABLabel") && entry.entry.group.is_some() =>
                {
                    state.import_label(&mut entry);
                }
                VCardProperty::Jsprop if state.import_jsprop(&entry) => continue,
                VCardProperty::Begin | VCardProperty::End => continue,
                _ => state.import_named(&mut entry, None),
            }

            state.add_conversion_props(entry);
        }

        state.into_jscontact()
    }
}
