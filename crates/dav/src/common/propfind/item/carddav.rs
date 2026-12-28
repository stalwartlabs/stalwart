/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{Answer, ItemView};
use crate::{card::query::PartialVCard, common::ArchivedResource};
use dav_proto::{
    responses::Constant,
    schema::{
        property::{CardDavProperty, DavProperty, DavValue},
        response::ResponseWriter,
    },
};

impl<'x> ItemView<'x> {
    pub(super) fn carddav_property(
        &self,
        name: &DavProperty,
        property: &CardDavProperty,
        writer: &mut ResponseWriter<'_>,
    ) -> Answer<'x> {
        let settings = &self.request.server.core.groupware;

        match (property, self.archive) {
            (CardDavProperty::AddressbookDescription, ArchivedResource::AddressBook(book)) => {
                Answer::text_or_unset(
                    book.inner
                        .preferences(self.personal_id)
                        .and_then(|preferences| preferences.description.as_deref()),
                )
            }
            (CardDavProperty::SupportedAddressData, ArchivedResource::AddressBook(_)) => {
                Answer::Value(DavValue::SupportedAddressData)
            }
            (CardDavProperty::SupportedCollationSet, ArchivedResource::AddressBook(_)) => {
                Answer::Constant(Constant::ADDRESS_BOOK_COLLATIONS)
            }
            (CardDavProperty::MaxResourceSize, ArchivedResource::AddressBook(_)) => {
                Answer::value(settings.max_vcard_size as u64)
            }
            (
                CardDavProperty::AddressData {
                    properties,
                    version,
                },
                ArchivedResource::ContactCard(card, Some(content)),
            ) => {
                let version = version
                    .or(self.ctx.query.vcard_version)
                    .unwrap_or(settings.vcard_version);
                let size_hint = if properties.is_empty() {
                    card.inner.size.to_native() as usize
                } else {
                    0
                };
                writer.cdata(name, size_hint, |out| {
                    content.card.write_partial(properties, version, out);
                    true
                });
                Answer::Written
            }
            _ => Answer::Unknown,
        }
    }
}
