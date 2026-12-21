/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{api::budget::GetBudget, blob::download::BlobDownload};
use calcard::{Entry, Parser};
use common::{Server, auth::AccessToken, network::memory::MemoryReservation};
use jmap_proto::{
    method::parse::{ParseRequest, ParseResponse},
    object::contact::ContactCard,
    request::{IntoValid, MaybeInvalid},
};
use jmap_tools::Value;
use types::{blob::BlobId, id::Id};
use utils::map::vec_map::VecMap;

pub trait ContactCardParse: Sync + Send {
    fn contact_card_parse(
        &self,
        request: ParseRequest<ContactCard>,
        access_token: &AccessToken,
        reservation: &mut MemoryReservation,
    ) -> impl Future<Output = trc::Result<ParseResponse<ContactCard>>> + Send;
}

impl ContactCardParse for Server {
    async fn contact_card_parse(
        &self,
        request: ParseRequest<ContactCard>,
        access_token: &AccessToken,
        reservation: &mut MemoryReservation,
    ) -> trc::Result<ParseResponse<ContactCard>> {
        if request.blob_ids.len() > self.core.jmap.contact_parse_max_items {
            return Err(trc::JmapEvent::RequestTooLarge.into_err());
        }
        let return_all_properties = request.properties.is_none();
        let properties = request
            .properties
            .map(|v| v.into_valid().collect::<Vec<_>>())
            .unwrap_or_default();

        let mut response = ParseResponse {
            account_id: request.account_id,
            parsed: VecMap::with_capacity(request.blob_ids.len()),
            not_parsable: vec![],
            not_found: vec![],
        };

        let mut budget = GetBudget::new(reservation);
        for blob_id in request.blob_ids.into_valid() {
            // Fetch raw message to parse
            let raw_vcard = match self.blob_download(&blob_id, access_token).await? {
                Some(raw_vcard) => raw_vcard,
                None => {
                    response.not_found.push(MaybeInvalid::Value(blob_id));
                    continue;
                }
            };
            if raw_vcard.len() > self.core.jmap.request_max_size {
                response.not_parsable.push(blob_id);
                continue;
            }
            let mut file = budget.add_file(raw_vcard.len())?;
            let mut parser = Parser::new(std::str::from_utf8(&raw_vcard).unwrap_or_default());
            let mut cards = Vec::new();
            let is_parsable = loop {
                match parser.entry() {
                    Entry::VCard(vcard) => {
                        budget.add_parsed(
                            &mut file,
                            1,
                            vcard
                                .entries
                                .iter()
                                .map(|entry| 1 + entry.params.len() + entry.values.len())
                                .sum(),
                        )?;
                        let mut js_contact = vcard.into_jscontact::<Id, BlobId>().into_inner();
                        if !return_all_properties && let Some(entries) = js_contact.as_object_mut()
                        {
                            entries.as_mut_vec().retain(|(k, _)| {
                                k.as_property().is_some_and(|k| properties.contains(k))
                            });
                        }
                        cards.push(js_contact);
                    }
                    Entry::Eof => break !cards.is_empty(),
                    _ => break false,
                }
            };

            if is_parsable {
                response.parsed.append(blob_id, Value::Array(cards));
            } else {
                budget.release_file(file);
                response.not_parsable.push(blob_id);
            }
        }

        budget.commit();
        Ok(response)
    }
}
