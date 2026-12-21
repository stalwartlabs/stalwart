/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::{ews::owns_address, junk::list_senders, mail::metadata_row};
use ::email::{
    message::metadata::{AddressHeader, Occurrence},
    sieve::rules::SenderListKind,
};
use common::{Server, auth::AccessToken};
use trc::AddContext;

pub(crate) async fn file_senders(
    server: &Server,
    access_token: &AccessToken,
    account_id: u32,
    listed: SenderListKind,
    document_ids: &[u32],
) {
    if let Err(err) =
        list_message_senders(server, access_token, account_id, listed, document_ids).await
    {
        trc::error!(
            err.account_id(account_id)
                .details("Failed to update the junk e-mail sender lists")
        );
    }
}

async fn list_message_senders(
    server: &Server,
    access_token: &AccessToken,
    account_id: u32,
    listed: SenderListKind,
    document_ids: &[u32],
) -> trc::Result<()> {
    let mut senders = Vec::with_capacity(document_ids.len());
    for &document_id in document_ids {
        let Some(row) = metadata_row(server, account_id, document_id).await? else {
            continue;
        };
        if let Some(sender) = row
            .unarchive()
            .caused_by(trc::location!())?
            .root()
            .envelope()
            .addresses(AddressHeader::From, Occurrence::Last)
            .mailboxes()
            .find_map(|mailbox| {
                let address = mailbox.address?.trim().to_lowercase();
                (!address.is_empty()).then_some(address)
            })
        {
            senders.push(sender);
        }
    }
    senders.sort_unstable();
    senders.dedup();
    if listed == SenderListKind::Blocked {
        let mut others = Vec::with_capacity(senders.len());
        for sender in senders {
            if !owns_address(server, &sender, account_id).await? {
                others.push(sender);
            }
        }
        senders = others;
    }
    if senders.is_empty() {
        return Ok(());
    }
    list_senders(server, access_token, account_id, listed, senders).await
}
