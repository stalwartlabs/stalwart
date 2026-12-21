/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    EmailIds, ItemError, MailItem, MailWrite,
    create::{MessageKind, MessageView, address},
    mail_allowed, writable_mail,
};
use crate::{
    eas::convert::{compose::SmartMode, flag::LastVerb},
    ews::{
        context::{EwsCaller, EwsContext},
        target::admitted,
    },
    mail::metadata_row,
    original::{mark_original, threaded},
    store::ExchangeProperty,
};
use ahash::AHashSet;
use common::{Server, auth::AccountInfo};
use email::{
    cache::{MessageCacheFetch, email::MessageCacheAccess},
    message::metadata::{AddressHeader, EnvelopeView, Mailbox, MetadataRow, Occurrence},
};
use exchange_proto::{
    convert::mime::split_subject,
    ews::types::{
        address::{EmailAddress, Recipients},
        item::{
            Item, MessageFields,
            response::{ResponseObject, ResponseObjectKind, ResponseShape},
        },
    },
    ids::ews::EwsObjectId,
};
use std::borrow::Cow;
use trc::AddContext;

pub(crate) const ORIGINAL_LINK_KEY: &[u8] = &[5];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct OriginalLink {
    verb: LastVerb,
    account_id: u32,
    document_id: u32,
}

impl OriginalLink {
    pub fn entry(self) -> ExchangeProperty {
        let mut value = Vec::with_capacity(1 + 2 * size_of::<u32>());
        value.push(match self.verb {
            LastVerb::ReplyToSender => 0,
            LastVerb::ReplyToAll => 1,
            LastVerb::Forward => 2,
        });
        value.extend_from_slice(&self.account_id.to_be_bytes());
        value.extend_from_slice(&self.document_id.to_be_bytes());
        ExchangeProperty {
            key: ORIGINAL_LINK_KEY.to_vec(),
            value,
        }
    }

    pub fn decode(value: &[u8]) -> Option<Self> {
        let (verb, rest) = value.split_first()?;
        let (account_id, document_id) = rest.split_first_chunk()?;
        Some(OriginalLink {
            verb: match verb {
                0 => LastVerb::ReplyToSender,
                1 => LastVerb::ReplyToAll,
                2 => LastVerb::Forward,
                _ => return None,
            },
            account_id: u32::from_be_bytes(*account_id),
            document_id: u32::from_be_bytes(document_id.try_into().ok()?),
        })
    }

    pub async fn mark(self, server: &Server, ctx: &EwsContext, caller: EwsCaller<'_>) {
        match self.may_mark(server, ctx).await {
            Ok(true) => {
                mark_original(
                    server,
                    caller.access_token,
                    caller.session.session_id,
                    self.account_id,
                    self.document_id,
                    self.verb,
                )
                .await
            }
            Ok(false) => {}
            Err(err) => {
                trc::error!(err.caused_by(trc::location!()));
            }
        }
    }

    async fn may_mark(self, server: &Server, ctx: &EwsContext) -> trc::Result<bool> {
        let other;
        let ctx = if self.account_id == ctx.account.account_id {
            ctx
        } else {
            let Some(admitted) = admitted(server, ctx, self.account_id).await? else {
                return Ok(false);
            };
            other = admitted;
            &other
        };
        if mail_allowed(ctx).is_err() {
            return Ok(false);
        }
        let cache = server.get_cached_messages(self.account_id).await?;
        let Some(item) = cache.email_by_id(&self.document_id).and_then(|message| {
            message.mailboxes().first().map(|uid| MailItem {
                mailbox_id: uid.mailbox_id,
                document_id: self.document_id,
            })
        }) else {
            return Ok(false);
        };
        Ok(writable_mail(ctx, &cache, item, MailWrite::Edit).is_ok())
    }
}

pub(super) struct Original<'v> {
    pub link: OriginalLink,
    object: &'v ResponseObject<'v>,
    row: MetadataRow,
    thread_id: u32,
    received_at: u64,
    own: Option<AccountInfo>,
}

impl<'v> Original<'v> {
    pub async fn load(
        server: &Server,
        ctx: &EwsContext,
        ids: &EmailIds,
        item: &'v Item<'v>,
    ) -> trc::Result<Result<Option<Self>, ItemError>> {
        let Item::ResponseObject(kind, object) = item else {
            return Ok(Ok(None));
        };
        let verb = match kind {
            ResponseObjectKind::ReplyTo => LastVerb::ReplyToSender,
            ResponseObjectKind::ReplyAll => LastVerb::ReplyToAll,
            ResponseObjectKind::Forward => LastVerb::Forward,
            _ => return Ok(Ok(None)),
        };
        let direct = object.shape == ResponseShape::Direct;
        if object.extra.new_body_content.is_some()
            || (direct && (object.item.body.is_none() || object.item.mime_content.is_some()))
        {
            return Ok(Err(ItemError::NotAMessage));
        }
        let Some(reference) = &object.extra.reference_item_id else {
            return Ok(Err(ItemError::IdEmpty));
        };
        let account_id = match EwsObjectId::decode(reference.id.as_str()) {
            Some(EwsObjectId::Item { account, .. }) => account,
            _ => ids.account_id(),
        };
        let other;
        let (source_ctx, source_ids) = if account_id == ids.account_id() {
            (ctx, ids)
        } else {
            let Some(admitted) = admitted(server, ctx, account_id).await? else {
                return Ok(Err(ItemError::NotFound));
            };
            let ids = EmailIds::load(server, &admitted).await?;
            other = (admitted, ids);
            (&other.0, &other.1)
        };
        let cache = server.get_cached_messages(account_id).await?;
        let document_id = match source_ids.resolve_item_id(source_ctx, &cache, reference) {
            Ok(item) => item.document_id,
            Err(err) => return Ok(Err(err)),
        };
        let Some((thread_id, received_at)) = cache
            .email_by_id(&document_id)
            .map(|message| (message.thread_id(), message.received_at()))
        else {
            return Ok(Err(ItemError::NotFound));
        };
        let Some(row) = metadata_row(server, account_id, document_id).await? else {
            return Ok(Err(ItemError::NotFound));
        };
        if verb == LastVerb::Forward
            && row
                .unarchive()
                .caused_by(trc::location!())?
                .root()
                .attachments()
                .next()
                .is_some()
        {
            return Ok(Err(ItemError::NotAMessage));
        }
        let own = if direct && verb == LastVerb::ReplyToAll {
            Some(server.account_info(ctx.account.account_id).await?)
        } else {
            None
        };
        Ok(Ok(Some(Original {
            link: OriginalLink {
                verb,
                account_id,
                document_id,
            },
            object,
            row,
            thread_id,
            received_at,
            own,
        })))
    }

    pub fn message(&self) -> trc::Result<MessageView<'_>> {
        let meta = self.row.unarchive().caused_by(trc::location!())?;
        let envelope = meta.root().envelope();
        let mut view = MessageView::new(
            &self.object.item,
            Cow::Borrowed(&self.object.message),
            MessageKind::Message,
        );
        if view.message.references.is_none()
            && view
                .in_reply_to
                .is_some_and(|id| Some(unbracketed(id)) == envelope.message_id().last())
        {
            view.in_reply_to = None;
        }
        if self.object.shape == ResponseShape::Direct {
            if view.subject.is_none() {
                let prefix = match self.link.verb {
                    LastVerb::ReplyToSender | LastVerb::ReplyToAll => "RE: ",
                    LastVerb::Forward => "FW: ",
                };
                let (_, subject) = split_subject(envelope.subject().unwrap_or_default());
                view.subject = Some(Cow::Owned([prefix, subject].concat()));
            }
            if view.message.to_recipients.is_none()
                && view.message.cc_recipients.is_none()
                && view.message.bcc_recipients.is_none()
            {
                self.fill_recipients(envelope, view.message.to_mut());
            }
        }
        Ok(view)
    }

    pub fn thread(&self, raw: Vec<u8>) -> trc::Result<Vec<u8>> {
        threaded(
            &self.row,
            raw,
            SmartMode::Reply,
            self.thread_id,
            self.received_at,
        )
    }

    fn fill_recipients<'m>(&self, envelope: EnvelopeView<'m>, message: &mut MessageFields<'m>) {
        let listed = |header| {
            envelope
                .addresses(header, Occurrence::Last)
                .mailboxes()
                .filter_map(recipient)
        };
        let sender = || {
            let mut reply_to = listed(AddressHeader::ReplyTo).peekable();
            let from = reply_to
                .peek()
                .is_none()
                .then(|| listed(AddressHeader::From));
            reply_to.chain(from.into_iter().flatten())
        };
        match self.link.verb {
            LastVerb::ReplyToSender => {
                message.to_recipients = Some(Recipients(sender().collect()));
            }
            LastVerb::ReplyToAll => {
                let own = self.own.as_ref().map_or(&[][..], AccountInfo::addresses);
                let mut seen: AHashSet<String> = own
                    .iter()
                    .map(|address| address.to_ascii_lowercase())
                    .collect();
                let mut unseen = |recipient: &EmailAddress<'_>| {
                    recipient
                        .email_address
                        .as_deref()
                        .is_some_and(|address| seen.insert(address.to_ascii_lowercase()))
                };
                let mut to: Vec<_> = sender()
                    .chain(listed(AddressHeader::To))
                    .filter(&mut unseen)
                    .collect();
                let cc: Vec<_> = listed(AddressHeader::Cc).filter(&mut unseen).collect();
                if to.is_empty() && cc.is_empty() {
                    to.extend(sender());
                }
                message.to_recipients = Some(Recipients(to));
                message.cc_recipients = (!cc.is_empty()).then_some(Recipients(cc));
            }
            LastVerb::Forward => {}
        }
    }
}

fn recipient(mailbox: Mailbox<'_>) -> Option<EmailAddress<'_>> {
    let recipient = EmailAddress {
        name: mailbox.name.map(Cow::Borrowed),
        email_address: mailbox.address.map(Cow::Borrowed),
        ..Default::default()
    };
    address(&recipient).is_ok().then_some(recipient)
}

fn unbracketed(id: &str) -> &str {
    let id = id.trim();
    id.strip_prefix('<')
        .and_then(|id| id.strip_suffix('>'))
        .unwrap_or(id)
}
