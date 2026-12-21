/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    EmailIds, ItemError, MailItem,
    edit::write_object,
    respond::{ORIGINAL_LINK_KEY, OriginalLink},
    write::destination,
};
use crate::{
    ews::{
        context::{EwsCaller, EwsContext},
        reply::{RESPONSE_CAPACITY, ews_response},
    },
    mapi::emsmdb::message::object_row::encode_key,
    store::object::{ExchangeObject, ExchangeObjectStore},
    submit::{
        AfterSend, DeliveryReport, ExchangeSubmit, Outgoing, Submission, SubmitError, SubmitOptions,
    },
};
use common::Server;
use email::cache::{MessageCacheFetch, email::MessageCacheAccess, mailbox::MailboxCacheAccess};
use exchange_proto::{
    ews::{
        MessageResult, Operation, Status,
        requests::item::SendItem,
        responses::folder::EmptyMessage,
        schema::{DistinguishedFolderName, ResponseCode},
        types::ids::{BaseItemId, DistinguishedFolderId, TargetFolderId},
    },
    mapi::prop::{OwnedPropValue, PropKeyRef, tags},
};
use http_proto::HttpResponse;
use store::roaring::RoaringBitmap;
use trc::AddContext;
use types::{collection::Collection, special_use::SpecialUse};

const NO_FOLDER: &str = "The account has no folder for this operation.";
const FORBIDDEN: &str = "The account is not allowed to send mail.";
const TOO_LARGE: &str = "The message exceeds the maximum message size.";
const MALFORMED: &str = "The message could not be parsed for sending.";
const NO_RECIPIENTS: &str = "The message has no recipients.";
const SEND_AS_DENIED: &str = "The sender address does not belong to the account.";
const NOT_SENDABLE: &str = "The message cannot be sent.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SubmitSource {
    Composed,
    Stored,
}

pub(crate) async fn send_item(
    server: &Server,
    ctx: &EwsContext,
    caller: EwsCaller<'_>,
    request: &SendItem<'_>,
) -> trc::Result<HttpResponse> {
    if !ctx.access.sends_as_owner() {
        let mut out = Vec::with_capacity(RESPONSE_CAPACITY);
        let mut messages = ctx.envelope(&mut out).shape_a(Operation::SendItem);
        for _ in &request.item_ids {
            messages.message(&MessageResult::<EmptyMessage> {
                status: ItemError::Forbidden.status(),
                body: None,
            });
        }
        messages.finish();
        return Ok(ews_response(out));
    }
    let saved = if request.save_item_to_folder {
        copy_destination(server, ctx, request.saved_item_folder_id.as_ref())
            .await?
            .map(Some)
    } else {
        Ok(None)
    };
    let ids = EmailIds::load(server, ctx).await?;
    let mut sent = RoaringBitmap::new();
    let mut statuses = Vec::with_capacity(request.item_ids.len());
    for id in &request.item_ids {
        statuses.push(match &saved {
            Ok(saved) => match send_one(server, ctx, caller, &ids, id, *saved, &mut sent).await? {
                Ok(()) => Status::SUCCESS,
                Err(status) => status,
            },
            Err(status) => status.clone(),
        });
    }

    let mut out = Vec::with_capacity(RESPONSE_CAPACITY);
    let mut messages = ctx.envelope(&mut out).shape_a(Operation::SendItem);
    for status in statuses {
        messages.message(&MessageResult::<EmptyMessage> { status, body: None });
    }
    messages.finish();
    Ok(ews_response(out))
}

pub(super) async fn copy_destination(
    server: &Server,
    ctx: &EwsContext,
    folder: Option<&TargetFolderId<'_>>,
) -> trc::Result<Result<u32, Status<'static>>> {
    match folder {
        Some(id) => sent_destination(server, ctx, id).await,
        None => default_folder(server, ctx.account.account_id, SpecialUse::Sent).await,
    }
}

pub(super) async fn send_one(
    server: &Server,
    ctx: &EwsContext,
    caller: EwsCaller<'_>,
    ids: &EmailIds,
    id: &BaseItemId<'_>,
    saved: Option<u32>,
    sent: &mut RoaringBitmap,
) -> trc::Result<Result<(), Status<'static>>> {
    let cache = server.get_cached_messages(ctx.account.account_id).await?;
    let item = match ids.resolve(ctx, &cache, id) {
        Ok(item) => item,
        Err(err) => return Ok(Err(err.status())),
    };
    if !sent.insert(item.document_id) {
        return Ok(Err(ItemError::Duplicate.status()));
    }
    let Some(data) = cache.message_data(item.document_id) else {
        return Ok(Err(ItemError::NotFound.status()));
    };
    let after = match saved {
        Some(to) if to != item.mailbox_id => AfterSend::MoveTo {
            from: item.mailbox_id,
            to,
            alias: None,
        },
        Some(_) => AfterSend::Keep,
        None => AfterSend::Delete {
            from: item.mailbox_id,
        },
    };
    let stored = StoredSend::load(server, ids, item.document_id).await?;
    let submitted = server
        .submit(Submission {
            access_token: caller.access_token,
            account_id: ctx.account.account_id,
            instance: &caller.session.instance,
            session_id: caller.session.session_id,
            message: Outgoing::Stored {
                document_id: item.document_id,
                data,
                after,
            },
            options: SubmitOptions {
                hold_until: stored.hold_until,
                delivery_report: DeliveryReport::FromMessage,
                ..Default::default()
            },
        })
        .await?;
    Ok(match submitted {
        Ok(submitted) => {
            if let Some(Err(err)) = submitted.after_send {
                trc::error!(err.caused_by(trc::location!()));
            }
            if let Some(original) = stored.original {
                original.mark(server, ctx, caller).await;
                if let Some(mailbox_id) = saved
                    && !matches!(submitted.sent_copy, Some(Ok(_)))
                {
                    drop_link(
                        server,
                        ctx,
                        caller,
                        MailItem {
                            mailbox_id,
                            document_id: item.document_id,
                        },
                    )
                    .await;
                }
            }
            Ok(())
        }
        Err(err) => Err(submit_status(err, SubmitSource::Stored)),
    })
}

async fn drop_link(server: &Server, ctx: &EwsContext, caller: EwsCaller<'_>, item: MailItem) {
    let account_id = ctx.account.account_id;
    let err = match write_object(server, caller, account_id, item, None, |object| {
        object.remove_property(ORIGINAL_LINK_KEY).is_some()
    })
    .await
    {
        Ok(Ok(_)) => return,
        Ok(Err(err)) => trc::ResourceEvent::Error
            .into_err()
            .ctx(trc::Key::Reason, format!("{err:?}")),
        Err(err) => err,
    };
    trc::error!(
        err.account_id(account_id)
            .document_id(item.document_id)
            .details("Sent message was not updated")
            .caused_by(trc::location!())
    );
}

pub(super) async fn default_folder(
    server: &Server,
    account_id: u32,
    role: SpecialUse,
) -> trc::Result<Result<u32, Status<'static>>> {
    Ok(server
        .get_cached_messages(account_id)
        .await?
        .mailbox_by_role(&role)
        .map(|mailbox| mailbox.document_id)
        .ok_or_else(|| Status::error(ResponseCode::ErrorFolderNotFound, NO_FOLDER)))
}

pub(super) async fn sent_destination(
    server: &Server,
    ctx: &EwsContext,
    id: &TargetFolderId<'_>,
) -> trc::Result<Result<u32, Status<'static>>> {
    match id {
        TargetFolderId::Distinguished(DistinguishedFolderId {
            name: DistinguishedFolderName::Sentitems,
            mailbox,
            ..
        }) if !ctx.targets_caller()
            && mailbox
                .as_ref()
                .and_then(|mailbox| mailbox.email_address.as_deref())
                .is_none_or(str::is_empty) =>
        {
            default_folder(server, ctx.account.account_id, SpecialUse::Sent).await
        }
        _ => destination(server, ctx, id).await,
    }
}

pub(super) fn submit_status(err: SubmitError, source: SubmitSource) -> Status<'static> {
    match err {
        SubmitError::Forbidden => Status::error(ResponseCode::ErrorAccessDenied, FORBIDDEN),
        SubmitError::NotFound => ItemError::NotFound.status(),
        SubmitError::TooLarge { .. } => {
            Status::error(ResponseCode::ErrorMessageSizeExceeded, TOO_LARGE)
        }
        SubmitError::Malformed => Status::error(
            match source {
                SubmitSource::Composed => ResponseCode::ErrorInvalidRequest,
                SubmitSource::Stored => ResponseCode::ErrorCorruptData,
            },
            MALFORMED,
        ),
        SubmitError::NoRecipients => {
            Status::error(ResponseCode::ErrorInvalidRecipients, NO_RECIPIENTS)
        }
        SubmitError::Recipients(rejected) => Status::error(
            ResponseCode::ErrorInvalidRecipients,
            rejected.into_iter().next().map_or_else(
                || NO_RECIPIENTS.to_string(),
                |first| first.reply.into_string(),
            ),
        ),
        SubmitError::SendAsDenied => Status::error(ResponseCode::ErrorSendAsDenied, SEND_AS_DENIED),
        SubmitError::Sender(reply) | SubmitError::Rejected(reply) => Status::error(
            ResponseCode::ErrorMessageSubmissionBlocked,
            reply.into_string(),
        ),
        SubmitError::AlreadySent | SubmitError::InProgress => {
            Status::error(ResponseCode::ErrorInvalidOperation, NOT_SENDABLE)
        }
    }
}

#[derive(Default)]
struct StoredSend {
    hold_until: Option<u64>,
    original: Option<OriginalLink>,
}

impl StoredSend {
    async fn load(server: &Server, ids: &EmailIds, document_id: u32) -> trc::Result<Self> {
        if !ids.exchange().has_object(Collection::Email, document_id) {
            return Ok(StoredSend::default());
        }
        let Some(archive) = server
            .exchange_object(ids.account_id(), Collection::Email, document_id)
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(StoredSend::default());
        };
        let object = archive
            .unarchive::<ExchangeObject>()
            .caused_by(trc::location!())?;
        Ok(StoredSend {
            hold_until: object.property(&deferred_send_key()).and_then(hold_time),
            original: object
                .property(ORIGINAL_LINK_KEY)
                .and_then(OriginalLink::decode),
        })
    }
}

pub(super) fn deferred_send_time(carried: &ExchangeObject) -> Option<u64> {
    carried.property(&deferred_send_key()).and_then(hold_time)
}

fn deferred_send_key() -> Vec<u8> {
    encode_key(PropKeyRef::Tag(tags::DEFERRED_SEND_TIME.id()))
}

fn hold_time(value: &[u8]) -> Option<u64> {
    match OwnedPropValue::read_canonical(value)? {
        (OwnedPropValue::Time(time), []) => u64::try_from(time.to_utc().0.0).ok(),
        _ => None,
    }
}
