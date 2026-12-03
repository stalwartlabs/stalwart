/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    context::EasContext, folder_sync::MAX_STATE_ATTEMPTS, response::EasResponse,
    sync::estimate::mail_folder,
};
use crate::{
    access::{WriteOp, allows_write},
    folders::shared::FolderOwner,
    mail::{CommitOutcome, CopyOutcome, MailEdits},
    mail_copy::{AcrossCopied, AcrossCopy, copy_across},
    store::FolderRef,
};
use ::email::cache::{MessageCacheFetch, email::MessageCacheAccess};
use common::{MessageStoreCache, Server};
use exchange_proto::{
    common::token::TokenBuf,
    eas::{
        commands::move_items::{MoveItem, MoveItemsRequest, MoveItemsResponse, MoveItemsResult},
        http::Command,
        status::{CommonStatus, MoveItemsStatus},
        wbxml::Decoder,
    },
};
use smallvec::SmallVec;
use store::roaring::RoaringBitmap;
use types::type_state::DataType;

pub trait EasMoveItems: Sync + Send {
    fn eas_move_items(
        &self,
        ctx: &EasContext<'_>,
        decoder: Option<&mut Decoder<'_>>,
    ) -> impl Future<Output = trc::Result<EasResponse>> + Send;
}

enum Outcome {
    Moved(TokenBuf),
    Failed(MoveItemsStatus),
}

impl EasMoveItems for Server {
    async fn eas_move_items(
        &self,
        ctx: &EasContext<'_>,
        decoder: Option<&mut Decoder<'_>>,
    ) -> trc::Result<EasResponse> {
        let Some(decoder) = decoder else {
            return Ok(EasResponse::status(
                Command::MoveItems,
                CommonStatus::INVALID_XML.into(),
            ));
        };
        let request = match MoveItemsRequest::parse(decoder, ctx.version) {
            Ok(request) => request,
            Err(err) => {
                return Ok(EasResponse::status(
                    Command::MoveItems,
                    err.status(Command::MoveItems),
                ));
            }
        };

        let routes = request
            .moves
            .iter()
            .map(|item| Route::of(ctx, item))
            .collect::<Vec<_>>();
        let mut outcomes = routes
            .iter()
            .map(|route| Outcome::Failed(route.err().unwrap_or(MoveItemsStatus::INVALID_SOURCE)))
            .collect::<Vec<_>>();
        let mut distinct: SmallVec<[Route; 2]> = SmallVec::new();
        for route in routes.iter().flatten() {
            if !distinct.contains(route) {
                distinct.push(*route);
            }
        }
        let mut committed = false;
        let mut failed = false;
        for route in distinct {
            let Some(from) = ctx.scoped(route.from) else {
                continue;
            };
            let slots = routes
                .iter()
                .enumerate()
                .filter(|(_, item_route)| **item_route == Ok(route))
                .map(|(slot, _)| slot)
                .collect::<SmallVec<[usize; 8]>>();
            let moves = slots
                .iter()
                .filter_map(|slot| request.moves.get(*slot))
                .collect::<SmallVec<[&MoveItem<'_>; 8]>>();
            let results = if route.from == route.to {
                move_within(self, &from, &moves).await?
            } else {
                match ctx.scoped(route.to) {
                    Some(to) => Some(move_across(self, &from, &to, &moves).await?),
                    None => {
                        for slot in &slots {
                            if let Some(outcome) = outcomes.get_mut(*slot) {
                                *outcome = Outcome::Failed(MoveItemsStatus::INVALID_DESTINATION);
                            }
                        }
                        continue;
                    }
                }
            };
            committed |= results.is_some();
            failed |= results.is_none();
            let mut results = results.into_iter().flatten();
            for slot in slots {
                if let Some(outcome) = outcomes.get_mut(slot) {
                    *outcome = results
                        .next()
                        .unwrap_or(Outcome::Failed(MoveItemsStatus::LOCKED));
                }
            }
        }
        if failed && !committed {
            return Ok(EasResponse::status(
                Command::MoveItems,
                CommonStatus::SERVER_ERROR_RETRY_LATER.into(),
            ));
        }

        let response = MoveItemsResponse {
            status: None,
            responses: request
                .moves
                .iter()
                .zip(&outcomes)
                .map(|(item, outcome)| MoveItemsResult {
                    src_msg_id: item.src_msg_id.as_ref(),
                    status: match outcome {
                        Outcome::Moved(_) => MoveItemsStatus::SUCCESS,
                        Outcome::Failed(status) => *status,
                    },
                    dst_msg_id: match outcome {
                        Outcome::Moved(destination) => Some(destination.as_str()),
                        Outcome::Failed(_) => None,
                    },
                })
                .collect(),
        };
        Ok(EasResponse::encode(ctx.version, |encoder| {
            response.encode(encoder)
        }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Route {
    from: FolderOwner,
    to: FolderOwner,
}

impl Route {
    fn of(ctx: &EasContext<'_>, item: &MoveItem<'_>) -> Result<Self, MoveItemsStatus> {
        let from = ctx
            .resolve_collection(&item.src_fld_id)
            .ok_or(MoveItemsStatus::INVALID_SOURCE)?
            .owner;
        let to = ctx
            .resolve_collection(&item.dst_fld_id)
            .map_or(from, |to| to.owner);
        let permitted = |op| allows_write(&ctx.access_token, DataType::Email, op);
        let allowed = if from == to {
            permitted(WriteOp::Update)
        } else {
            permitted(WriteOp::Destroy) && permitted(WriteOp::Create)
        };
        if allowed {
            Ok(Route { from, to })
        } else {
            Err(MoveItemsStatus::INVALID_SOURCE)
        }
    }
}

struct Crossing {
    slot: usize,
    document_id: u32,
    from: u32,
    to: u32,
}

async fn move_across(
    server: &Server,
    from: &EasContext<'_>,
    to: &EasContext<'_>,
    moves: &[&MoveItem<'_>],
) -> trc::Result<Vec<Outcome>> {
    let source = server.get_cached_messages(from.account_id).await?;
    let destination = server.get_cached_messages(to.account_id).await?;
    let mut outcomes = Vec::with_capacity(moves.len());
    let mut crossings = Vec::with_capacity(moves.len());
    let mut copies = Vec::with_capacity(moves.len());
    let mut planned = RoaringBitmap::new();
    for (slot, item) in moves.iter().enumerate() {
        let resolved = resolve_source(from, &source, item, Attempt::First).and_then(
            |(document_id, folder)| {
                destination_folder(to, &destination, item).map(|to| (document_id, folder, to))
            },
        );
        outcomes.push(match resolved {
            Ok((document_id, _, _)) if !planned.insert(document_id) => {
                Outcome::Failed(MoveItemsStatus::MULTIPLE_DESTINATIONS_OR_LOCKED)
            }
            Ok((document_id, folder, target)) => match source.email_by_id(&document_id) {
                Some(message) => {
                    copies.push(AcrossCopy {
                        document_id,
                        to: target.id,
                        keywords: source.expand_keywords(message).collect(),
                        received_at: message.received_at(),
                    });
                    crossings.push(Crossing {
                        slot,
                        document_id,
                        from: folder.id,
                        to: target.id,
                    });
                    Outcome::Failed(MoveItemsStatus::INVALID_SOURCE)
                }
                None => Outcome::Failed(MoveItemsStatus::INVALID_SOURCE),
            },
            Err(status) => Outcome::Failed(status),
        });
    }
    if crossings.is_empty() {
        return Ok(outcomes);
    }
    drop(source);
    drop(destination);

    let copied = copy_across(
        server,
        from.account_id,
        to.account_id,
        copies,
        from.session.session_id,
    )
    .await?;
    let mut created = Vec::with_capacity(crossings.len());
    let mut existing = SmallVec::<[(usize, u32); 4]>::new();
    for (index, (crossing, copied)) in crossings.iter().zip(copied).enumerate() {
        match copied {
            AcrossCopied::Created(document_id) => created.push((index, document_id)),
            AcrossCopied::Existing(document_id) => existing.push((index, document_id)),
            AcrossCopied::OverQuota => {
                if let Some(outcome) = outcomes.get_mut(crossing.slot) {
                    *outcome = Outcome::Failed(MoveItemsStatus::INVALID_DESTINATION);
                }
            }
            AcrossCopied::NotFound => {}
        }
    }
    if !existing.is_empty() {
        let filed = place(
            server,
            to,
            Placement::FileIn,
            existing.iter().filter_map(|(index, document_id)| {
                crossings
                    .get(*index)
                    .map(|crossing| (*document_id, crossing.to))
            }),
        )
        .await?;
        created.extend(
            existing
                .into_iter()
                .filter(|(_, document_id)| filed.contains(*document_id)),
        );
    }
    let removed = place(
        server,
        from,
        Placement::RemoveFrom,
        created.iter().filter_map(|(index, _)| {
            crossings
                .get(*index)
                .map(|crossing| (crossing.document_id, crossing.from))
        }),
    )
    .await?;
    for (index, document_id) in created {
        let Some(crossing) = crossings.get(index) else {
            continue;
        };
        if let Some(outcome) = outcomes.get_mut(crossing.slot) {
            *outcome = if removed.contains(crossing.document_id) {
                Outcome::Moved(to.server_id(crossing.to, document_id))
            } else {
                Outcome::Failed(MoveItemsStatus::LOCKED)
            };
        }
    }
    Ok(outcomes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placement {
    FileIn,
    RemoveFrom,
}

async fn place(
    server: &Server,
    ctx: &EasContext<'_>,
    placement: Placement,
    items: impl Iterator<Item = (u32, u32)> + Clone,
) -> trc::Result<RoaringBitmap> {
    let limits = &server.core.email.limits;
    for _ in 0..MAX_STATE_ATTEMPTS {
        let cache = server.get_cached_messages(ctx.account_id).await?;
        let mut edits = MailEdits::new(ctx.account_id);
        let mut placed = RoaringBitmap::new();
        for (document_id, mailbox_id) in items.clone() {
            if placed.contains(document_id) {
                continue;
            }
            let Some(data) = cache.message_data(document_id) else {
                continue;
            };
            let done = match placement {
                Placement::FileIn => matches!(
                    edits.file_in(limits, document_id, data, mailbox_id)?,
                    CopyOutcome::Copied | CopyOutcome::AlreadyThere
                ),
                Placement::RemoveFrom => {
                    edits.remove_from(document_id, data, mailbox_id)?;
                    true
                }
            };
            if done {
                placed.insert(document_id);
            }
        }
        match edits
            .commit(server, &ctx.access_token, ctx.session.session_id)
            .await?
        {
            CommitOutcome::Committed(_) => return Ok(placed),
            CommitOutcome::Conflict => {}
        }
    }
    Ok(RoaringBitmap::new())
}

async fn move_within(
    server: &Server,
    ctx: &EasContext<'_>,
    moves: &[&MoveItem<'_>],
) -> trc::Result<Option<Vec<Outcome>>> {
    let mut cache = server.get_cached_messages(ctx.account_id).await?;
    let mut outcomes = Vec::with_capacity(moves.len());
    let mut attempt = Attempt::First;
    for _ in 0..MAX_STATE_ATTEMPTS {
        outcomes.clear();
        let mut edits = MailEdits::new(ctx.account_id);
        let mut planned = RoaringBitmap::new();
        for item in moves {
            let outcome = match resolve(ctx, &cache, item, attempt) {
                Ok((document_id, _, _)) if !planned.insert(document_id) => {
                    Outcome::Failed(MoveItemsStatus::MULTIPLE_DESTINATIONS_OR_LOCKED)
                }
                Ok((document_id, from, to)) => match cache.message_data(document_id) {
                    Some(data) => {
                        let in_destination = data.has_mailbox_id(to.id);
                        if edits.move_to(document_id, data, from.id, to.id)?
                            || (attempt == Attempt::Retry && in_destination)
                        {
                            Outcome::Moved(ctx.server_id(to.id, document_id))
                        } else {
                            Outcome::Failed(MoveItemsStatus::INVALID_SOURCE)
                        }
                    }
                    None => Outcome::Failed(MoveItemsStatus::INVALID_SOURCE),
                },
                Err(status) => Outcome::Failed(status),
            };
            outcomes.push(outcome);
        }
        match edits
            .commit(server, &ctx.access_token, ctx.session.session_id)
            .await?
        {
            CommitOutcome::Committed(_) => return Ok(Some(outcomes)),
            CommitOutcome::Conflict => {
                attempt = Attempt::Retry;
                cache = server.get_cached_messages(ctx.account_id).await?;
            }
        }
    }
    Ok(None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attempt {
    First,
    Retry,
}

fn resolve(
    ctx: &EasContext<'_>,
    cache: &MessageStoreCache,
    item: &MoveItem<'_>,
    attempt: Attempt,
) -> Result<(u32, FolderRef, FolderRef), MoveItemsStatus> {
    let (document_id, from) = resolve_source(ctx, cache, item, attempt)?;
    let to = destination_folder(ctx, cache, item)?;
    if from.id == to.id {
        return Err(MoveItemsStatus::SAME_FOLDER);
    }
    Ok((document_id, from, to))
}

fn resolve_source(
    ctx: &EasContext<'_>,
    cache: &MessageStoreCache,
    item: &MoveItem<'_>,
    attempt: Attempt,
) -> Result<(u32, FolderRef), MoveItemsStatus> {
    let from = ctx
        .collection_node(&item.src_fld_id)
        .and_then(|node| mail_folder(ctx, node))
        .filter(|folder| cache.mailboxes.index.contains_key(&folder.id))
        .ok_or(MoveItemsStatus::INVALID_SOURCE)?;
    let document_id = ctx
        .decode_server_id(&item.src_msg_id)
        .filter(|id| id.container == from.id)
        .and_then(|id| cache.email_by_id(&id.id))
        .filter(|message| attempt == Attempt::Retry || message.has_mailbox_id(from.id))
        .map(|message| message.document_id())
        .ok_or(MoveItemsStatus::INVALID_SOURCE)?;
    Ok((document_id, from))
}

fn destination_folder(
    ctx: &EasContext<'_>,
    cache: &MessageStoreCache,
    item: &MoveItem<'_>,
) -> Result<FolderRef, MoveItemsStatus> {
    ctx.collection_node(&item.dst_fld_id)
        .and_then(|node| mail_folder(ctx, node))
        .filter(|folder| cache.mailboxes.index.contains_key(&folder.id))
        .ok_or(MoveItemsStatus::INVALID_DESTINATION)
}
