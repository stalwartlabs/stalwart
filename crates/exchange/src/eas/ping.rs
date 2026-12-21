/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    context::EasContext,
    folder_sync::{is_current, write_state},
    response::EasResponse,
    shared_hierarchy::{StickyFolders, shared_marker},
    sync::{
        KeyInput, MIN_HEARTBEAT,
        estimate::{Prepared, mail_folder, prepare_probe},
        groupware::{GroupwareProbe, GroupwareTarget, Hierarchy},
        max_heartbeat,
        watch::{Probe, WatchProbes},
    },
    wait::{ChangeWait, Settled, WaitOutcome},
};
use crate::{
    folders::{
        ExchangeFolders, FolderNode, FolderTree,
        shared::{FolderOwner, ScopedNode, SharedView, group_root, shared_root, shared_view},
    },
    store::{
        FolderRef,
        eas::{EasPing, EasStore},
    },
};
use common::Server;
use exchange_proto::{
    common::token::TokenBuf,
    eas::{
        commands::ping::{PingRequest, PingResponse},
        http::Command,
        status::PingStatus,
        types::Class,
        wbxml::Decoder,
    },
};
use utils::map::bitmap::Bitmap;

pub trait EasPingCommand: Sync + Send {
    fn eas_ping(
        &self,
        ctx: &EasContext<'_>,
        decoder: Option<&mut Decoder<'_>>,
    ) -> impl Future<Output = trc::Result<EasResponse>> + Send;
}

struct Watched {
    collection_id: TokenBuf,
    owner: FolderOwner,
    source: Source,
}

#[derive(Clone, Copy)]
enum Source {
    Mailbox(FolderRef),
    Groupware(FolderRef, GroupwareTarget),
    Unwatched,
}

impl EasPingCommand for Server {
    async fn eas_ping(
        &self,
        ctx: &EasContext<'_>,
        decoder: Option<&mut Decoder<'_>>,
    ) -> trc::Result<EasResponse> {
        let has_body = decoder.is_some();
        let request = match decoder {
            Some(decoder) => match PingRequest::parse(decoder, ctx.version) {
                Ok(request) => request,
                Err(err) => {
                    return Ok(EasResponse::status(
                        Command::Ping,
                        err.status(Command::Ping),
                    ));
                }
            },
            None => PingRequest::default(),
        };

        let (device_archive, device_state) = self
            .eas_device_state_seen(ctx.device_account, ctx.device.slot)
            .await?;
        let (shared_archive, mut shared) = self
            .eas_shared_state(ctx.device_account, ctx.device.slot)
            .await?;
        shared.adopt(&device_state.hierarchy);

        let folders = match &request.folders {
            Some(folders) => {
                if folders
                    .iter()
                    .any(|folder| ctx.resolve_collection(&folder.id).is_none())
                {
                    return Ok(respond(PingStatus::FOLDER_SYNC_REQUIRED));
                }
                StickyFolders::collect(ctx, folders.iter().map(|folder| folder.id.as_ref()))
            }
            None => match &device_state.ping {
                Some(ping) => StickyFolders {
                    shared: if ping.folders.contains(&shared_marker()) {
                        shared.ping.clone()
                    } else {
                        Vec::new()
                    },
                    own: ping.folders.clone(),
                },
                None if has_body && request.heartbeat.is_none() => {
                    return Ok(respond(PingStatus::SYNTAX_ERROR));
                }
                None => return Ok(respond(PingStatus::MISSING_PARAMETERS)),
            },
        };
        let heartbeat = match request
            .heartbeat
            .or_else(|| device_state.ping.as_ref().map(|ping| ping.heartbeat))
        {
            Some(heartbeat) => heartbeat,
            None => return Ok(respond(PingStatus::MISSING_PARAMETERS)),
        };
        let max = max_heartbeat(self);
        if !(MIN_HEARTBEAT..=max).contains(&heartbeat) {
            return Ok(limit(
                ctx,
                if heartbeat < MIN_HEARTBEAT {
                    MIN_HEARTBEAT
                } else {
                    max
                },
            ));
        }
        if folders.own.is_empty() {
            return Ok(respond(PingStatus::MISSING_PARAMETERS));
        }
        let tree = self
            .exchange_folder_tree(ctx.account_id, ctx.data_types)
            .await?;
        let view = shared_view(self, &ctx.access_token, ctx.data_types).await?;
        if !is_current(&device_state.hierarchy, &tree) || !shared.is_current(&view) {
            return Ok(respond(PingStatus::FOLDER_SYNC_REQUIRED));
        }

        let Some(watched) = watched_folders(ctx, &folders, &tree, &view) else {
            return Ok(respond(PingStatus::FOLDER_SYNC_REQUIRED));
        };
        drop(view);
        drop(tree);
        let next = EasPing {
            heartbeat,
            folders: folders.own,
        };
        let shared_next = (shared.ping != folders.shared).then(|| {
            shared.ping = folders.shared;
            shared
        });
        if device_state.ping.as_ref() != Some(&next) || shared_next.is_some() {
            let mut state = device_state;
            state.ping = Some(next);
            write_state(
                self,
                ctx,
                device_archive.as_ref(),
                state,
                shared_archive.as_ref(),
                shared_next,
            )
            .await?;
        }

        let mut wait = ChangeWait::new(self, ctx, heartbeat);
        wait.supersede_parked(self, ctx);
        let mut probes = WatchProbes::default();
        let mut changed = Vec::new();
        for (slot, folder) in watched.iter().enumerate() {
            match watch_probe(self, ctx, folder, slot, &mut probes).await? {
                Some(Watch::Probed) => {}
                Some(Watch::NotPrimed) => changed.push(folder.collection_id.as_str()),
                None => return Ok(respond(PingStatus::FOLDER_SYNC_REQUIRED)),
            }
        }
        wait.watch(probes.account_ids());
        let mut woken = Bitmap::new();
        loop {
            let hierarchy = probes
                .scan(self, woken, |slot| {
                    if let Some(folder) = watched.get(slot) {
                        changed.push(folder.collection_id.as_str());
                    }
                })
                .await?;
            if hierarchy == Hierarchy::Changed {
                return Ok(respond(PingStatus::FOLDER_SYNC_REQUIRED));
            }
            if !changed.is_empty() {
                let response = PingResponse {
                    status: PingStatus::CHANGES,
                    folders: changed,
                    max_folders: None,
                    heartbeat: None,
                };
                return Ok(EasResponse::encode(ctx.version, |encoder| {
                    response.encode(encoder)
                }));
            }
            match wait.next().await {
                WaitOutcome::Changed(types) => woken = types,
                WaitOutcome::Expired => return Ok(respond(PingStatus::EXPIRED)),
            }
            let written = match wait.settle().await {
                Settled::Written(written) => written,
                Settled::Unwritten => continue,
                Settled::Expired => return Ok(respond(PingStatus::EXPIRED)),
            };
            for (slot, folder) in watched.iter().enumerate() {
                if !folder.source.container().is_some_and(|container| {
                    written.contains(&(folder.owner.account_id(ctx.device_account), container))
                }) {
                    continue;
                }
                match watch_probe(self, ctx, folder, slot, &mut probes).await? {
                    Some(Watch::Probed) => {}
                    Some(Watch::NotPrimed) => changed.push(folder.collection_id.as_str()),
                    None => return Ok(respond(PingStatus::FOLDER_SYNC_REQUIRED)),
                }
            }
        }
    }
}

enum Watch {
    Probed,
    NotPrimed,
}

impl Source {
    fn container(self) -> Option<FolderRef> {
        match self {
            Source::Mailbox(container) | Source::Groupware(container, _) => Some(container),
            Source::Unwatched => None,
        }
    }
}

async fn watch_probe(
    server: &Server,
    ctx: &EasContext<'_>,
    folder: &Watched,
    slot: usize,
    probes: &mut WatchProbes,
) -> trc::Result<Option<Watch>> {
    let (container, class) = match folder.source {
        Source::Mailbox(mailbox) => (mailbox, Class::Email),
        Source::Groupware(container, target) => (container, target.kind.class()),
        Source::Unwatched => return Ok(Some(Watch::Probed)),
    };
    let Some(scoped) = ctx.scoped(folder.owner) else {
        return Ok(None);
    };
    let probe = match prepare_probe(server, &scoped, container, &KeyInput::Current, &[], class)
        .await?
    {
        Prepared::Ready(probe) => match folder.source {
            Source::Groupware(_, target) => Probe::Groupware(GroupwareProbe::new(target, probe)),
            _ => Probe::Mail(probe),
        },
        Prepared::NotPrimed => return Ok(Some(Watch::NotPrimed)),
        Prepared::InvalidKey => return Ok(Some(Watch::Probed)),
    };
    probes.set(scoped.account_id, slot, probe);
    Ok(Some(Watch::Probed))
}

fn watched_folders(
    ctx: &EasContext<'_>,
    folders: &StickyFolders,
    tree: &FolderTree,
    view: &SharedView,
) -> Option<Vec<Watched>> {
    let mut watched = Vec::with_capacity(folders.own.len() + folders.shared.len());
    for stored in &folders.own {
        let node = FolderNode::from_eas_stored(*stored)?;
        let source = if node == shared_root() {
            if view.is_empty() {
                return None;
            }
            Source::Unwatched
        } else {
            tree.get(node)?;
            watched_source(ctx, tree, node)
        };
        watched.push(Watched {
            collection_id: node.eas_collection_id(),
            owner: FolderOwner::Own,
            source,
        });
    }
    for folder in &folders.shared {
        let node = FolderNode::from_eas_stored(folder.folder)?;
        let shared = view.get(folder.account_id)?;
        let source = if node == group_root() {
            Source::Unwatched
        } else if shared.lists(node) {
            watched_source(ctx, &shared.tree, node)
        } else {
            return None;
        };
        let owner = FolderOwner::Shared(folder.account_id);
        watched.push(Watched {
            collection_id: ScopedNode { owner, node }.eas_collection_id(),
            owner,
            source,
        });
    }
    Some(watched)
}

fn watched_source(ctx: &EasContext<'_>, tree: &FolderTree, node: FolderNode) -> Source {
    match (mail_folder(ctx, node), node) {
        (Some(mailbox), _) => Source::Mailbox(mailbox),
        (None, FolderNode::Stored(container)) => GroupwareTarget::resolve(ctx, tree, node)
            .map_or(Source::Unwatched, |target| {
                Source::Groupware(container, target)
            }),
        (None, FolderNode::Special(_)) => Source::Unwatched,
    }
}

fn respond(status: PingStatus) -> EasResponse {
    EasResponse::status(Command::Ping, status.into())
}

fn limit(ctx: &EasContext<'_>, heartbeat: u32) -> EasResponse {
    let response = PingResponse {
        status: PingStatus::INVALID_HEARTBEAT,
        folders: Vec::new(),
        max_folders: None,
        heartbeat: Some(heartbeat),
    };
    EasResponse::encode(ctx.version, |encoder| response.encode(encoder))
}
