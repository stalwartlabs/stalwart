/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    FolderFieldSet, FolderSelector,
    props::FolderProp,
    removed_folder_status,
    shared::{
        Listed, ListingRenderers, SharedListing, names_other_account, names_shared_root,
        reaches_shared, resolve_listed,
    },
};
use crate::{
    ews::{
        context::{EwsCaller, EwsContext},
        filter::Filter,
        reply::{RESPONSE_CAPACITY, ews_response},
    },
    folders::{FolderEntry, FolderTree, FolderWrites, SpecialFolder, access::ViewRights},
};
use common::Server;
use exchange_proto::ews::{
    MessageResult, Operation, Paging, Status,
    requests::{find::FindFolder, folder::GetFolder},
    responses::folder::{FindFolderMessage, FindFolderRoot, FolderInfoMessage},
    schema::{DistinguishedFolderName, FolderQueryTraversal, IndexBasePoint},
    types::view::FolderView,
};
use http_proto::HttpResponse;
use types::type_state::DataType;

const MAX_PAGE: usize = 1000;

pub(crate) async fn get_folder(
    server: &Server,
    ctx: &EwsContext,
    caller: EwsCaller<'_>,
    request: &GetFolder<'_>,
) -> trc::Result<HttpResponse> {
    let mut tree = ctx.folder_tree(server).await?;
    if lacks_archive(ctx, &tree, request) {
        let account_id = ctx.account.account_id;
        match server
            .folder_archive(caller.access_token, account_id)
            .await?
        {
            Ok(_) => {
                ctx.folders_changed();
                tree = ctx.folder_tree(server).await?;
            }
            Err(err) => {
                trc::error!(
                    trc::ResourceEvent::Error
                        .into_err()
                        .account_id(account_id)
                        .ctx(trc::Key::Reason, format!("{err:?}"))
                        .details("EWS GetFolder found and created no Archive folder")
                        .caused_by(trc::location!())
                );
            }
        }
    }
    let listing = if request.folder_ids.iter().any(|id| {
        let selector = FolderSelector::from(id);
        names_shared_root(ctx, selector) || names_other_account(ctx, selector)
    }) {
        SharedListing::load(server, ctx).await?
    } else {
        None
    };
    let mut resolved = Vec::with_capacity(request.folder_ids.len());
    for id in &request.folder_ids {
        let selector = FolderSelector::from(id);
        if let Some(found) = listing
            .as_ref()
            .and_then(|listing| listing.group_folder(selector))
        {
            resolved.push(found);
            continue;
        }
        resolved.push(
            match resolve_listed(server, ctx, &tree, listing.as_ref(), selector).await? {
                Err(status) => Err(removed_folder_status(ctx, &tree, id).unwrap_or(status)),
                found => found,
            },
        );
    }
    let fields = FolderFieldSet::from_shape(&request.shape);
    let mut renderers = ListingRenderers::new(server, ctx, &tree, listing.as_ref(), fields).await?;
    renderers
        .load_counts(
            server,
            ctx,
            listing.as_ref(),
            fields,
            &resolved
                .iter()
                .filter_map(|listed| listed.as_ref().ok().copied())
                .collect::<Vec<_>>(),
        )
        .await?;

    let mut out = Vec::with_capacity(RESPONSE_CAPACITY);
    let mut messages = ctx.envelope(&mut out).shape_a(Operation::GetFolder);
    for listed in resolved {
        messages.message(&match listed {
            Ok(listed) => MessageResult {
                status: Status::SUCCESS,
                body: Some(FolderInfoMessage {
                    folders: vec![renderers.of(listed.slot).render(listed.entry)],
                }),
            },
            Err(status) => MessageResult { status, body: None },
        });
    }
    messages.finish();
    Ok(ews_response(out))
}

fn lacks_archive(ctx: &EwsContext, tree: &FolderTree, request: &GetFolder<'_>) -> bool {
    matches!(ctx.access, ViewRights::Owner)
        && ctx.targets_caller()
        && ctx.account.data_types.contains(DataType::Email)
        && tree.special(SpecialFolder::Archive).is_none()
        && request.folder_ids.iter().any(|id| {
            matches!(
                FolderSelector::from(id),
                FolderSelector::Distinguished(id) if id.name == DistinguishedFolderName::Archive
            )
        })
}

pub(crate) async fn find_folder(
    server: &Server,
    ctx: &EwsContext,
    request: &FindFolder<'_>,
) -> trc::Result<HttpResponse> {
    let tree = ctx.folder_tree(server).await?;
    let listing = if request
        .parent_folder_ids
        .iter()
        .any(|id| reaches_shared(ctx, FolderSelector::from(id)))
    {
        SharedListing::load(server, ctx).await?
    } else {
        None
    };
    let listing = listing.as_ref();
    let mut parents = Vec::with_capacity(request.parent_folder_ids.len());
    for id in &request.parent_folder_ids {
        parents.push(resolve_listed(server, ctx, &tree, listing, FolderSelector::from(id)).await?);
    }
    let filter = request
        .restriction
        .as_ref()
        .map(Filter::<FolderProp>::new)
        .transpose();
    let filter = match filter {
        Ok(filter) => filter,
        Err(unsupported) => {
            let status = unsupported.status();
            for parent in &mut parents {
                if parent.is_ok() {
                    *parent = Err(status.clone());
                }
            }
            None
        }
    };
    let fields = FolderFieldSet::from_shape(&request.shape);
    let traversal = request.traversal;
    let filter_counts = filter
        .as_ref()
        .is_some_and(|filter| filter.props().any(FolderProp::needs_counts));
    let scoped = parents
        .iter()
        .map(|parent| match parent {
            Ok(parent) => listed_scope(&tree, listing, *parent, traversal).collect::<Vec<_>>(),
            Err(_) => Vec::new(),
        })
        .collect::<Vec<_>>();
    let mut renderers = ListingRenderers::new(server, ctx, &tree, listing, fields).await?;
    if filter_counts {
        renderers
            .load_counts(
                server,
                ctx,
                listing,
                fields.with_counts(),
                &scoped.iter().flatten().copied().collect::<Vec<_>>(),
            )
            .await?;
    }
    let matches = match &filter {
        Some(filter) => scoped
            .into_iter()
            .map(|mut scoped| {
                scoped.retain(|listed| {
                    let renderer = renderers.of(listed.slot);
                    filter.matches(&|prop| renderer.value(listed.entry, prop))
                });
                scoped
            })
            .collect::<Vec<_>>(),
        None => scoped,
    };
    let windows = parents
        .iter()
        .zip(&matches)
        .map(|(parent, matches)| match parent {
            Ok(_) => Window::new(request.view.as_ref(), matches.len()),
            Err(_) => Window::new(None, 0),
        })
        .collect::<Vec<_>>();
    if !filter_counts {
        renderers
            .load_counts(
                server,
                ctx,
                listing,
                fields,
                &matches
                    .iter()
                    .zip(&windows)
                    .flat_map(|(matches, window)| window.slice(matches).iter().copied())
                    .collect::<Vec<_>>(),
            )
            .await?;
    }

    let mut out = Vec::with_capacity(RESPONSE_CAPACITY);
    let mut messages = ctx.envelope(&mut out).shape_a(Operation::FindFolder);
    for ((parent, window), matches) in parents.into_iter().zip(windows).zip(&matches) {
        let result = match parent {
            Ok(_) => MessageResult {
                status: Status::SUCCESS,
                body: Some(FindFolderMessage {
                    root: Some(FindFolderRoot {
                        folders: window
                            .slice(matches)
                            .iter()
                            .map(|listed| renderers.of(listed.slot).render(listed.entry))
                            .collect(),
                        paging: window.paging,
                    }),
                }),
            },
            Err(status) => MessageResult { status, body: None },
        };
        messages.message(&result);
    }
    messages.finish();
    Ok(ews_response(out))
}

fn listed_scope<'t>(
    tree: &'t FolderTree,
    listing: Option<&'t SharedListing>,
    parent: Listed<'t>,
    traversal: FolderQueryTraversal,
) -> impl Iterator<Item = Listed<'t>> + Clone + 't {
    scope(tree, parent.entry, traversal).map(Listed::own).chain(
        listing
            .into_iter()
            .flat_map(move |listing| listing.below(parent.entry, traversal)),
    )
}

fn scope<'t>(
    tree: &'t FolderTree,
    parent: &FolderEntry,
    traversal: FolderQueryTraversal,
) -> impl Iterator<Item = &'t FolderEntry> + Clone + 't {
    let node = parent.node;
    tree.descendants(node).filter(move |entry| match traversal {
        FolderQueryTraversal::Shallow => entry.parent == Some(node),
        FolderQueryTraversal::Deep => true,
        FolderQueryTraversal::SoftDeleted => false,
    })
}

pub(crate) struct Window {
    pub offset: usize,
    pub count: usize,
    pub paging: Paging,
}

impl Window {
    pub fn slice<'e, T>(&self, items: &'e [T]) -> &'e [T] {
        items
            .get(self.offset..)
            .and_then(|items| items.get(..self.count))
            .unwrap_or_default()
    }

    pub fn new(view: Option<&FolderView>, total: usize) -> Self {
        let total_i32 = i32::try_from(total).unwrap_or(i32::MAX);
        match view {
            None => {
                let count = total.min(MAX_PAGE);
                Window {
                    offset: 0,
                    count,
                    paging: Paging {
                        indexed_paging_offset: Some(i32::try_from(count).unwrap_or(i32::MAX)),
                        includes_last_item_in_range: Some(count == total),
                        total_items_in_view: total_i32,
                        numerator_offset: None,
                        absolute_denominator: None,
                    },
                }
            }
            Some(FolderView::Indexed(view)) => {
                let requested = usize::try_from(view.offset.max(0)).unwrap_or_default();
                let max = max_entries(view.max_entries);
                let (offset, count) = match view.base_point {
                    IndexBasePoint::Beginning => {
                        let offset = requested.min(total);
                        (offset, max.min(total - offset))
                    }
                    IndexBasePoint::End => {
                        let end = total.saturating_sub(requested);
                        let count = max.min(end);
                        (end - count, count)
                    }
                };
                Window {
                    offset,
                    count,
                    paging: Paging {
                        indexed_paging_offset: Some(
                            i32::try_from(offset + count).unwrap_or(i32::MAX),
                        ),
                        includes_last_item_in_range: Some(offset + count >= total),
                        total_items_in_view: total_i32,
                        numerator_offset: None,
                        absolute_denominator: None,
                    },
                }
            }
            Some(FolderView::Fractional(view)) => {
                let numerator = u64::try_from(view.numerator.max(0)).unwrap_or_default();
                let denominator = u64::try_from(view.denominator.max(1)).unwrap_or(1);
                let offset = usize::try_from(
                    (total as u64)
                        .saturating_mul(numerator)
                        .checked_div(denominator)
                        .unwrap_or_default(),
                )
                .unwrap_or(total)
                .min(total);
                let count = max_entries(view.max_entries).min(total - offset);
                Window {
                    offset,
                    count,
                    paging: Paging {
                        numerator_offset: Some(i32::try_from(offset + count).unwrap_or(i32::MAX)),
                        absolute_denominator: Some(total_i32),
                        includes_last_item_in_range: Some(offset + count >= total),
                        total_items_in_view: total_i32,
                        indexed_paging_offset: None,
                    },
                }
            }
        }
    }
}

pub(crate) fn max_entries(requested: Option<u32>) -> usize {
    requested.map_or(MAX_PAGE, |max| {
        usize::try_from(max).unwrap_or(MAX_PAGE).min(MAX_PAGE)
    })
}
