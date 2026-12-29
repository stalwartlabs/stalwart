/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{Server, auth::AccessToken};
use groupware::file::{ArchivedFileNode, ArchivedFileNodeContent, FileNode};
use std::iter;
use store::roaring::RoaringBitmap;
use trc::AddContext;
use types::{acl::Acl, collection::Collection, field::Field};
use utils::map::bitmap::Bitmap;

const MAX_ANCESTOR_WALK: usize = 256;

pub(super) struct FileShare {
    pub(super) document_id: u32,
    pub(super) account_id: u32,
    gives_access: bool,
}

#[derive(Default)]
pub(super) struct StoredFiles {
    parents: Vec<(u32, u32)>,
    children: Vec<(u32, u32)>,
    shares: Vec<FileShare>,
    unsubscribed: Vec<(u32, u32)>,
    above_shares: RoaringBitmap,
    unreadable: RoaringBitmap,
}

impl StoredFiles {
    pub(super) async fn read(server: &Server, account_id: u32) -> trc::Result<Self> {
        let mut files = StoredFiles::default();
        server
            .archives(
                account_id,
                Collection::FileNode,
                Field::ARCHIVE,
                &(),
                |document_id, archive| {
                    match archive.unarchive::<FileNode>() {
                        Ok(node) => files.push(document_id, node),
                        Err(_) => {
                            files.unreadable.insert(document_id);
                        }
                    }
                    Ok(true)
                },
            )
            .await
            .caused_by(trc::location!())?;
        files.children = files
            .parents
            .iter()
            .map(|(document_id, parent_id)| (*parent_id, *document_id))
            .collect();
        files.children.sort_unstable();
        files.above_shares = files.above_shares();
        Ok(files)
    }

    fn above_shares(&self) -> RoaringBitmap {
        let mut above = RoaringBitmap::new();
        for share in self.shares.iter().filter(|share| share.gives_access) {
            for folder_id in self.ancestors(share.document_id) {
                if !above.insert(folder_id) {
                    break;
                }
            }
        }
        above
    }

    fn push(&mut self, document_id: u32, node: &ArchivedFileNode) {
        if let Some(parent_id) = node.parent_id.to_native().checked_sub(1) {
            self.parents.push((document_id, parent_id));
        }
        let is_folder = matches!(node.content, ArchivedFileNodeContent::Directory);
        self.shares.extend(node.acls.iter().map(|grant| FileShare {
            document_id,
            account_id: u32::from(grant.account_id),
            gives_access: is_folder && !Bitmap::<Acl>::from(&grant.grants).is_empty(),
        }));
        self.unsubscribed.extend(
            node.unsubscribed
                .iter()
                .map(|account_id| (document_id, account_id.to_native())),
        );
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    pub(super) fn shares(&self) -> &[FileShare] {
        &self.shares
    }
    // SPDX-SnippetEnd

    pub(super) fn affected_nodes(
        &self,
        is_unsubscribed: impl Fn(u32) -> bool,
        is_revoked: impl Fn(u32) -> bool,
    ) -> RoaringBitmap {
        let mut affected = self.unreadable.clone();
        affected.extend(
            self.unsubscribed
                .iter()
                .filter(|(_, account_id)| is_unsubscribed(*account_id))
                .map(|(document_id, _)| *document_id),
        );
        affected.extend(
            self.shares
                .iter()
                .filter(|share| is_revoked(share.account_id))
                .map(|share| share.document_id),
        );
        affected
    }

    pub(super) fn outermost_shares(
        &self,
        folder_ids: &RoaringBitmap,
        is_revoked: impl Fn(u32) -> bool,
    ) -> RoaringBitmap {
        let revoked = self
            .shares
            .iter()
            .filter(|share| {
                share.gives_access
                    && folder_ids.contains(share.document_id)
                    && is_revoked(share.account_id)
            })
            .map(|share| share.document_id)
            .collect::<RoaringBitmap>();
        revoked
            .iter()
            .filter(|folder_id| !self.ancestors(*folder_id).any(|id| revoked.contains(id)))
            .collect()
    }

    pub(super) fn collect_below(&self, folder_id: u32, nodes: &mut RoaringBitmap) {
        let mut pending = vec![folder_id];
        while let Some(parent_id) = pending.pop() {
            for child_id in self.children_of(parent_id) {
                if nodes.insert(child_id) {
                    pending.push(child_id);
                }
            }
        }
    }

    pub(super) fn has_access(&self, viewer: &AccessToken, document_id: u32) -> bool {
        iter::once(document_id)
            .chain(self.ancestors(document_id))
            .any(|document_id| self.is_shared_with(viewer, document_id))
            || (self.above_shares.contains(document_id)
                && self.shares.iter().any(|share| {
                    share.gives_access
                        && viewer.is_member(share.account_id)
                        && self
                            .ancestors(share.document_id)
                            .any(|id| id == document_id)
                }))
    }

    fn is_shared_with(&self, viewer: &AccessToken, document_id: u32) -> bool {
        let first = self
            .shares
            .partition_point(|share| share.document_id < document_id);
        self.shares
            .iter()
            .skip(first)
            .take_while(|share| share.document_id == document_id)
            .any(|share| share.gives_access && viewer.is_member(share.account_id))
    }

    fn children_of(&self, folder_id: u32) -> impl Iterator<Item = u32> {
        let first = self
            .children
            .partition_point(|(parent_id, _)| *parent_id < folder_id);
        self.children
            .iter()
            .skip(first)
            .take_while(move |(parent_id, _)| *parent_id == folder_id)
            .map(|(_, document_id)| *document_id)
    }

    pub(super) fn ancestors(&self, document_id: u32) -> impl Iterator<Item = u32> {
        let parent_of = |document_id: &u32| {
            self.parents
                .binary_search_by_key(document_id, |(document_id, _)| *document_id)
                .ok()
                .and_then(|idx| self.parents.get(idx))
                .map(|(_, parent_id)| *parent_id)
        };
        iter::successors(parent_of(&document_id), parent_of).take(MAX_ANCESTOR_WALK)
    }
}
