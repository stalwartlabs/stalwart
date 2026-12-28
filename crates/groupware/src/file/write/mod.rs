/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use self::quota::{FileQuota, ObjectCounts};
use common::{
    GroupwareResources, Server,
    auth::{AccessToken, ChangedBy},
    sharing::file::FileNodeAccess,
    storage::parent_ref::ParentRef,
};
use std::borrow::Cow;
use store::{
    ahash::{AHashMap, AHashSet},
    write::{BatchBuilder, Slot},
};
use types::{acl::Acl, collection::Collection};
use utils::map::bitmap::Bitmap;

mod claims;
mod copy;
mod destroy;
mod error;
mod moves;
mod name;
mod parents;
mod quota;
mod roles;
mod shares;

pub use self::{
    claims::{Claim, NodeRename},
    copy::{CopiedTree, CopyTarget},
    destroy::DestroyGroup,
    error::FileReject,
    moves::NodeMoves,
    name::{FileName, FileNameError},
    parents::Placement,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NameConflict {
    #[default]
    Reject,
    Replace,
    Rename,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct FileTreeOptions {
    pub on_conflict: NameConflict,
    pub remove_children: bool,
    pub replace_over_limit: bool,
    pub case_insensitive: bool,
    pub protect_roles: bool,
    pub bulk_commits: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeRef {
    Node(u32),
    Pending(Slot),
}

pub struct FileTree<'x> {
    server: &'x Server,
    account_id: u32,
    changed_by: ChangedBy,
    resources: &'x GroupwareResources,
    shadowed: Vec<u32>,
    access: Option<FileNodeAccess>,
    options: FileTreeOptions,
    siblings: AHashMap<ParentRef, AHashMap<Cow<'x, str>, NodeRef>>,
    homonyms: AHashMap<ParentRef, AHashMap<Cow<'x, str>, Vec<NodeRef>>>,
    relocating: AHashSet<u32>,
    destroyed: AHashSet<u32>,
    requested: AHashSet<u32>,
    parents: AHashMap<NodeRef, ParentRef>,
    accepted_folders: AHashSet<Slot>,
    touched: AHashSet<u32>,
    retained: AHashSet<u32>,
    relisted: Vec<u32>,
    reshared: Vec<NodeRef>,
    replaced: Vec<DestroyGroup>,
    cached_heights: AHashMap<u32, usize>,
    rename_suffixes: AHashMap<(ParentRef, String), u32>,
    roles: Option<Vec<(u8, NodeRef)>>,
    quota: FileQuota,
    created: usize,
    destroyed_counts: ObjectCounts,
    vacated: AHashMap<ParentRef, Vec<(&'x str, u32)>>,
    released: AHashSet<u32>,
}

impl NodeRef {
    #[inline(always)]
    pub fn from_parent(parent: ParentRef) -> Option<NodeRef> {
        match parent {
            ParentRef::Root => None,
            ParentRef::Node(document_id) => Some(NodeRef::Node(document_id)),
            ParentRef::Pending(slot) => Some(NodeRef::Pending(slot)),
        }
    }
}

impl<'x> FileTree<'x> {
    pub fn new(
        server: &'x Server,
        access_token: &AccessToken,
        account_id: u32,
        changed_by: ChangedBy,
        resources: &'x GroupwareResources,
        options: FileTreeOptions,
    ) -> Self {
        FileTree {
            server,
            account_id,
            changed_by,
            resources,
            shadowed: resources.shadowed_files(),
            access: (!access_token.is_member(account_id))
                .then(|| resources.file_access(access_token)),
            options,
            siblings: AHashMap::new(),
            homonyms: AHashMap::new(),
            relocating: AHashSet::new(),
            destroyed: AHashSet::new(),
            requested: AHashSet::new(),
            parents: AHashMap::new(),
            accepted_folders: AHashSet::new(),
            touched: AHashSet::new(),
            retained: AHashSet::new(),
            relisted: Vec::new(),
            reshared: Vec::new(),
            replaced: Vec::new(),
            cached_heights: AHashMap::new(),
            rename_suffixes: AHashMap::new(),
            roles: None,
            quota: FileQuota::unlimited(),
            created: 0,
            destroyed_counts: ObjectCounts::default(),
            vacated: AHashMap::new(),
            released: AHashSet::new(),
        }
    }

    pub fn restart(&mut self) {
        let FileTree {
            server: _,
            account_id: _,
            changed_by: _,
            resources: _,
            shadowed: _,
            access: _,
            options: _,
            relocating: _,
            cached_heights: _,
            siblings,
            homonyms,
            destroyed,
            requested,
            parents,
            accepted_folders,
            touched,
            retained,
            relisted,
            reshared,
            replaced,
            rename_suffixes,
            roles,
            quota,
            created,
            destroyed_counts,
            vacated,
            released,
        } = self;
        siblings.clear();
        homonyms.clear();
        destroyed.clear();
        requested.clear();
        parents.clear();
        accepted_folders.clear();
        touched.clear();
        retained.clear();
        relisted.clear();
        reshared.clear();
        replaced.clear();
        rename_suffixes.clear();
        *roles = None;
        quota.restart();
        *created = 0;
        *destroyed_counts = ObjectCounts::default();
        vacated.clear();
        released.clear();
    }

    #[inline(always)]
    pub fn changed_by(&self) -> ChangedBy {
        self.changed_by
    }

    #[inline(always)]
    pub fn is_owner(&self) -> bool {
        self.access.is_none()
    }

    #[inline(always)]
    pub fn has_right(&self, document_id: u32, acl: Acl) -> bool {
        self.access
            .as_ref()
            .is_none_or(|access| access.has_acl(document_id, acl))
    }

    pub fn node_rights_of(&self, document_id: u32) -> Option<Bitmap<Acl>> {
        self.access
            .as_ref()
            .map(|access| access.node_rights(document_id, self.stored_parent(document_id)))
    }

    pub fn rights_of(&self, document_id: u32) -> Option<Bitmap<Acl>> {
        self.access.as_ref().map(|access| access.acl(document_id))
    }

    pub fn inherited_rights(&self, parent: ParentRef) -> Option<Bitmap<Acl>> {
        let access = self.access.as_ref()?;
        Some(
            self.ancestors(NodeRef::from_parent(parent))
                .find_map(|node| match node {
                    NodeRef::Node(document_id) => Some(access.acl(document_id)),
                    NodeRef::Pending(_) => None,
                })
                .unwrap_or_default(),
        )
    }

    #[inline(always)]
    pub fn access(&self) -> Option<&FileNodeAccess> {
        self.access.as_ref()
    }

    #[inline(always)]
    pub fn is_readable(&self, document_id: u32) -> bool {
        self.access
            .as_ref()
            .is_none_or(|access| access.readable.contains(document_id))
    }

    #[inline(always)]
    pub fn is_visible(&self, document_id: u32) -> bool {
        self.access
            .as_ref()
            .is_none_or(|access| access.discoverable.contains(document_id))
    }

    #[inline(always)]
    pub fn is_destroyed(&self, document_id: u32) -> bool {
        self.destroyed.contains(&document_id)
    }

    pub fn can_add_to(&self, parent: ParentRef) -> bool {
        match parent {
            _ if self.is_owner() => true,
            ParentRef::Root => false,
            ParentRef::Pending(slot) => self.parents.contains_key(&NodeRef::Pending(slot)),
            ParentRef::Node(parent_id) => self.has_right(parent_id, Acl::AddItems),
        }
    }

    pub fn may_delete(&self, document_id: u32) -> bool {
        self.access
            .as_ref()
            .is_none_or(|access| access.may_delete(document_id, self.stored_parent(document_id)))
    }

    pub fn may_delete_subtree(&self, document_id: u32) -> bool {
        self.is_owner() || self.may_destroy(&self.subtree_nodes(document_id))
    }

    fn may_destroy(&self, nodes: &[(u32, Option<u32>)]) -> bool {
        self.access
            .as_ref()
            .is_none_or(|access| access.may_destroy(nodes.iter().copied()))
    }

    fn batch_of<'y>(&self, batch: &'y mut BatchBuilder) -> &'y mut BatchBuilder {
        batch
            .with_account_id(self.account_id)
            .with_collection(Collection::FileNode)
    }
}
