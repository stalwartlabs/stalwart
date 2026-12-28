/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{FileReject, FileTree, NodeRef, Placement};
use crate::file::FileNodeRole;
use store::ahash::AHashSet;

impl FileTree<'_> {
    pub fn validate_role(
        &mut self,
        claimant: NodeRef,
        role: FileNodeRole,
        unprocessed: Option<&AHashSet<NodeRef>>,
    ) -> Result<Placement, FileReject> {
        self.load_roles();
        let mut placement = Placement::Ready;
        for holder in self.known_role_holders(claimant, role) {
            match holder {
                holder if unprocessed.is_some_and(|unprocessed| unprocessed.contains(&holder)) => {
                    placement = Placement::Deferred;
                }
                NodeRef::Node(document_id) if !self.is_readable(document_id) => {
                    return Err(FileReject::NotPermitted);
                }
                holder => return Err(FileReject::Exists(holder)),
            }
        }
        Ok(placement)
    }

    pub fn role_holder(&mut self, claimant: NodeRef, role: FileNodeRole) -> Option<NodeRef> {
        self.load_roles();
        self.known_role_holders(claimant, role).next()
    }

    fn known_role_holders(
        &self,
        claimant: NodeRef,
        role: FileNodeRole,
    ) -> impl Iterator<Item = NodeRef> {
        let role_id = role.id();
        self.roles
            .iter()
            .flatten()
            .filter(move |(id, holder)| {
                *id == role_id
                    && *holder != claimant
                    && !matches!(holder, NodeRef::Node(document_id) if self.destroyed.contains(document_id))
            })
            .map(|(_, holder)| *holder)
    }

    pub fn validate_relocation(&self, document_id: u32) -> Result<(), FileReject> {
        if !self.is_role_protected(document_id) {
            Ok(())
        } else if self.is_readable(document_id) {
            Err(FileReject::HasRole)
        } else {
            Err(FileReject::NotPermitted)
        }
    }

    pub(super) fn validate_unprotected(
        &self,
        nodes: &[(u32, Option<u32>)],
    ) -> Result<(), FileReject> {
        nodes
            .iter()
            .try_for_each(|(document_id, _)| self.validate_relocation(*document_id))
    }

    fn is_role_protected(&self, document_id: u32) -> bool {
        self.options.protect_roles
            && self
                .resources
                .container_resource_by_id(document_id)
                .is_some_and(|resource| resource.file_role() != 0)
    }

    pub fn register_role(&mut self, holder: NodeRef, role: Option<FileNodeRole>) {
        let roles = self.load_roles();
        roles
            .retain(|(id, current)| *current != holder && role.is_none_or(|role| *id != role.id()));
        if let Some(role) = role {
            roles.push((role.id(), holder));
        }
    }

    fn load_roles(&mut self) -> &mut Vec<(u8, NodeRef)> {
        let resources = self.resources;
        self.roles.get_or_insert_with(|| {
            resources
                .containers()
                .filter_map(|resource| {
                    let role = resource.file_role();
                    (role != 0).then(|| (role, NodeRef::Node(resource.document_id())))
                })
                .collect()
        })
    }
}
