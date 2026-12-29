/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::node::invalid;
use crate::api::{
    metadata::{MetadataWriter, ObjectMetadata},
    set::SetFailure,
};
use common::{
    GroupwareResources, Server,
    auth::{AccessToken, ChangedBy},
    storage::quota::DiskQuotaBudget,
};
use groupware::file::write::{FileReject, FileTree, FileTreeOptions, NameConflict, NodeRef};
use jmap_proto::{
    error::set::SetError,
    object::file_node::{FileNodeProperty, FileNodeSetArguments, OnExists},
};
use store::write::BatchBuilder;
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use trc::LimitEvent;
// SPDX-SnippetEnd
use types::{collection::Collection, id::Id};

pub(super) struct NodeWriter<'x> {
    pub server: &'x Server,
    pub access_token: &'x AccessToken,
    pub account_id: u32,
    pub changed_by: ChangedBy,
    pub personal_id: u32,
    pub resources: &'x GroupwareResources,
    pub tree: FileTree<'x>,
    pub metadata: MetadataWriter,
    pub viewer_quota: Option<DiskQuotaBudget>,
    pub viewer_reserved: u64,
    pub batch: BatchBuilder,
}

pub(super) type NodeFailure = SetFailure<FileNodeProperty>;

pub(super) trait FileRejection {
    fn into_set_error(self) -> SetError<FileNodeProperty>;
}

pub(super) trait FileTreeArguments {
    fn tree_options(&self) -> FileTreeOptions;
}

impl FileTreeArguments for FileNodeSetArguments {
    fn tree_options(&self) -> FileTreeOptions {
        FileTreeOptions {
            on_conflict: match self.on_exists {
                OnExists::Reject => NameConflict::Reject,
                OnExists::Replace => NameConflict::Replace,
                OnExists::Rename => NameConflict::Rename,
            },
            remove_children: self.on_destroy_remove_children.unwrap_or(false),
            replace_over_limit: false,
            case_insensitive: self.compare_case_insensitively.unwrap_or(false),
            protect_roles: true,
            bulk_commits: false,
        }
    }
}

impl FileRejection for FileReject {
    fn into_set_error(self) -> SetError<FileNodeProperty> {
        let invalid_parent = |description| invalid(FileNodeProperty::ParentId, description);
        match self {
            FileReject::NotFound => SetError::not_found(),
            FileReject::Destroyed => SetError::will_destroy(),
            FileReject::NotPermitted => SetError::forbidden()
                .with_description("You do not have permission to perform this operation."),
            FileReject::RootNotAllowed => SetError::forbidden()
                .with_description("Cannot create top-level folder in a shared account."),
            FileReject::MoveNotAllowed => SetError::forbidden().with_description(
                "You are not allowed to move this file node to the requested folder.",
            ),
            FileReject::InvalidName(err) => invalid(FileNodeProperty::Name, err.description()),
            FileReject::ParentNotFound => {
                invalid_parent("Parent ID does not exist or is not a folder.")
            }
            FileReject::ParentDestroyed => {
                invalid_parent("Parent is being destroyed in this request.")
            }
            FileReject::ParentCycle => invalid_parent("Circular reference in parent ids."),
            FileReject::TooDeep => invalid_parent("Maximum folder depth exceeded."),
            FileReject::CopyHasSameNames => SetError::forbidden().with_description(
                "Two nodes in the folder have the same name, one of them has to be renamed first.",
            ),
            FileReject::HasRole => SetError::forbidden().with_description(
                "A Directory with a role cannot be destroyed, renamed, moved or replaced.",
            ),
            FileReject::ReplacesSource => invalid(
                FileNodeProperty::Name,
                "The existing file node is, or contains, the file node to be placed.",
            ),
            FileReject::Exists(NodeRef::Node(document_id)) => {
                SetError::already_exists().with_existing_id(Id::from(document_id))
            }
            FileReject::Exists(NodeRef::Pending(_)) => SetError::already_exists(),
            FileReject::ReplacesModified(document_id) => SetError::already_exists()
                .with_existing_id(Id::from(document_id))
                .with_description(
                    "The existing file node is modified in this request and cannot be replaced.",
                ),
            FileReject::HasChildren => SetError::node_has_children(),
            FileReject::TooManyFiles => SetError::over_quota().with_description(
                "There are too many files, please delete some before adding a new one.",
            ),
            FileReject::TooManyFolders => SetError::over_quota().with_description(
                "There are too many folders, please delete some before adding a new one.",
            ),
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            FileReject::DiskQuota(LimitEvent::TenantQuota) => {
                SetError::over_quota().with_description("The tenant disk quota has been exceeded.")
            }
            // SPDX-SnippetEnd
            FileReject::DiskQuota(_) => {
                SetError::over_quota().with_description("The disk quota has been exceeded.")
            }
        }
    }
}

impl<'x> NodeWriter<'x> {
    pub fn new(
        server: &'x Server,
        access_token: &'x AccessToken,
        account_id: u32,
        changed_by: ChangedBy,
        resources: &'x GroupwareResources,
        options: FileTreeOptions,
        metadata: ObjectMetadata,
    ) -> Self {
        NodeWriter {
            server,
            access_token,
            account_id,
            changed_by,
            personal_id: access_token.personal_id(account_id, Collection::FileNode),
            resources,
            tree: FileTree::new(
                server,
                access_token,
                account_id,
                changed_by,
                resources,
                options,
            ),
            metadata: MetadataWriter::new(metadata, account_id),
            viewer_quota: None,
            viewer_reserved: 0,
            batch: BatchBuilder::new(),
        }
    }
}
