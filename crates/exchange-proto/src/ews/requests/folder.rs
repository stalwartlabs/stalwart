/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct GetFolder<'a> {
        shape: req M "FolderShape" => FolderShape<'a> = |p, _| FolderShape::parse(p)?,
        folder_ids: list M "FolderIds" => Vec<BaseFolderId<'a>> = |p, _| BaseFolderId::parse_list(p)?,
    }
}

ews_request! {
    pub struct CreateFolder<'a> {
        parent_folder_id: req M "ParentFolderId" => TargetFolderId<'a> = |p, a| EwsValue::parse(p, a)?,
        folders: list M "Folders" => Vec<Folder<'a>> = |p, _| Folder::parse_list(p)?,
    }
}

ews_request! {
    pub struct UpdateFolder<'a> {
        folder_changes: list M "FolderChanges" => Vec<FolderUpdate<'a>> = |p, _| FolderUpdate::parse_list(p)?,
    }
}

ews_request! {
    pub struct DeleteFolder<'a> {
        folder_ids: list M "FolderIds" => Vec<BaseFolderId<'a>> = |p, _| BaseFolderId::parse_list(p)?,
    }
    attrs {
        delete_type: req "DeleteType" => DisposalType,
    }
}

ews_request! {
    pub struct EmptyFolder<'a> {
        folder_ids: list M "FolderIds" => Vec<BaseFolderId<'a>> = |p, _| BaseFolderId::parse_list(p)?,
    }
    attrs {
        delete_type: req "DeleteType" => DisposalType,
        delete_sub_folders: req "DeleteSubFolders" => bool,
    }
}

ews_request! {
    pub struct MoveCopyFolder<'a> {
        to_folder_id: req M "ToFolderId" => TargetFolderId<'a> = |p, a| EwsValue::parse(p, a)?,
        folder_ids: list M "FolderIds" => Vec<BaseFolderId<'a>> = |p, _| BaseFolderId::parse_list(p)?,
    }
}
