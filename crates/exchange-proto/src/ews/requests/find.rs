/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct FindFolder<'a> {
        shape: req M "FolderShape" => FolderShape<'a> = |p, _| FolderShape::parse(p)?,
        restriction: opt M "Restriction" => Restriction<'a> = |p, _| Restriction::parse(p)?,
        parent_folder_ids: list M "ParentFolderIds" => Vec<BaseFolderId<'a>> = |p, _| BaseFolderId::parse_list(p)?,
    }
    choice {
        view: opt FolderView,
    }
    attrs {
        traversal: req "Traversal" => FolderQueryTraversal,
    }
}

ews_request! {
    pub struct FindItem<'a> {
        shape: req M "ItemShape" => ItemShape<'a> = |p, _| ItemShape::parse(p)?,
        restriction: opt M "Restriction" => Restriction<'a> = |p, _| Restriction::parse(p)?,
        sort_order: olist M "SortOrder" => Vec<FieldOrder<'a>> = |p, _| FieldOrder::parse_list(p)?,
        parent_folder_ids: list M "ParentFolderIds" => Vec<BaseFolderId<'a>> = |p, _| BaseFolderId::parse_list(p)?,
        query_string: opt M "QueryString" => QueryString<'a> = |p, a| EwsValue::parse(p, a)?,
    }
    choice {
        view: opt ItemView<'a>,
        group_by: opt GroupBy<'a>,
    }
    attrs {
        traversal: req "Traversal" => ItemQueryTraversal,
    }
}
