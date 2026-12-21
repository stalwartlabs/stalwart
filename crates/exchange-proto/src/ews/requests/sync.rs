/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct SyncFolderHierarchy<'a> {
        shape: req M "FolderShape" => FolderShape<'a> = |p, _| FolderShape::parse(p)?,
        folder: opt M "SyncFolderId" => TargetFolderId<'a> = |p, a| EwsValue::parse(p, a)?,
        state: opt M "SyncState" => Cow<'a, str> = |p, a| EwsValue::parse(p, a)?,
    }
}

ews_request! {
    pub struct SyncFolderItems<'a> {
        shape: req M "ItemShape" => ItemShape<'a> = |p, _| ItemShape::parse(p)?,
        folder: req M "SyncFolderId" => TargetFolderId<'a> = |p, a| EwsValue::parse(p, a)?,
        state: opt M "SyncState" => Cow<'a, str> = |p, a| EwsValue::parse(p, a)?,
        ignore: nonempty M "Ignore" => Vec<ItemId<'a>> = |p, _| ItemId::parse_list(p)?,
        max_changes: req M "MaxChangesReturned" => u16 = |p, _| parse_max_changes(p)?,
        scope: opt M "SyncScope" => SyncFolderItemsScope = |p, a| EwsValue::parse(p, a)?,
        number_of_days: opt M "NumberOfDays" => i32 = |p, a| EwsValue::parse(p, a)?,
        maximum_count: opt M "MaximumCount" => i32 = |p, a| EwsValue::parse(p, a)?,
        minimum_count: opt M "MinimumCount" => i32 = |p, a| EwsValue::parse(p, a)?,
    }
}
