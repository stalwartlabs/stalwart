/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct GetItem<'a> {
        shape: req M "ItemShape" => ItemShape<'a> = |p, _| ItemShape::parse(p)?,
        item_ids: list M "ItemIds" => Vec<BaseItemId<'a>> = |p, _| BaseItemId::parse_list(p)?,
    }
}

ews_request! {
    pub struct CreateItem<'a> {
        saved_item_folder_id: opt M "SavedItemFolderId" => TargetFolderId<'a> = |p, a| EwsValue::parse(p, a)?,
        items: list M "Items" => Vec<Item<'a>> = |p, _| Item::parse_list(p)?,
    }
    attrs {
        message_disposition: opt "MessageDisposition" => MessageDisposition,
        send_meeting_invitations: opt "SendMeetingInvitations" => SendMeetingInvitations,
    }
}

ews_request! {
    pub struct UpdateItem<'a> {
        saved_item_folder_id: opt M "SavedItemFolderId" => TargetFolderId<'a> = |p, a| EwsValue::parse(p, a)?,
        item_changes: list M "ItemChanges" => Vec<ItemUpdate<'a>> = |p, _| ItemUpdate::parse_list(p)?,
    }
    attrs {
        conflict_resolution: req "ConflictResolution" => ConflictResolution,
        message_disposition: opt "MessageDisposition" => MessageDisposition,
        send_meeting_invitations_or_cancellations: opt "SendMeetingInvitationsOrCancellations" => SendMeetingInvitationsOrCancellations,
        suppress_read_receipts: opt "SuppressReadReceipts" => bool,
    }
}

ews_request! {
    pub struct DeleteItem<'a> {
        item_ids: list M "ItemIds" => Vec<BaseItemId<'a>> = |p, _| BaseItemId::parse_list(p)?,
    }
    attrs {
        delete_type: req "DeleteType" => DisposalType,
        send_meeting_cancellations: opt "SendMeetingCancellations" => SendMeetingInvitations,
        affected_task_occurrences: opt "AffectedTaskOccurrences" => AffectedTaskOccurrences,
        suppress_read_receipts: opt "SuppressReadReceipts" => bool,
    }
}

ews_request! {
    pub struct MoveCopyItem<'a> {
        to_folder_id: req M "ToFolderId" => TargetFolderId<'a> = |p, a| EwsValue::parse(p, a)?,
        item_ids: list M "ItemIds" => Vec<BaseItemId<'a>> = |p, _| BaseItemId::parse_list(p)?,
        return_new_item_ids: opt M "ReturnNewItemIds" => bool = |p, a| EwsValue::parse(p, a)?,
    }
}

ews_request! {
    pub struct SendItem<'a> {
        item_ids: list M "ItemIds" => Vec<BaseItemId<'a>> = |p, _| BaseItemId::parse_list(p)?,
        saved_item_folder_id: opt M "SavedItemFolderId" => TargetFolderId<'a> = |p, a| EwsValue::parse(p, a)?,
    }
    attrs {
        save_item_to_folder: req "SaveItemToFolder" => bool,
    }
}

ews_request! {
    pub struct MarkAllItemsAsRead<'a> {
        read_flag: req M "ReadFlag" => bool = |p, a| EwsValue::parse(p, a)?,
        suppress_read_receipts: req M "SuppressReadReceipts" => bool = |p, a| EwsValue::parse(p, a)?,
        folder_ids: list M "FolderIds" => Vec<BaseFolderId<'a>> = |p, _| BaseFolderId::parse_list(p)?,
    }
}

ews_request! {
    pub struct MarkAsJunk<'a> {
        item_ids: list M "ItemIds" => Vec<BaseItemId<'a>> = |p, _| BaseItemId::parse_list(p)?,
    }
    attrs {
        is_junk: req "IsJunk" => bool,
        move_item: req "MoveItem" => bool,
    }
}

ews_request! {
    pub struct ArchiveItem<'a> {
        archive_source_folder_id: req M "ArchiveSourceFolderId" => TargetFolderId<'a> = |p, a| EwsValue::parse(p, a)?,
        item_ids: list M "ItemIds" => Vec<BaseItemId<'a>> = |p, _| BaseItemId::parse_list(p)?,
    }
}
