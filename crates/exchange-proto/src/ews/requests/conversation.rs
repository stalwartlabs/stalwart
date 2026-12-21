/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct FindConversation<'a> {
        sort_order: olist M "SortOrder" => Vec<FieldOrder<'a>> = |p, _| FieldOrder::parse_list(p)?,
        parent_folder_id: req M "ParentFolderId" => TargetFolderId<'a> = |p, a| EwsValue::parse(p, a)?,
        mailbox_scope: opt M "MailboxScope" => MailboxSearchLocation = |p, a| EwsValue::parse(p, a)?,
        query_string: opt M "QueryString" => QueryString<'a> = |p, a| EwsValue::parse(p, a)?,
    }
    choice {
        view: opt ItemView<'a>,
    }
    attrs {
        traversal: opt "Traversal" => ConversationQueryTraversal,
        view_filter: opt "ViewFilter" => ViewFilter,
    }
}

ews_request! {
    pub struct GetConversationItems<'a> {
        shape: req M "ItemShape" => ItemShape<'a> = |p, _| ItemShape::parse(p)?,
        folders_to_ignore: olist M "FoldersToIgnore" => Vec<BaseFolderId<'a>> = |p, _| BaseFolderId::parse_list(p)?,
        max_items_to_return: opt M "MaxItemsToReturn" => i32 = |p, a| EwsValue::parse(p, a)?,
        sort_order: opt M "SortOrder" => ConversationNodeSortOrder = |p, a| EwsValue::parse(p, a)?,
        mailbox_scope: opt M "MailboxScope" => MailboxSearchLocation = |p, a| EwsValue::parse(p, a)?,
        conversations: req M "Conversations" => Vec<ConversationRequest<'a>> = |p, _| repeated(p, Ns::Types, "Conversation")?,
    }
}
