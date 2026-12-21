/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct GetAttachment<'a> {
        shape: opt M "AttachmentShape" => AttachmentShape<'a> = |p, _| AttachmentShape::parse(p)?,
        attachment_ids: list M "AttachmentIds" => Vec<AttachmentId<'a>> = |p, _| AttachmentId::parse_request_list(p)?,
    }
}

ews_request! {
    pub struct CreateAttachment<'a> {
        parent_item_id: req M "ParentItemId" => ItemId<'a> = |p, a| EwsValue::parse(p, a)?,
        attachments: list M "Attachments" => Vec<Attachment<'a>> = |p, a| Attachments::parse(p, a)?.0,
    }
}

ews_request! {
    pub struct DeleteAttachment<'a> {
        attachment_ids: list M "AttachmentIds" => Vec<AttachmentId<'a>> = |p, _| AttachmentId::parse_request_list(p)?,
    }
}
