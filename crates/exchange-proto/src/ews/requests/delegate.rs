/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct GetDelegate<'a> {
        mailbox: req M "Mailbox" => EmailAddress<'a> = |p, a| EwsValue::parse(p, a)?,
        user_ids: olist M "UserIds" => Vec<UserId<'a>> = |p, _| repeated(p, Ns::Types, "UserId")?,
    }
    attrs {
        include_permissions: req "IncludePermissions" => bool,
    }
}

ews_request! {
    pub struct AddDelegate<'a> {
        mailbox: req M "Mailbox" => EmailAddress<'a> = |p, a| EwsValue::parse(p, a)?,
        delegate_users: list M "DelegateUsers" => Vec<DelegateUser<'a>> = |p, _| repeated(p, Ns::Types, "DelegateUser")?,
        deliver_meeting_requests: opt M "DeliverMeetingRequests" => DeliverMeetingRequests = |p, a| EwsValue::parse(p, a)?,
    }
}

ews_request! {
    pub struct RemoveDelegate<'a> {
        mailbox: req M "Mailbox" => EmailAddress<'a> = |p, a| EwsValue::parse(p, a)?,
        user_ids: list M "UserIds" => Vec<UserId<'a>> = |p, _| repeated(p, Ns::Types, "UserId")?,
    }
}

ews_request! {
    pub struct UpdateDelegate<'a> {
        mailbox: req M "Mailbox" => EmailAddress<'a> = |p, a| EwsValue::parse(p, a)?,
        delegate_users: olist M "DelegateUsers" => Vec<DelegateUser<'a>> = |p, _| repeated(p, Ns::Types, "DelegateUser")?,
        deliver_meeting_requests: opt M "DeliverMeetingRequests" => DeliverMeetingRequests = |p, a| EwsValue::parse(p, a)?,
    }
}
