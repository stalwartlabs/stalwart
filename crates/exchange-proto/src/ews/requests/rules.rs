/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct GetInboxRules<'a> {
        mailbox_smtp_address: opt M "MailboxSmtpAddress" => Cow<'a, str> = |p, a| EwsValue::parse(p, a)?,
    }
}

ews_request! {
    pub struct UpdateInboxRules<'a> {
        mailbox_smtp_address: opt M "MailboxSmtpAddress" => Cow<'a, str> = |p, a| EwsValue::parse(p, a)?,
        remove_outlook_rule_blob: opt M "RemoveOutlookRuleBlob" => bool = |p, a| EwsValue::parse(p, a)?,
        operations: list M "Operations" => Vec<RuleOperation<'a>> = |p, _| RuleOperation::parse_list(p)?,
    }
}
