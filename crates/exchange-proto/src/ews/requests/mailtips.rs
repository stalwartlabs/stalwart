/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct GetMailTips<'a> {
        sending_as: req M "SendingAs" => EmailAddress<'a> = |p, a| EwsValue::parse(p, a)?,
        recipients: req M "Recipients" => Vec<EmailAddress<'a>> = |p, _| repeated(p, Ns::Types, "Mailbox")?,
        mail_tips_requested: opt M "MailTipsRequested" => MailTipSet = |p, a| EwsValue::parse(p, a)?,
    }
}

ews_request! {
    pub struct GetServiceConfiguration<'a> {
        acting_as: opt M "ActingAs" => EmailAddress<'a> = |p, a| EwsValue::parse(p, a)?,
        requested_configuration: list M "RequestedConfiguration" => Vec<RequestedConfiguration<'a>> = |p, _| repeated(p, Ns::Messages, "ConfigurationName")?,
    }
}

ews_request! {
    pub struct GetPasswordExpirationDate<'a> {
        mailbox_smtp_address: opt M "MailboxSmtpAddress" => Cow<'a, str> = |p, a| EwsValue::parse(p, a)?,
    }
}
