/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct GetUserOofSettings<'a> {
        mailbox: req T "Mailbox" => AvailabilityAddress<'a> = |p, a| EwsValue::parse(p, a)?,
    }
}

ews_request! {
    pub struct SetUserOofSettings<'a> {
        mailbox: req T "Mailbox" => AvailabilityAddress<'a> = |p, a| EwsValue::parse(p, a)?,
        user_oof_settings: req T "UserOofSettings" => UserOofSettings<'a> = |p, a| EwsValue::parse(p, a)?,
    }
}
