/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct Subscribe<'a> {
    }
    choice {
        subscription: req SubscriptionRequest<'a>,
    }
}

ews_request! {
    pub struct Unsubscribe<'a> {
        subscription_id: req M "SubscriptionId" => SubscriptionId<'a> = |p, a| EwsValue::parse(p, a)?,
    }
}

ews_request! {
    pub struct GetEvents<'a> {
        subscription_id: req M "SubscriptionId" => SubscriptionId<'a> = |p, a| EwsValue::parse(p, a)?,
        watermark: req M "Watermark" => Watermark<'a> = |p, a| EwsValue::parse(p, a)?,
    }
}

ews_request! {
    pub struct GetStreamingEvents<'a> {
        subscription_ids: list M "SubscriptionIds" => Vec<SubscriptionId<'a>> = |p, _| repeated(p, Ns::Types, "SubscriptionId")?,
        connection_timeout: req M "ConnectionTimeout" => u8 = |p, _| parse_connection_timeout(p)?,
    }
}
