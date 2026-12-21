/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct GetReminders {
        begin_time: opt M "BeginTime" => DateTime = |p, a| EwsValue::parse(p, a)?,
        end_time: opt M "EndTime" => DateTime = |p, a| EwsValue::parse(p, a)?,
        max_items: opt M "MaxItems" => u16 = |p, _| parse_max_items(p)?,
        reminder_type: opt M "ReminderType" => ReminderKind = |p, a| EwsValue::parse(p, a)?,
    }
}

ews_request! {
    pub struct PerformReminderAction<'a> {
        reminder_item_actions: list M "ReminderItemActions" => Vec<ReminderItemAction<'a>> = |p, _| repeated(p, Ns::Types, "ReminderItemAction")?,
    }
}
