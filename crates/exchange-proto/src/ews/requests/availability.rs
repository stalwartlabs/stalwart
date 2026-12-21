/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct GetUserAvailability<'a> {
        time_zone: opt T "TimeZone" => SerializableTimeZone<'a> = |p, a| EwsValue::parse(p, a)?,
        mailboxes: req M "MailboxDataArray" => Vec<MailboxData<'a>> = |p, _| repeated(p, Ns::Types, "MailboxData")?,
        free_busy_view_options: opt T "FreeBusyViewOptions" => FreeBusyViewOptions = |p, a| EwsValue::parse(p, a)?,
        suggestions_view_options: opt T "SuggestionsViewOptions" => SuggestionsViewOptions<'a> = |p, a| EwsValue::parse(p, a)?,
    }
}

ews_request! {
    pub struct GetRooms<'a> {
        room_list: req M "RoomList" => EmailAddress<'a> = |p, a| EwsValue::parse(p, a)?,
    }
}

ews_request! {
    pub struct GetServerTimeZones<'a> {
        ids: olist M "Ids" => Vec<Cow<'a, str>> = |p, _| repeated(p, Ns::Types, "Id")?,
    }
    attrs {
        return_full_time_zone_data: opt "ReturnFullTimeZoneData" => bool,
    }
}
