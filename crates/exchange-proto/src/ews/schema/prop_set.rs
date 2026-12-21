/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::common::Guid;
use crate::mapi::prop::sets;

name_enum!(DistinguishedPropertySet: Guid {
    Meeting = "Meeting" => sets::PSETID_MEETING,
    Appointment = "Appointment" => sets::PSETID_APPOINTMENT,
    Common = "Common" => sets::PSETID_COMMON,
    PublicStrings = "PublicStrings" => sets::PS_PUBLIC_STRINGS,
    Address = "Address" => sets::PSETID_ADDRESS,
    InternetHeaders = "InternetHeaders" => sets::PS_INTERNET_HEADERS,
    CalendarAssistant = "CalendarAssistant" => sets::PSETID_CALENDAR_ASSISTANT,
    UnifiedMessaging = "UnifiedMessaging" => sets::PSETID_UNIFIED_MESSAGING,
    Task = "Task" => sets::PSETID_TASK,
    Sharing = "Sharing" => sets::PSETID_SHARING,
});
