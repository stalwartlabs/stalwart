/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{
    Server,
    auth::{AccessToken, AccountInfo},
};
use registry::schema::enums::Permission;
use store::write::now;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItipSendStatus {
    Send,
    NotRequested,
    SchedulingDisabled,
    NoCalendarAddress,
    NoPermission,
    EventInPast,
}

impl ItipSendStatus {
    pub fn resolve(
        server: &Server,
        access_token: &AccessToken,
        account_info: &AccountInfo,
        event_range_end: i64,
    ) -> Self {
        if !server.core.groupware.itip_enabled {
            Self::SchedulingDisabled
        } else if account_info.addresses().is_empty() {
            Self::NoCalendarAddress
        } else if !access_token.has_permission(Permission::CalendarSchedulingSend) {
            Self::NoPermission
        } else if event_range_end <= now() as i64 {
            Self::EventInPast
        } else {
            Self::Send
        }
    }

    #[inline(always)]
    pub fn is_send(&self) -> bool {
        matches!(self, Self::Send)
    }

    #[inline(always)]
    pub fn is_denied(&self) -> bool {
        matches!(
            self,
            Self::SchedulingDisabled | Self::NoCalendarAddress | Self::NoPermission
        )
    }

    pub fn reason(&self) -> Option<&'static str> {
        match self {
            Self::Send | Self::NotRequested => None,
            Self::SchedulingDisabled => Some("Calendar scheduling is disabled on this server."),
            Self::NoCalendarAddress => {
                Some("This account has no calendar address to send scheduling messages from.")
            }
            Self::NoPermission => {
                Some("This account is not allowed to send calendar scheduling messages.")
            }
            Self::EventInPast => {
                Some("No scheduling messages were sent because the event lies in the past.")
            }
        }
    }
}
