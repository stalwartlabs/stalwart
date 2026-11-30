/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::auth::AccessToken;
use registry::schema::enums::Permission;
use types::type_state::DataType;
use utils::map::bitmap::Bitmap;

pub(crate) fn restrict_data_types(access_token: &AccessToken, types: &mut Bitmap<DataType>) {
    access_token.restrict_data_types(types);
    for data_type in *types {
        if data_type_permission(data_type)
            .is_some_and(|permission| !access_token.has_permission(permission))
        {
            types.remove(data_type);
        }
    }
}

const fn data_type_permission(data_type: DataType) -> Option<Permission> {
    match data_type {
        DataType::Email | DataType::EmailDelivery | DataType::Mdn => Some(Permission::JmapEmailGet),
        DataType::EmailSubmission => Some(Permission::JmapEmailSubmissionGet),
        DataType::Mailbox => Some(Permission::JmapMailboxGet),
        DataType::Thread => Some(Permission::JmapThreadGet),
        DataType::Identity => Some(Permission::JmapIdentityGet),
        DataType::SearchSnippet => Some(Permission::JmapSearchSnippetGet),
        DataType::VacationResponse => Some(Permission::JmapVacationResponseGet),
        DataType::SieveScript => Some(Permission::JmapSieveScriptGet),
        DataType::Calendar => Some(Permission::JmapCalendarGet),
        DataType::CalendarEvent | DataType::CalendarAlert => Some(Permission::JmapCalendarEventGet),
        DataType::CalendarEventNotification => Some(Permission::JmapCalendarEventNotificationGet),
        DataType::ParticipantIdentity => Some(Permission::JmapParticipantIdentityGet),
        DataType::AddressBook => Some(Permission::JmapAddressBookGet),
        DataType::ContactCard => Some(Permission::JmapContactCardGet),
        DataType::FileNode => Some(Permission::JmapFileNodeGet),
        DataType::Principal => Some(Permission::JmapPrincipalGet),
        DataType::PushSubscription => Some(Permission::JmapPushSubscriptionGet),
        DataType::Quota => Some(Permission::JmapQuotaGet),
        DataType::ShareNotification => Some(Permission::JmapShareNotificationGet),
        DataType::Core | DataType::None => None,
    }
}
