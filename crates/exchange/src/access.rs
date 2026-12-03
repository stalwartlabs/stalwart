/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{Server, auth::AccessToken};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteOp {
    Create,
    Update,
    Destroy,
}

pub(crate) fn allows_write(access_token: &AccessToken, data_type: DataType, op: WriteOp) -> bool {
    write_permission(data_type, op).is_none_or(|permission| access_token.has_permission(permission))
}

pub(crate) fn may_import_invitation(
    server: &Server,
    access_token: &AccessToken,
    account_id: u32,
) -> bool {
    server.core.groupware.itip_enabled
        && access_token.is_member(account_id)
        && access_token.has_permission(Permission::CalendarSchedulingReceive)
        && allows_write(access_token, DataType::CalendarEvent, WriteOp::Create)
}

const fn write_permission(data_type: DataType, op: WriteOp) -> Option<Permission> {
    let (create, update, destroy) = match data_type {
        DataType::Email => (
            Permission::JmapEmailCreate,
            Permission::JmapEmailUpdate,
            Permission::JmapEmailDestroy,
        ),
        DataType::Mailbox => (
            Permission::JmapMailboxCreate,
            Permission::JmapMailboxUpdate,
            Permission::JmapMailboxDestroy,
        ),
        DataType::Calendar => (
            Permission::JmapCalendarCreate,
            Permission::JmapCalendarUpdate,
            Permission::JmapCalendarDestroy,
        ),
        DataType::CalendarEvent => (
            Permission::JmapCalendarEventCreate,
            Permission::JmapCalendarEventUpdate,
            Permission::JmapCalendarEventDestroy,
        ),
        DataType::AddressBook => (
            Permission::JmapAddressBookCreate,
            Permission::JmapAddressBookUpdate,
            Permission::JmapAddressBookDestroy,
        ),
        DataType::ContactCard => (
            Permission::JmapContactCardCreate,
            Permission::JmapContactCardUpdate,
            Permission::JmapContactCardDestroy,
        ),
        DataType::VacationResponse => (
            Permission::JmapVacationResponseCreate,
            Permission::JmapVacationResponseUpdate,
            Permission::JmapVacationResponseDestroy,
        ),
        _ => return None,
    };
    Some(match op {
        WriteOp::Create => create,
        WriteOp::Update => update,
        WriteOp::Destroy => destroy,
    })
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
