/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use common::{Server, auth::AccessToken};
use registry::schema::enums::Permission;
use types::type_state::DataType;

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
