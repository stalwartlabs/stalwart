/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    FolderFieldSet,
    write::{FolderOp, write_status},
};
use crate::{
    ews::context::EwsContext,
    folders::{
        AclWriteError, FolderEntry, FolderNode, FolderWriteError, FolderWrites, FolderWritten,
        rights::{AclTarget, FOLDER_CONTACT, FolderRights, MemberChange, RowMode, member_rights},
    },
    identity::primary_address,
    store::{FolderKind, FolderRef},
};
use ahash::AHashMap;
use common::{GroupwareResources, MessageStoreCache, Server, auth::AccessToken};
use email::cache::{MessageCacheFetch, mailbox::MailboxCacheAccess};
use exchange_proto::ews::{
    Status,
    schema::{
        CalendarPermissionLevel, CalendarPermissionReadAccess, DistinguishedUser, PermissionAction,
        PermissionLevel, ResponseCode,
    },
    types::folder::{Permission, PermissionSet, PermissionSetKind, UserId},
};
use groupware::cache::GroupwareCache;
use std::{borrow::Cow, sync::Arc};
use trc::AddContext;
use types::{
    acl::{Acl, AclGrant},
    collection::SyncCollection,
    type_state::DataType,
};
use utils::map::bitmap::Bitmap;

const MAX_ACL_ATTEMPTS: usize = 3;
const FREE_BUSY: i32 =
    FolderRights::FREE_BUSY_SIMPLE.bits() | FolderRights::FREE_BUSY_DETAILED.bits();
const INVALID_SETTINGS: &str = "The permission settings are invalid.";
const UNKNOWN_USER: &str = "The user in the permission entry could not be found.";
const DUPLICATE_USER: &str = "The permission set names the same user more than once.";
const TOO_MANY_SHARES: &str = "The folder has too many shares.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    None,
    Owner,
    PublishingEditor,
    Editor,
    PublishingAuthor,
    Author,
    NoneditingAuthor,
    Reviewer,
    Contributor,
    FreeBusyTimeOnly,
    FreeBusyTimeAndSubjectAndLocation,
}

impl Role {
    const FOLDER: [Role; 9] = [
        Role::None,
        Role::Owner,
        Role::PublishingEditor,
        Role::Editor,
        Role::PublishingAuthor,
        Role::Author,
        Role::NoneditingAuthor,
        Role::Reviewer,
        Role::Contributor,
    ];
    const CALENDAR: [Role; 11] = [
        Role::None,
        Role::Owner,
        Role::PublishingEditor,
        Role::Editor,
        Role::PublishingAuthor,
        Role::Author,
        Role::NoneditingAuthor,
        Role::Reviewer,
        Role::Contributor,
        Role::FreeBusyTimeOnly,
        Role::FreeBusyTimeAndSubjectAndLocation,
    ];

    const fn rights(self) -> i32 {
        match self {
            Role::None => 0x0400,
            Role::Owner => 0x07FB,
            Role::PublishingEditor => 0x04FB,
            Role::Editor => 0x047B,
            Role::PublishingAuthor => 0x049B,
            Role::Author => 0x041B,
            Role::NoneditingAuthor => 0x0413,
            Role::Reviewer => 0x0401,
            Role::Contributor => 0x0402,
            Role::FreeBusyTimeOnly => 0x0800,
            Role::FreeBusyTimeAndSubjectAndLocation => 0x1800,
        }
    }

    fn stored(self, target: AclTarget, free_busy: bool) -> i32 {
        member_rights(
            target.apply(Bitmap::new(), self.rights(), free_busy),
            target.visible(),
            free_busy,
        )
    }

    fn of_rights(rights: i32, target: AclTarget, free_busy: bool) -> Option<Role> {
        if rights & !FolderRights::FOLDER_VISIBLE.bits() == 0 {
            return Some(Role::None);
        }
        let roles: &[Role] = if free_busy {
            &Role::CALENDAR
        } else {
            &Role::FOLDER
        };
        roles
            .iter()
            .copied()
            .find(|role| role.stored(target, free_busy) == rights)
    }

    const fn of_folder_level(level: PermissionLevel) -> Option<Role> {
        Some(match level {
            PermissionLevel::None => Role::None,
            PermissionLevel::Owner => Role::Owner,
            PermissionLevel::PublishingEditor => Role::PublishingEditor,
            PermissionLevel::Editor => Role::Editor,
            PermissionLevel::PublishingAuthor => Role::PublishingAuthor,
            PermissionLevel::Author => Role::Author,
            PermissionLevel::NoneditingAuthor => Role::NoneditingAuthor,
            PermissionLevel::Reviewer => Role::Reviewer,
            PermissionLevel::Contributor => Role::Contributor,
            PermissionLevel::Custom => return None,
        })
    }

    const fn of_calendar_level(level: CalendarPermissionLevel) -> Option<Role> {
        Some(match level {
            CalendarPermissionLevel::None => Role::None,
            CalendarPermissionLevel::Owner => Role::Owner,
            CalendarPermissionLevel::PublishingEditor => Role::PublishingEditor,
            CalendarPermissionLevel::Editor => Role::Editor,
            CalendarPermissionLevel::PublishingAuthor => Role::PublishingAuthor,
            CalendarPermissionLevel::Author => Role::Author,
            CalendarPermissionLevel::NoneditingAuthor => Role::NoneditingAuthor,
            CalendarPermissionLevel::Reviewer => Role::Reviewer,
            CalendarPermissionLevel::Contributor => Role::Contributor,
            CalendarPermissionLevel::FreeBusyTimeOnly => Role::FreeBusyTimeOnly,
            CalendarPermissionLevel::FreeBusyTimeAndSubjectAndLocation => {
                Role::FreeBusyTimeAndSubjectAndLocation
            }
            CalendarPermissionLevel::Custom => return None,
        })
    }

    const fn folder_level(role: Option<Role>) -> PermissionLevel {
        match role {
            Some(Role::None) => PermissionLevel::None,
            Some(Role::Owner) => PermissionLevel::Owner,
            Some(Role::PublishingEditor) => PermissionLevel::PublishingEditor,
            Some(Role::Editor) => PermissionLevel::Editor,
            Some(Role::PublishingAuthor) => PermissionLevel::PublishingAuthor,
            Some(Role::Author) => PermissionLevel::Author,
            Some(Role::NoneditingAuthor) => PermissionLevel::NoneditingAuthor,
            Some(Role::Reviewer) => PermissionLevel::Reviewer,
            Some(Role::Contributor) => PermissionLevel::Contributor,
            Some(Role::FreeBusyTimeOnly | Role::FreeBusyTimeAndSubjectAndLocation) | None => {
                PermissionLevel::Custom
            }
        }
    }

    const fn calendar_level(role: Option<Role>) -> CalendarPermissionLevel {
        match role {
            Some(Role::None) => CalendarPermissionLevel::None,
            Some(Role::Owner) => CalendarPermissionLevel::Owner,
            Some(Role::PublishingEditor) => CalendarPermissionLevel::PublishingEditor,
            Some(Role::Editor) => CalendarPermissionLevel::Editor,
            Some(Role::PublishingAuthor) => CalendarPermissionLevel::PublishingAuthor,
            Some(Role::Author) => CalendarPermissionLevel::Author,
            Some(Role::NoneditingAuthor) => CalendarPermissionLevel::NoneditingAuthor,
            Some(Role::Reviewer) => CalendarPermissionLevel::Reviewer,
            Some(Role::Contributor) => CalendarPermissionLevel::Contributor,
            Some(Role::FreeBusyTimeOnly) => CalendarPermissionLevel::FreeBusyTimeOnly,
            Some(Role::FreeBusyTimeAndSubjectAndLocation) => {
                CalendarPermissionLevel::FreeBusyTimeAndSubjectAndLocation
            }
            None => CalendarPermissionLevel::Custom,
        }
    }
}

fn permission_of(
    user_id: UserId<'static>,
    rights: i32,
    role: Option<Role>,
    kind: PermissionSetKind,
) -> Permission<'static> {
    let shown = match role {
        Some(Role::None) | None => rights,
        Some(role) => role.rights(),
    };
    let has = |right: FolderRights| shown & right.bits() == right.bits();
    let action = |own: FolderRights, any: FolderRights| {
        if has(any) {
            PermissionAction::All
        } else if has(own) {
            PermissionAction::Owned
        } else {
            PermissionAction::None
        }
    };
    let read_items = if has(FolderRights::READ_ANY) {
        CalendarPermissionReadAccess::FullDetails
    } else if kind == PermissionSetKind::Folder {
        CalendarPermissionReadAccess::None
    } else if has(FolderRights::FREE_BUSY_DETAILED) {
        CalendarPermissionReadAccess::TimeAndSubjectAndLocation
    } else if has(FolderRights::FREE_BUSY_SIMPLE) {
        CalendarPermissionReadAccess::TimeOnly
    } else {
        CalendarPermissionReadAccess::None
    };
    let (permission_level, calendar_permission_level) = match kind {
        PermissionSetKind::Folder => (Some(Role::folder_level(role)), None),
        PermissionSetKind::Calendar => (None, Some(Role::calendar_level(role))),
    };
    Permission {
        user_id: Some(user_id),
        can_create_items: Some(has(FolderRights::CREATE)),
        can_create_sub_folders: Some(has(FolderRights::CREATE_SUBFOLDER)),
        is_folder_owner: Some(has(FolderRights::FOLDER_OWNER)),
        is_folder_visible: Some(has(FolderRights::FOLDER_VISIBLE)),
        is_folder_contact: Some(shown & FOLDER_CONTACT != 0),
        edit_items: Some(action(FolderRights::EDIT_OWNED, FolderRights::EDIT_ANY)),
        delete_items: Some(action(FolderRights::DELETE_OWNED, FolderRights::DELETE_ANY)),
        read_items: Some(read_items),
        permission_level,
        calendar_permission_level,
    }
}

fn distinguished(user: DistinguishedUser, kind: PermissionSetKind) -> Permission<'static> {
    permission_of(
        UserId {
            distinguished_user: Some(user),
            ..Default::default()
        },
        0,
        Some(Role::None),
        kind,
    )
}

fn requested_rights(permission: &Permission<'_>) -> Result<i32, PermissionError> {
    let role = match (
        permission.calendar_permission_level,
        permission.permission_level,
    ) {
        (Some(level), _) => Role::of_calendar_level(level),
        (None, Some(level)) => Role::of_folder_level(level),
        (None, None) => return Err(PermissionError::InvalidSettings),
    };
    if let Some(role) = role {
        return Ok(role.rights());
    }
    let flag = |set: Option<bool>, right: FolderRights| {
        if set.unwrap_or_default() {
            right.bits()
        } else {
            0
        }
    };
    let action =
        |action: Option<PermissionAction>, own: FolderRights, any: FolderRights| match action {
            Some(PermissionAction::All) => own.bits() | any.bits(),
            Some(PermissionAction::Owned) => own.bits(),
            Some(PermissionAction::None) | None => 0,
        };
    let read = match permission.read_items {
        Some(CalendarPermissionReadAccess::FullDetails) => FolderRights::READ_ANY.bits(),
        Some(CalendarPermissionReadAccess::TimeAndSubjectAndLocation) => FREE_BUSY,
        Some(CalendarPermissionReadAccess::TimeOnly) => FolderRights::FREE_BUSY_SIMPLE.bits(),
        Some(CalendarPermissionReadAccess::None) | None => 0,
    };
    Ok(flag(permission.can_create_items, FolderRights::CREATE)
        | flag(
            permission.can_create_sub_folders,
            FolderRights::CREATE_SUBFOLDER,
        )
        | flag(permission.is_folder_owner, FolderRights::FOLDER_OWNER)
        | flag(permission.is_folder_visible, FolderRights::FOLDER_VISIBLE)
        | if permission.is_folder_contact.unwrap_or_default() {
            FOLDER_CONTACT
        } else {
            0
        }
        | action(
            permission.edit_items,
            FolderRights::EDIT_OWNED,
            FolderRights::EDIT_ANY,
        )
        | action(
            permission.delete_items,
            FolderRights::DELETE_OWNED,
            FolderRights::DELETE_ANY,
        )
        | read)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PermissionError {
    InvalidSettings,
    UnknownUser,
    DuplicateUser,
    TooManyShares,
}

impl PermissionError {
    pub fn status(self) -> Status<'static> {
        match self {
            PermissionError::InvalidSettings => Status::error(
                ResponseCode::ErrorInvalidPermissionSettings,
                INVALID_SETTINGS,
            ),
            PermissionError::UnknownUser => {
                Status::error(ResponseCode::ErrorInvalidUserInfo, UNKNOWN_USER)
            }
            PermissionError::DuplicateUser => {
                Status::error(ResponseCode::ErrorDuplicateUserIdsSpecified, DUPLICATE_USER)
            }
            PermissionError::TooManyShares => Status::error(
                ResponseCode::ErrorInvalidPermissionSettings,
                TOO_MANY_SHARES,
            ),
        }
    }
}

pub(crate) async fn member_changes(
    server: &Server,
    set: Option<&PermissionSet<'_>>,
    owner_id: u32,
) -> trc::Result<Result<Vec<MemberChange>, Status<'static>>> {
    let Some(set) = set else {
        return Ok(Ok(Vec::new()));
    };
    let mut changes = Vec::with_capacity(set.permissions.len());
    for entry in &set.permissions {
        let rights = match requested_rights(entry) {
            Ok(rights) => rights,
            Err(err) => return Ok(Err(err.status())),
        };
        let Some(user_id) = &entry.user_id else {
            return Ok(Err(PermissionError::UnknownUser.status()));
        };
        if user_id.distinguished_user.is_some() {
            continue;
        }
        let Some(address) = user_id
            .primary_smtp_address
            .as_deref()
            .map(str::trim)
            .filter(|address| !address.is_empty())
        else {
            return Ok(Err(PermissionError::UnknownUser.status()));
        };
        match server.account_id_from_email(address, false).await? {
            Some(account_id) if account_id == owner_id => {}
            Some(account_id) => changes.push(MemberChange::Add { account_id, rights }),
            None => return Ok(Err(PermissionError::UnknownUser.status())),
        }
    }
    let mut accounts = changes
        .iter()
        .filter_map(|change| match change {
            MemberChange::Add { account_id, .. } => Some(*account_id),
            MemberChange::Modify { .. } | MemberChange::Remove { .. } => None,
        })
        .collect::<Vec<_>>();
    accounts.sort_unstable();
    if accounts.windows(2).any(|pair| pair[0] == pair[1]) {
        return Ok(Err(PermissionError::DuplicateUser.status()));
    }
    Ok(Ok(changes))
}

pub(crate) async fn set_permissions(
    server: &Server,
    access_token: &AccessToken,
    account_id: u32,
    node: FolderNode,
    changes: &[MemberChange],
) -> trc::Result<Result<FolderWritten, Status<'static>>> {
    let Some(target) = AclTarget::of(node) else {
        return Ok(Err(write_status(
            FolderWriteError::Unsupported,
            FolderOp::Update,
        )));
    };
    let edit = |current: &[AclGrant]| target.edit(current, changes, RowMode::Replace, true);
    let mut attempts = 0;
    let result = loop {
        attempts += 1;
        match server
            .folder_set_acl(access_token, account_id, node, &edit)
            .await?
        {
            Err(AclWriteError::Folder(FolderWriteError::Conflict))
                if attempts < MAX_ACL_ATTEMPTS => {}
            result => break result,
        }
    };
    Ok(result.map_err(|err| match err {
        AclWriteError::Folder(err) => write_status(err, FolderOp::Update),
        AclWriteError::TooManyShares => PermissionError::TooManyShares.status(),
        AclWriteError::InvalidGrantee(_) => PermissionError::UnknownUser.status(),
    }))
}

async fn member_user_id(server: &Server, account_id: u32) -> trc::Result<Option<UserId<'static>>> {
    let Some(account) = server.try_account(account_id).await? else {
        return Ok(None);
    };
    let address = primary_address(server, &account)
        .await
        .caused_by(trc::location!())?
        .unwrap_or_default();
    Ok(Some(UserId {
        primary_smtp_address: Some(Cow::Owned(address)),
        display_name: Some(Cow::Owned(
            account
                .description
                .as_deref()
                .unwrap_or(&account.name)
                .to_string(),
        )),
        ..Default::default()
    }))
}

struct FolderAcl {
    target: AclTarget,
    grants: Vec<AclGrant>,
}

pub(crate) struct FolderPermissions {
    owner: bool,
    folders: AHashMap<FolderNode, FolderAcl>,
    members: AHashMap<u32, UserId<'static>>,
}

impl FolderPermissions {
    pub async fn load<'t>(
        server: &Server,
        ctx: &EwsContext,
        fields: FolderFieldSet,
        entries: impl Iterator<Item = &'t FolderEntry>,
    ) -> trc::Result<Option<Self>> {
        if !fields.has(FolderFieldSet::PERMISSIONS) {
            return Ok(None);
        }
        let account_id = ctx.account.account_id;
        let data_types = ctx.account.data_types;
        let caller = &ctx.caller;
        let owner = caller.is_member(account_id);
        let mut mailboxes: Option<Arc<MessageStoreCache>> = None;
        let mut calendars: Option<Arc<GroupwareResources>> = None;
        let mut address_books: Option<Arc<GroupwareResources>> = None;
        let mut folders = AHashMap::new();
        for entry in entries {
            let node = entry.node;
            let (Some(target), FolderNode::Stored(FolderRef { kind, id })) =
                (AclTarget::of(node), node)
            else {
                continue;
            };
            let grants = match kind {
                FolderKind::Mailbox if data_types.contains(DataType::Email) => {
                    if mailboxes.is_none() {
                        mailboxes = Some(server.get_cached_messages(account_id).await?);
                    }
                    mailboxes
                        .as_deref()
                        .and_then(|cache| cache.mailbox_by_id(&id))
                        .map(|mailbox| &mailbox.acls[..])
                }
                FolderKind::Calendar if data_types.contains(DataType::CalendarEvent) => {
                    if calendars.is_none() {
                        calendars = Some(
                            server
                                .fetch_groupware_resources(
                                    account_id,
                                    account_id,
                                    SyncCollection::Calendar,
                                )
                                .await?,
                        );
                    }
                    calendars
                        .as_deref()
                        .and_then(|cache| cache.container_resource_by_id(id))
                        .map(|resource| resource.acls())
                }
                FolderKind::AddressBook if data_types.contains(DataType::ContactCard) => {
                    if address_books.is_none() {
                        address_books = Some(
                            server
                                .fetch_groupware_resources(
                                    account_id,
                                    account_id,
                                    SyncCollection::AddressBook,
                                )
                                .await?,
                        );
                    }
                    address_books
                        .as_deref()
                        .and_then(|cache| cache.container_resource_by_id(id))
                        .map(|resource| resource.acls())
                }
                _ => None,
            };
            let Some(grants) = grants else {
                continue;
            };
            if owner
                || grants.iter().any(|grant| {
                    grant.grants.contains(Acl::Share) && caller.is_member(grant.account_id)
                })
            {
                folders.insert(
                    node,
                    FolderAcl {
                        target,
                        grants: grants.to_vec(),
                    },
                );
            }
        }
        let mut members = AHashMap::new();
        for grant in folders.values().flat_map(|folder| &folder.grants) {
            if members.contains_key(&grant.account_id) {
                continue;
            }
            if let Some(user_id) = member_user_id(server, grant.account_id).await? {
                members.insert(grant.account_id, user_id);
            }
        }
        Ok(Some(FolderPermissions {
            owner,
            folders,
            members,
        }))
    }

    pub fn render(&self, node: FolderNode, calendar: bool) -> Option<PermissionSet<'static>> {
        let folder = self.folders.get(&node);
        if folder.is_none() && !self.owner {
            return None;
        }
        let kind = if calendar {
            PermissionSetKind::Calendar
        } else {
            PermissionSetKind::Folder
        };
        let grants = folder.map_or(&[][..], |folder| folder.grants.as_slice());
        let mut permissions = Vec::with_capacity(grants.len() + 2);
        permissions.push(distinguished(DistinguishedUser::Default, kind));
        permissions.push(distinguished(DistinguishedUser::Anonymous, kind));
        if let Some(folder) = folder {
            let free_busy = calendar && folder.target == AclTarget::Calendar;
            let visible = folder.target.visible();
            for grant in grants {
                let Some(user_id) = self.members.get(&grant.account_id) else {
                    continue;
                };
                let rights = member_rights(grant.grants, visible, free_busy);
                let role = Role::of_rights(rights, folder.target, free_busy);
                permissions.push(permission_of(user_id.clone(), rights, role, kind));
            }
        }
        Some(PermissionSet {
            kind,
            permissions,
            unknown_entries: Vec::new(),
        })
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/exchange/src/ews/folder/permissions/tests.rs"]
mod tests;
