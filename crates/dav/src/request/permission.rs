/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::DavRequest;
use crate::{DavError, DavMethod, DavResourceName};
use hyper::StatusCode;
use registry::schema::enums::Permission;
use types::collection::Collection;

impl DavMethod {
    pub(super) fn permission(self, resource: DavResourceName) -> Option<Permission> {
        match resource {
            DavResourceName::Card => match self {
                DavMethod::GET | DavMethod::HEAD => Some(Permission::DavCardGet),
                DavMethod::PUT | DavMethod::POST | DavMethod::PATCH => Some(Permission::DavCardPut),
                DavMethod::DELETE => Some(Permission::DavCardDelete),
                DavMethod::PROPPATCH => Some(Permission::DavCardPropPatch),
                DavMethod::MKCOL => Some(Permission::DavCardMkCol),
                DavMethod::COPY => Some(Permission::DavCardCopy),
                DavMethod::MOVE => Some(Permission::DavCardMove),
                DavMethod::LOCK | DavMethod::UNLOCK => Some(Permission::DavCardLock),
                DavMethod::ACL => Some(Permission::DavCardAcl),
                DavMethod::PROPFIND
                | DavMethod::REPORT
                | DavMethod::MKCALENDAR
                | DavMethod::OPTIONS => None,
            },
            DavResourceName::Cal => match self {
                DavMethod::GET | DavMethod::HEAD => Some(Permission::DavCalGet),
                DavMethod::PUT | DavMethod::POST | DavMethod::PATCH => Some(Permission::DavCalPut),
                DavMethod::DELETE => Some(Permission::DavCalDelete),
                DavMethod::PROPPATCH => Some(Permission::DavCalPropPatch),
                DavMethod::MKCOL | DavMethod::MKCALENDAR => Some(Permission::DavCalMkCol),
                DavMethod::COPY => Some(Permission::DavCalCopy),
                DavMethod::MOVE => Some(Permission::DavCalMove),
                DavMethod::LOCK | DavMethod::UNLOCK => Some(Permission::DavCalLock),
                DavMethod::ACL => Some(Permission::DavCalAcl),
                DavMethod::PROPFIND | DavMethod::REPORT | DavMethod::OPTIONS => None,
            },
            DavResourceName::File => match self {
                DavMethod::GET | DavMethod::HEAD => Some(Permission::DavFileGet),
                DavMethod::PUT | DavMethod::POST | DavMethod::PATCH => Some(Permission::DavFilePut),
                DavMethod::DELETE => Some(Permission::DavFileDelete),
                DavMethod::PROPPATCH => Some(Permission::DavFilePropPatch),
                DavMethod::MKCOL => Some(Permission::DavFileMkCol),
                DavMethod::COPY => Some(Permission::DavFileCopy),
                DavMethod::MOVE => Some(Permission::DavFileMove),
                DavMethod::LOCK | DavMethod::UNLOCK => Some(Permission::DavFileLock),
                DavMethod::ACL => Some(Permission::DavFileAcl),
                DavMethod::PROPFIND
                | DavMethod::REPORT
                | DavMethod::MKCALENDAR
                | DavMethod::OPTIONS => None,
            },
            DavResourceName::Scheduling => match self {
                DavMethod::GET | DavMethod::HEAD => Some(Permission::DavCalGet),
                DavMethod::PUT | DavMethod::POST | DavMethod::PATCH => {
                    Some(Permission::DavCalFreeBusyQuery)
                }
                DavMethod::DELETE => Some(Permission::DavCalDelete),
                DavMethod::PROPPATCH => Some(Permission::DavCalPropPatch),
                _ => None,
            },
            DavResourceName::Principal => None,
        }
    }
}

impl DavRequest<'_> {
    pub(crate) fn enforce_permission(&self, permission: Permission) -> crate::Result<()> {
        self.access_token
            .enforce_permission(permission)
            .map_err(DavError::Internal)
    }

    pub(crate) fn enforce_propfind_permission(&self, collection: Collection) -> crate::Result<()> {
        self.enforce_permission(match collection {
            Collection::FileNode => Permission::DavFilePropFind,
            Collection::Calendar
            | Collection::CalendarEvent
            | Collection::CalendarEventNotification => Permission::DavCalPropFind,
            Collection::AddressBook | Collection::ContactCard => Permission::DavCardPropFind,
            _ => return Err(DavError::Code(StatusCode::FORBIDDEN)),
        })
    }

    pub(super) fn enforce_method(
        &self,
        method: DavMethod,
        resource: DavResourceName,
    ) -> crate::Result<()> {
        match method.permission(resource) {
            Some(permission) => self.enforce_permission(permission),
            None => Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED)),
        }
    }
}
