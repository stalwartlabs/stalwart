/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::auth::AccessToken;
use jmap_proto::request::{
    INVALID_ACCOUNT_ID,
    method::{MethodFunction, MethodName, MethodObject},
};
use registry::schema::prelude::ObjectType;
use scheduling::registry::{
    RegistryMethod, admits_calendar_delegate, defers_to_object_access, may_manage_bookings,
};
use trc::JmapEvent;
use types::{collection::Collection, id::Id};

#[derive(Clone, Copy)]
pub(crate) enum AccountAccess {
    Unchecked,
    Stated,
    Own,
    Member,
    Shared(Collection),
    Registry(ObjectType, RegistryMethod),
}

impl From<MethodName> for AccountAccess {
    fn from(name: MethodName) -> Self {
        match name.obj {
            MethodObject::Email | MethodObject::Thread | MethodObject::SearchSnippet => {
                AccountAccess::Shared(Collection::Email)
            }
            MethodObject::Mailbox => AccountAccess::Shared(Collection::Mailbox),
            MethodObject::AddressBook => AccountAccess::Shared(Collection::AddressBook),
            MethodObject::ContactCard => AccountAccess::Shared(Collection::ContactCard),
            MethodObject::FileNode => AccountAccess::Shared(Collection::FileNode),
            MethodObject::Calendar => AccountAccess::Shared(Collection::Calendar),
            MethodObject::CalendarEvent
            | MethodObject::CalendarEventNotification
            | MethodObject::ParticipantIdentity => AccountAccess::Shared(Collection::CalendarEvent),
            MethodObject::Identity
            | MethodObject::EmailSubmission
            | MethodObject::SieveScript
            | MethodObject::VacationResponse
            | MethodObject::Quota
            | MethodObject::Blob
            | MethodObject::ShareNotification => AccountAccess::Member,
            MethodObject::Mdn => match name.fnc {
                MethodFunction::Parse => AccountAccess::Shared(Collection::Email),
                _ => AccountAccess::Member,
            },
            MethodObject::Principal => match name.fnc {
                MethodFunction::Get | MethodFunction::Query | MethodFunction::QueryChanges => {
                    AccountAccess::Unchecked
                }
                _ => AccountAccess::Stated,
            },
            MethodObject::Core | MethodObject::PushSubscription => AccountAccess::Own,
            MethodObject::Registry(object_type) => match name.fnc {
                MethodFunction::Get => AccountAccess::Registry(object_type, RegistryMethod::Get),
                MethodFunction::Query => {
                    AccountAccess::Registry(object_type, RegistryMethod::Query)
                }
                _ => AccountAccess::Registry(object_type, RegistryMethod::Set),
            },
        }
    }
}

impl AccountAccess {
    pub fn resolve(self, access_token: &AccessToken, account_id: &mut Id) -> trc::Result<()> {
        if matches!(self, AccountAccess::Unchecked) {
            return Ok(());
        }
        self.resolve_id(access_token, account_id, JmapEvent::AccountNotFound)?;
        self.assert_admits(access_token, *account_id)
    }

    pub fn resolve_source(
        self,
        access_token: &AccessToken,
        account_id: &mut Id,
    ) -> trc::Result<()> {
        self.resolve_id(access_token, account_id, JmapEvent::FromAccountNotFound)?;

        let source_id = account_id.document_id();
        match self {
            AccountAccess::Shared(collection) if access_token.has_access(source_id, collection) => {
                Ok(())
            }
            _ if !access_token.has_account_access(source_id) => {
                Err(JmapEvent::FromAccountNotFound.into_err())
            }
            AccountAccess::Shared(_) => Err(JmapEvent::FromAccountNotSupportedByMethod.into_err()),
            _ => Ok(()),
        }
    }

    pub fn assert_admits(self, access_token: &AccessToken, account_id: Id) -> trc::Result<()> {
        let account_id = account_id.document_id();
        let is_admitted = match self {
            AccountAccess::Unchecked | AccountAccess::Stated | AccountAccess::Own => true,
            AccountAccess::Member => access_token.is_member(account_id),
            AccountAccess::Shared(collection) => access_token.has_access(account_id, collection),
            AccountAccess::Registry(object_type, method) => {
                access_token.is_member(account_id)
                    || defers_to_object_access(object_type, method)
                    || (admits_calendar_delegate(object_type, method)
                        && may_manage_bookings(access_token, account_id))
            }
        };
        if is_admitted {
            Ok(())
        } else if access_token.has_account_access(account_id) {
            Err(JmapEvent::AccountNotSupportedByMethod.into_err())
        } else {
            Err(JmapEvent::AccountNotFound.into_err())
        }
    }

    fn resolve_id(
        self,
        access_token: &AccessToken,
        account_id: &mut Id,
        not_found: JmapEvent,
    ) -> trc::Result<()> {
        if account_id.id() < INVALID_ACCOUNT_ID {
            Ok(())
        } else if matches!(self, AccountAccess::Own | AccountAccess::Registry(..)) {
            *account_id = Id::from(access_token.account_id());
            Ok(())
        } else if account_id.id() == INVALID_ACCOUNT_ID {
            Err(not_found.into_err())
        } else {
            Err(JmapEvent::InvalidArguments
                .into_err()
                .details("The \"accountId\" property is required."))
        }
    }
}
