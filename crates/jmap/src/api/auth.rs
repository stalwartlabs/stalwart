/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::api::access::AccountAccess;
use common::auth::AccessToken;
use jmap_proto::{
    method::set::SetOperations,
    request::{
        CopyRequestMethod, GetRequestMethod, ParseRequestMethod, QueryChangesRequestMethod,
        QueryRequestMethod, RequestMethod, SetRequestMethod,
        method::{MethodName, MethodObject},
    },
};
use registry::schema::{
    enums::Permission,
    prelude::{OBJ_NO_CREATE, OBJ_NO_DESTROY, OBJ_NO_UPDATE, ObjectType},
};
use types::id::Id;

pub trait JmapAuthorization {
    fn assert_is_member(&self, account_id: Id) -> trc::Result<&Self>;
    fn assert_has_jmap_permission(
        &self,
        request: &RequestMethod,
        object: MethodObject,
    ) -> trc::Result<()>;
    fn resolve_accounts(&self, request: &mut RequestMethod, name: MethodName) -> trc::Result<()>;
}

impl JmapAuthorization for AccessToken {
    fn assert_is_member(&self, account_id: Id) -> trc::Result<&Self> {
        AccountAccess::Member
            .assert_admits(self, account_id)
            .map(|_| self)
    }

    fn resolve_accounts(&self, request: &mut RequestMethod, name: MethodName) -> trc::Result<()> {
        let access = AccountAccess::from(name);
        if let Some(account_id) = request.account_id_mut() {
            access.resolve(self, account_id)?;
        }
        if let RequestMethod::Copy(request) = request {
            access.resolve_source(self, request.from_account_id_mut())?;
        }
        Ok(())
    }

    fn assert_has_jmap_permission(
        &self,
        request: &RequestMethod,
        object: MethodObject,
    ) -> trc::Result<()> {
        let permission = match request {
            RequestMethod::Get(m) => match &m {
                GetRequestMethod::Email(_) => Permission::JmapEmailGet,
                GetRequestMethod::Mailbox(_) => Permission::JmapMailboxGet,
                GetRequestMethod::Thread(_) => Permission::JmapThreadGet,
                GetRequestMethod::Identity(_) => Permission::JmapIdentityGet,
                GetRequestMethod::EmailSubmission(_) => Permission::JmapEmailSubmissionGet,
                GetRequestMethod::PushSubscription(_) => Permission::JmapPushSubscriptionGet,
                GetRequestMethod::Sieve(_) => Permission::JmapSieveScriptGet,
                GetRequestMethod::VacationResponse(_) => Permission::JmapVacationResponseGet,
                GetRequestMethod::Principal(_) => Permission::JmapPrincipalGet,
                GetRequestMethod::Quota(_) => Permission::JmapQuotaGet,
                GetRequestMethod::Blob(_) => Permission::JmapBlobGet,
                GetRequestMethod::AddressBook(_) => Permission::JmapAddressBookGet,
                GetRequestMethod::ContactCard(_) => Permission::JmapContactCardGet,
                GetRequestMethod::FileNode(_) => Permission::JmapFileNodeGet,
                GetRequestMethod::PrincipalAvailability(_) => {
                    Permission::JmapPrincipalGetAvailability
                }
                GetRequestMethod::Calendar(_) => Permission::JmapCalendarGet,
                GetRequestMethod::CalendarEvent(_) => Permission::JmapCalendarEventGet,
                GetRequestMethod::CalendarEventNotification(_) => {
                    Permission::JmapCalendarEventNotificationGet
                }
                GetRequestMethod::ParticipantIdentity(_) => Permission::JmapParticipantIdentityGet,
                GetRequestMethod::ShareNotification(_) => Permission::JmapShareNotificationGet,
                GetRequestMethod::Registry(_) => object.registry_object()?.get_permission(),
            },
            RequestMethod::Set(m) => {
                return match &m {
                    SetRequestMethod::Email(s) => SetRights::new(
                        self,
                        Permission::JmapEmailCreate,
                        Permission::JmapEmailUpdate,
                        Permission::JmapEmailDestroy,
                    )
                    .authorize(s.operations()),
                    SetRequestMethod::Mailbox(s) => SetRights::new(
                        self,
                        Permission::JmapMailboxCreate,
                        Permission::JmapMailboxUpdate,
                        Permission::JmapMailboxDestroy,
                    )
                    .authorize(s.operations()),
                    SetRequestMethod::Identity(s) => SetRights::new(
                        self,
                        Permission::JmapIdentityCreate,
                        Permission::JmapIdentityUpdate,
                        Permission::JmapIdentityDestroy,
                    )
                    .authorize(s.operations()),
                    SetRequestMethod::EmailSubmission(s) => SetRights {
                        create: self.has_permissions(&[
                            Permission::JmapEmailSubmissionCreate,
                            Permission::EmailSend,
                        ]),
                        update: self.has_permission(Permission::JmapEmailSubmissionUpdate),
                        destroy: self.has_permission(Permission::JmapEmailSubmissionDestroy),
                    }
                    .authorize(s.operations()),
                    SetRequestMethod::PushSubscription(s) => SetRights::new(
                        self,
                        Permission::JmapPushSubscriptionCreate,
                        Permission::JmapPushSubscriptionUpdate,
                        Permission::JmapPushSubscriptionDestroy,
                    )
                    .authorize(s.operations()),
                    SetRequestMethod::Sieve(s) => SetRights::new(
                        self,
                        Permission::JmapSieveScriptCreate,
                        Permission::JmapSieveScriptUpdate,
                        Permission::JmapSieveScriptDestroy,
                    )
                    .authorize(s.operations()),
                    SetRequestMethod::VacationResponse(s) => SetRights::new(
                        self,
                        Permission::JmapVacationResponseCreate,
                        Permission::JmapVacationResponseUpdate,
                        Permission::JmapVacationResponseDestroy,
                    )
                    .authorize(s.operations()),
                    SetRequestMethod::AddressBook(s) => SetRights::new(
                        self,
                        Permission::JmapAddressBookCreate,
                        Permission::JmapAddressBookUpdate,
                        Permission::JmapAddressBookDestroy,
                    )
                    .authorize(s.operations()),
                    SetRequestMethod::ContactCard(s) => SetRights::new(
                        self,
                        Permission::JmapContactCardCreate,
                        Permission::JmapContactCardUpdate,
                        Permission::JmapContactCardDestroy,
                    )
                    .authorize(s.operations()),
                    SetRequestMethod::FileNode(s) => SetRights::new(
                        self,
                        Permission::JmapFileNodeCreate,
                        Permission::JmapFileNodeUpdate,
                        Permission::JmapFileNodeDestroy,
                    )
                    .authorize(s.operations()),
                    SetRequestMethod::ShareNotification(s) => SetRights::new(
                        self,
                        Permission::JmapShareNotificationCreate,
                        Permission::JmapShareNotificationUpdate,
                        Permission::JmapShareNotificationDestroy,
                    )
                    .authorize(s.operations()),
                    SetRequestMethod::Calendar(s) => SetRights::new(
                        self,
                        Permission::JmapCalendarCreate,
                        Permission::JmapCalendarUpdate,
                        Permission::JmapCalendarDestroy,
                    )
                    .authorize(s.operations()),
                    SetRequestMethod::CalendarEvent(s) => SetRights::new(
                        self,
                        Permission::JmapCalendarEventCreate,
                        Permission::JmapCalendarEventUpdate,
                        Permission::JmapCalendarEventDestroy,
                    )
                    .authorize(s.operations()),
                    SetRequestMethod::CalendarEventNotification(s) => SetRights::new(
                        self,
                        Permission::JmapCalendarEventNotificationCreate,
                        Permission::JmapCalendarEventNotificationUpdate,
                        Permission::JmapCalendarEventNotificationDestroy,
                    )
                    .authorize(s.operations()),
                    SetRequestMethod::ParticipantIdentity(s) => SetRights::new(
                        self,
                        Permission::JmapParticipantIdentityCreate,
                        Permission::JmapParticipantIdentityUpdate,
                        Permission::JmapParticipantIdentityDestroy,
                    )
                    .authorize(s.operations()),
                    SetRequestMethod::Registry(s) => {
                        SetRights::for_registry(self, object.registry_object()?)
                            .authorize(s.operations())
                    }
                };
            }
            RequestMethod::Changes(_) => match object {
                MethodObject::Email => Permission::JmapEmailChanges,
                MethodObject::Mailbox => Permission::JmapMailboxChanges,
                MethodObject::Thread => Permission::JmapThreadChanges,
                MethodObject::Identity => Permission::JmapIdentityChanges,
                MethodObject::EmailSubmission => Permission::JmapEmailSubmissionChanges,
                MethodObject::Quota => Permission::JmapQuotaChanges,
                MethodObject::ContactCard => Permission::JmapContactCardChanges,
                MethodObject::FileNode => Permission::JmapFileNodeChanges,
                MethodObject::Calendar => Permission::JmapCalendarChanges,
                MethodObject::CalendarEvent => Permission::JmapCalendarEventChanges,
                MethodObject::CalendarEventNotification => {
                    Permission::JmapCalendarEventNotificationChanges
                }
                MethodObject::ParticipantIdentity => Permission::JmapParticipantIdentityChanges,
                MethodObject::ShareNotification => Permission::JmapShareNotificationChanges,
                MethodObject::Principal => Permission::JmapPrincipalChanges,
                MethodObject::AddressBook => Permission::JmapAddressBookChanges,
                MethodObject::Core
                | MethodObject::Blob
                | MethodObject::PushSubscription
                | MethodObject::SearchSnippet
                | MethodObject::VacationResponse
                | MethodObject::SieveScript
                | MethodObject::Mdn
                | MethodObject::Registry(_) => Permission::JmapEmailChanges,
            },
            RequestMethod::Copy(m) => match &m {
                CopyRequestMethod::Email(_) => Permission::JmapEmailCopy,
                CopyRequestMethod::Blob(_) => Permission::JmapBlobCopy,
                CopyRequestMethod::ContactCard(_) => Permission::JmapContactCardCopy,
                CopyRequestMethod::CalendarEvent(_) => Permission::JmapCalendarEventCopy,
                CopyRequestMethod::FileNode(_) => Permission::JmapFileNodeCopy,
            },
            RequestMethod::ImportEmail(_) => Permission::JmapEmailImport,
            RequestMethod::MdnSend(_) => Permission::JmapEmailSubmissionCreate,
            RequestMethod::MdnParse(_) => Permission::JmapEmailParse,
            RequestMethod::Parse(m) => match &m {
                ParseRequestMethod::Email(_) => Permission::JmapEmailParse,
                ParseRequestMethod::ContactCard(_) => Permission::JmapContactCardParse,
                ParseRequestMethod::CalendarEvent(_) => Permission::JmapCalendarEventParse,
            },
            RequestMethod::QueryChanges(m) => match m {
                QueryChangesRequestMethod::Email(_) => Permission::JmapEmailQueryChanges,
                QueryChangesRequestMethod::Mailbox(_) => Permission::JmapMailboxQueryChanges,
                QueryChangesRequestMethod::EmailSubmission(_) => {
                    Permission::JmapEmailSubmissionQueryChanges
                }
                QueryChangesRequestMethod::Principal(_) => Permission::JmapPrincipalQueryChanges,
                QueryChangesRequestMethod::Quota(_) => Permission::JmapQuotaQueryChanges,
                QueryChangesRequestMethod::ContactCard(_) => {
                    Permission::JmapContactCardQueryChanges
                }
                QueryChangesRequestMethod::FileNode(_) => Permission::JmapFileNodeQueryChanges,
                QueryChangesRequestMethod::CalendarEvent(_) => {
                    Permission::JmapCalendarEventQueryChanges
                }
                QueryChangesRequestMethod::CalendarEventNotification(_) => {
                    Permission::JmapCalendarEventNotificationQueryChanges
                }
                QueryChangesRequestMethod::ShareNotification(_) => {
                    Permission::JmapShareNotificationQueryChanges
                }
            },
            RequestMethod::Query(m) => match m {
                QueryRequestMethod::Email(_) => Permission::JmapEmailQuery,
                QueryRequestMethod::Mailbox(_) => Permission::JmapMailboxQuery,
                QueryRequestMethod::EmailSubmission(_) => Permission::JmapEmailSubmissionQuery,
                QueryRequestMethod::Sieve(_) => Permission::JmapSieveScriptQuery,
                QueryRequestMethod::Principal(_) => Permission::JmapPrincipalQuery,
                QueryRequestMethod::Quota(_) => Permission::JmapQuotaQuery,
                QueryRequestMethod::AddressBook(_) => Permission::JmapAddressBookGet,
                QueryRequestMethod::ContactCard(_) => Permission::JmapContactCardQuery,
                QueryRequestMethod::FileNode(_) => Permission::JmapFileNodeQuery,
                QueryRequestMethod::Calendar(_) => Permission::JmapCalendarGet,
                QueryRequestMethod::CalendarEvent(_) => Permission::JmapCalendarEventQuery,
                QueryRequestMethod::CalendarEventNotification(_) => {
                    Permission::JmapCalendarEventNotificationQuery
                }
                QueryRequestMethod::ShareNotification(_) => Permission::JmapShareNotificationQuery,
                QueryRequestMethod::Registry(_) => object.registry_object()?.query_permission(),
            },
            RequestMethod::SearchSnippet(_) => Permission::JmapSearchSnippetGet,
            RequestMethod::ValidateScript(_) => Permission::JmapSieveScriptValidate,
            RequestMethod::PasskeyRegistrationOptions(_) => Permission::SysPasskeyCreate,
            RequestMethod::LookupBlob(_) => Permission::JmapBlobLookup,
            RequestMethod::UploadBlob(_) => Permission::JmapBlobUpload,
            RequestMethod::Echo(_) => Permission::JmapCoreEcho,
            RequestMethod::Error(_) => return Ok(()),
        };

        if self.has_permission(permission) {
            Ok(())
        } else {
            Err(trc::JmapEvent::Forbidden
                .into_err()
                .details("You are not authorized to perform this action"))
        }
    }
}

struct SetRights {
    create: bool,
    update: bool,
    destroy: bool,
}

impl SetRights {
    fn new(
        access_token: &AccessToken,
        create: Permission,
        update: Permission,
        destroy: Permission,
    ) -> Self {
        Self {
            create: access_token.has_permission(create),
            update: access_token.has_permission(update),
            destroy: access_token.has_permission(destroy),
        }
    }

    fn for_registry(access_token: &AccessToken, object_type: ObjectType) -> Self {
        let flags = object_type.flags();
        Self {
            create: flags & OBJ_NO_CREATE == 0
                && access_token.has_permission(object_type.create_permission()),
            update: flags & OBJ_NO_UPDATE == 0
                && access_token.has_permission(object_type.update_permission()),
            destroy: flags & OBJ_NO_DESTROY == 0
                && access_token.has_permission(object_type.destroy_permission()),
        }
    }

    fn authorize(self, requested: SetOperations) -> trc::Result<()> {
        let refused = if !self.create && !self.update && !self.destroy {
            "You are not authorized to create, update or destroy objects of this type"
        } else if !self.create && requested.create {
            "You are not authorized to create objects of this type"
        } else if !self.update && requested.update {
            "You are not authorized to update objects of this type"
        } else if !self.destroy && requested.destroy {
            "You are not authorized to destroy objects of this type"
        } else {
            return Ok(());
        };

        Err(trc::JmapEvent::Forbidden.into_err().details(refused))
    }
}
