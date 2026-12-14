/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::auth::AccessToken;
use jmap_proto::{
    method::set::SetRequest,
    object::JmapObject,
    request::{
        CopyRequestMethod, GetRequestMethod, ParseRequestMethod, QueryChangesRequestMethod,
        QueryRequestMethod, RequestMethod, SetRequestMethod, method::MethodObject,
        reference::MaybeResultReference,
    },
};
use registry::schema::{
    enums::Permission,
    prelude::{OBJ_NO_CREATE, OBJ_NO_DESTROY, OBJ_NO_UPDATE, ObjectType},
};
use scheduling::registry::{
    RegistryMethod, admits_calendar_delegate, defers_to_object_access, may_manage_bookings,
};
use types::{collection::Collection, id::Id};

pub trait JmapAuthorization {
    fn assert_is_member(&self, account_id: Id) -> trc::Result<&Self>;
    fn assert_registry_access(
        &self,
        account_id: Id,
        object_type: ObjectType,
        method: RegistryMethod,
    ) -> trc::Result<&Self>;
    fn assert_has_jmap_permission(
        &self,
        request: &RequestMethod,
        object: MethodObject,
    ) -> trc::Result<()>;
    fn assert_has_access(&self, to_account_id: Id, to_collection: Collection)
    -> trc::Result<&Self>;
    fn assert_has_source_access(
        &self,
        from_account_id: Id,
        from_collection: Collection,
    ) -> trc::Result<&Self>;
}

impl JmapAuthorization for AccessToken {
    fn assert_is_member(&self, account_id: Id) -> trc::Result<&Self> {
        let document_id = account_id.document_id();
        if self.is_member(document_id) {
            Ok(self)
        } else {
            Err(account_error(self, document_id))
        }
    }

    fn assert_registry_access(
        &self,
        account_id: Id,
        object_type: ObjectType,
        method: RegistryMethod,
    ) -> trc::Result<&Self> {
        let document_id = account_id.document_id();
        if self.is_member(document_id)
            || defers_to_object_access(object_type, method)
            || (admits_calendar_delegate(object_type, method)
                && may_manage_bookings(self, document_id))
        {
            Ok(self)
        } else {
            Err(account_error(self, document_id))
        }
    }

    fn assert_has_access(
        &self,
        to_account_id: Id,
        to_collection: Collection,
    ) -> trc::Result<&Self> {
        let document_id = to_account_id.document_id();
        if self.has_access(document_id, to_collection) {
            Ok(self)
        } else {
            Err(account_error(self, document_id))
        }
    }

    fn assert_has_source_access(
        &self,
        from_account_id: Id,
        from_collection: Collection,
    ) -> trc::Result<&Self> {
        let document_id = from_account_id.document_id();
        if self.has_access(document_id, from_collection) {
            Ok(self)
        } else {
            Err(source_account_error(self, document_id))
        }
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
                GetRequestMethod::Registry(_) => {
                    let MethodObject::Registry(object_type) = object else {
                        unreachable!()
                    };
                    object_type.get_permission()
                }
            },
            RequestMethod::Set(m) => {
                return match &m {
                    SetRequestMethod::Email(s) => validate_set(
                        s,
                        self,
                        Permission::JmapEmailCreate,
                        Permission::JmapEmailUpdate,
                        Permission::JmapEmailDestroy,
                    ),
                    SetRequestMethod::Mailbox(s) => validate_set(
                        s,
                        self,
                        Permission::JmapMailboxCreate,
                        Permission::JmapMailboxUpdate,
                        Permission::JmapMailboxDestroy,
                    ),
                    SetRequestMethod::Identity(s) => validate_set(
                        s,
                        self,
                        Permission::JmapIdentityCreate,
                        Permission::JmapIdentityUpdate,
                        Permission::JmapIdentityDestroy,
                    ),
                    SetRequestMethod::EmailSubmission(s) => check_set(
                        s,
                        self.has_permissions(&[
                            Permission::JmapEmailSubmissionCreate,
                            Permission::EmailSend,
                        ]),
                        self.has_permission(Permission::JmapEmailSubmissionUpdate),
                        self.has_permission(Permission::JmapEmailSubmissionDestroy),
                    ),
                    SetRequestMethod::PushSubscription(s) => validate_set(
                        s,
                        self,
                        Permission::JmapPushSubscriptionCreate,
                        Permission::JmapPushSubscriptionUpdate,
                        Permission::JmapPushSubscriptionDestroy,
                    ),
                    SetRequestMethod::Sieve(s) => validate_set(
                        s,
                        self,
                        Permission::JmapSieveScriptCreate,
                        Permission::JmapSieveScriptUpdate,
                        Permission::JmapSieveScriptDestroy,
                    ),
                    SetRequestMethod::VacationResponse(s) => validate_set(
                        s,
                        self,
                        Permission::JmapVacationResponseCreate,
                        Permission::JmapVacationResponseUpdate,
                        Permission::JmapVacationResponseDestroy,
                    ),
                    SetRequestMethod::AddressBook(s) => validate_set(
                        s,
                        self,
                        Permission::JmapAddressBookCreate,
                        Permission::JmapAddressBookUpdate,
                        Permission::JmapAddressBookDestroy,
                    ),
                    SetRequestMethod::ContactCard(s) => validate_set(
                        s,
                        self,
                        Permission::JmapContactCardCreate,
                        Permission::JmapContactCardUpdate,
                        Permission::JmapContactCardDestroy,
                    ),
                    SetRequestMethod::FileNode(s) => validate_set(
                        s,
                        self,
                        Permission::JmapFileNodeCreate,
                        Permission::JmapFileNodeUpdate,
                        Permission::JmapFileNodeDestroy,
                    ),
                    SetRequestMethod::ShareNotification(s) => validate_set(
                        s,
                        self,
                        Permission::JmapShareNotificationCreate,
                        Permission::JmapShareNotificationUpdate,
                        Permission::JmapShareNotificationDestroy,
                    ),
                    SetRequestMethod::Calendar(s) => validate_set(
                        s,
                        self,
                        Permission::JmapCalendarCreate,
                        Permission::JmapCalendarUpdate,
                        Permission::JmapCalendarDestroy,
                    ),
                    SetRequestMethod::CalendarEvent(s) => validate_set(
                        s,
                        self,
                        Permission::JmapCalendarEventCreate,
                        Permission::JmapCalendarEventUpdate,
                        Permission::JmapCalendarEventDestroy,
                    ),
                    SetRequestMethod::CalendarEventNotification(s) => validate_set(
                        s,
                        self,
                        Permission::JmapCalendarEventNotificationCreate,
                        Permission::JmapCalendarEventNotificationUpdate,
                        Permission::JmapCalendarEventNotificationDestroy,
                    ),
                    SetRequestMethod::ParticipantIdentity(s) => validate_set(
                        s,
                        self,
                        Permission::JmapParticipantIdentityCreate,
                        Permission::JmapParticipantIdentityUpdate,
                        Permission::JmapParticipantIdentityDestroy,
                    ),
                    SetRequestMethod::Registry(s) => {
                        let MethodObject::Registry(object_type) = object else {
                            unreachable!()
                        };
                        validate_registry_set(s, self, object_type)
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
                QueryRequestMethod::Registry(_) => {
                    let MethodObject::Registry(object_type) = object else {
                        unreachable!()
                    };
                    object_type.query_permission()
                }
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

fn account_error(access_token: &AccessToken, account_id: u32) -> trc::Error {
    if access_token.has_account_access(account_id) {
        trc::JmapEvent::AccountNotSupportedByMethod.into_err()
    } else {
        trc::JmapEvent::AccountNotFound.into_err()
    }
}

fn source_account_error(access_token: &AccessToken, account_id: u32) -> trc::Error {
    if access_token.has_account_access(account_id) {
        trc::JmapEvent::FromAccountNotSupportedByMethod.into_err()
    } else {
        trc::JmapEvent::FromAccountNotFound.into_err()
    }
}

fn validate_set<T: JmapObject>(
    set: &SetRequest<'_, T>,
    access_token: &AccessToken,
    create_permission: Permission,
    update_permission: Permission,
    destroy_permission: Permission,
) -> trc::Result<()> {
    check_set(
        set,
        access_token.has_permission(create_permission),
        access_token.has_permission(update_permission),
        access_token.has_permission(destroy_permission),
    )
}

fn validate_registry_set<T: JmapObject>(
    set: &SetRequest<'_, T>,
    access_token: &AccessToken,
    object_type: ObjectType,
) -> trc::Result<()> {
    let flags = object_type.flags();
    let can_create =
        flags & OBJ_NO_CREATE == 0 && access_token.has_permission(object_type.create_permission());
    let can_update =
        flags & OBJ_NO_UPDATE == 0 && access_token.has_permission(object_type.update_permission());
    let can_destroy = flags & OBJ_NO_DESTROY == 0
        && access_token.has_permission(object_type.destroy_permission());

    check_set(set, can_create, can_update, can_destroy)
}

fn check_set<T: JmapObject>(
    set: &SetRequest<'_, T>,
    can_create: bool,
    can_update: bool,
    can_destroy: bool,
) -> trc::Result<()> {
    if can_create && can_update && can_destroy {
        Ok(())
    } else if !can_create && !can_update && !can_destroy {
        Err(trc::JmapEvent::Forbidden
            .into_err()
            .details("You are not authorized to create, update or destroy objects of this type"))
    } else if !can_create && set.create.as_ref().is_some_and(|objs| !objs.is_empty()) {
        Err(trc::JmapEvent::Forbidden
            .into_err()
            .details("You are not authorized to create objects of this type"))
    } else if !can_update && set.update.as_ref().is_some_and(|objs| !objs.is_empty()) {
        Err(trc::JmapEvent::Forbidden
            .into_err()
            .details("You are not authorized to update objects of this type"))
    } else if !can_destroy
        && set.destroy.as_ref().is_some_and(|objs| match objs {
            MaybeResultReference::Value(v) => !v.is_empty(),
            MaybeResultReference::Reference(_) => true,
        })
    {
        Err(trc::JmapEvent::Forbidden
            .into_err()
            .details("You are not authorized to destroy objects of this type"))
    } else {
        Ok(())
    }
}
