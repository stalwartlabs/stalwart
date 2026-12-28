/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub mod capability;
pub mod deserialize;
mod macros;
pub mod memory;
pub mod method;
pub mod parser;
pub mod reference;
pub mod websocket;

use self::method::{MethodFunction, MethodName, MethodObject};
use crate::{
    method::{
        availability::GetAvailabilityRequest,
        changes::ChangesRequest,
        copy::{CopyBlobRequest, CopyRequest},
        get::GetRequest,
        import::ImportEmailRequest,
        lookup::BlobLookupRequest,
        mdn::{MdnParseRequest, MdnSendRequest},
        parse::ParseRequest,
        passkey::PasskeyRegistrationOptionsRequest,
        query::QueryRequest,
        query_changes::QueryChangesRequest,
        search_snippet::GetSearchSnippetRequest,
        set::SetRequest,
        upload::BlobUploadRequest,
        validate::ValidateSieveScriptRequest,
    },
    object::{
        AnyId,
        addressbook::AddressBook,
        blob::Blob,
        calendar::Calendar,
        calendar_event::CalendarEvent,
        calendar_event_notification::CalendarEventNotification,
        contact::ContactCard,
        email::{Email, EmailProperty, EmailValue},
        email_submission::EmailSubmission,
        file_node::FileNode,
        identity::Identity,
        mailbox::Mailbox,
        participant_identity::ParticipantIdentity,
        principal::Principal,
        push_subscription::PushSubscription,
        quota::Quota,
        registry::Registry,
        share_notification::ShareNotification,
        sieve::Sieve,
        thread::Thread,
        vacation_response::VacationResponse,
    },
    references::resolve::ResolveReference,
    request::{
        capability::CapabilityIds,
        macros::request_methods,
        reference::{MaybeIdReference, MaybeResultReference},
    },
    response::Response,
};
use ahash::AHashMap;
use compact_str::CompactString;
use jmap_tools::{Null, Value};
use serde::{Deserialize, Deserializer};
use std::{fmt::Debug, str::FromStr};
use types::id::Id;
use utils::{map::vec_map::VecMap, text::CowStr};

pub const INVALID_ACCOUNT_ID: u64 = u64::MAX - 1;

pub fn deserialize_account_id<'de, A>(map: &mut A) -> Result<Id, A::Error>
where
    A: serde::de::MapAccess<'de>,
{
    Ok(map
        .next_value::<MaybeInvalid<Id>>()?
        .try_unwrap()
        .unwrap_or_else(|| Id::from(INVALID_ACCOUNT_ID)))
}

#[derive(Debug)]
pub struct Request<'x> {
    pub using: CapabilityIds,
    pub method_calls: Vec<Call<RequestMethod<'x>>>,
    pub created_ids: Option<AHashMap<String, AnyId>>,
    pub(crate) unknown_capability: Option<CompactString>,
}

#[derive(Debug)]
pub struct Call<T> {
    pub id: String,
    pub name: MethodName,
    pub method: T,
}

impl<'x> Call<RequestMethod<'x>> {
    pub fn implicit_set(object: MethodObject, method: SetRequestMethod<'x>) -> Self {
        Call {
            id: String::new(),
            name: MethodName::new(object, MethodFunction::Set),
            method: RequestMethod::Set(method),
        }
    }

    pub fn implicit_email_set(
        account_id: Id,
        update: VecMap<MaybeInvalid<Id>, Value<'x, EmailProperty, EmailValue>>,
        destroy: Vec<MaybeInvalid<Id>>,
    ) -> Option<Self> {
        (!update.is_empty() || !destroy.is_empty()).then(|| {
            Call::implicit_set(
                MethodObject::Email,
                SetRequestMethod::Email(Box::new(SetRequest {
                    account_id,
                    update: Some(update).filter(|update| !update.is_empty()),
                    destroy: Some(destroy)
                        .filter(|destroy| !destroy.is_empty())
                        .map(MaybeResultReference::Value),
                    ..Default::default()
                })),
            )
        })
    }
}

#[derive(Debug)]
pub enum RequestMethod<'x> {
    Get(GetRequestMethod),
    Set(SetRequestMethod<'x>),
    Changes(Box<ChangesRequest>),
    Copy(CopyRequestMethod<'x>),
    ImportEmail(Box<ImportEmailRequest>),
    Parse(ParseRequestMethod),
    MdnSend(Box<MdnSendRequest<'x>>),
    MdnParse(Box<MdnParseRequest>),
    Query(QueryRequestMethod),
    QueryChanges(QueryChangesRequestMethod),
    SearchSnippet(Box<GetSearchSnippetRequest>),
    ValidateScript(Box<ValidateSieveScriptRequest>),
    PasskeyRegistrationOptions(Box<PasskeyRegistrationOptionsRequest>),
    LookupBlob(Box<BlobLookupRequest>),
    UploadBlob(Box<BlobUploadRequest>),
    Echo(Value<'x, Null, Null>),
    Error(trc::Error),
}

request_methods! {
    enum GetRequestMethod in Get {
        Email(GetRequest<Email>) = Email,
        Mailbox(GetRequest<Mailbox>) = Mailbox,
        Thread(GetRequest<Thread>) = Thread,
        Identity(GetRequest<Identity>) = Identity,
        EmailSubmission(GetRequest<EmailSubmission>) = EmailSubmission,
        PushSubscription(GetRequest<PushSubscription>) = PushSubscription,
        Sieve(GetRequest<Sieve>) = SieveScript,
        VacationResponse(GetRequest<VacationResponse>) = VacationResponse,
        Principal(GetRequest<Principal>) = Principal,
        PrincipalAvailability(GetAvailabilityRequest),
        Quota(GetRequest<Quota>) = Quota,
        Blob(GetRequest<Blob>) = Blob,
        AddressBook(GetRequest<AddressBook>) = AddressBook,
        ContactCard(GetRequest<ContactCard>) = ContactCard,
        FileNode(GetRequest<FileNode>) = FileNode,
        Calendar(GetRequest<Calendar>) = Calendar,
        CalendarEvent(GetRequest<CalendarEvent>) = CalendarEvent,
        CalendarEventNotification(GetRequest<CalendarEventNotification>) = CalendarEventNotification,
        ParticipantIdentity(GetRequest<ParticipantIdentity>) = ParticipantIdentity,
        ShareNotification(GetRequest<ShareNotification>) = ShareNotification,
        Registry(GetRequest<Registry>) = Registry(_),
    }
}

request_methods! {
    enum SetRequestMethod<'x> in Set {
        Email(SetRequest<'x, Email>) = Email,
        Mailbox(SetRequest<'x, Mailbox>) = Mailbox,
        Identity(SetRequest<'x, Identity>) = Identity,
        EmailSubmission(SetRequest<'x, EmailSubmission>) = EmailSubmission,
        PushSubscription(SetRequest<'x, PushSubscription>) = PushSubscription,
        Sieve(SetRequest<'x, Sieve>) = SieveScript,
        VacationResponse(SetRequest<'x, VacationResponse>) = VacationResponse,
        AddressBook(SetRequest<'x, AddressBook>) = AddressBook,
        ContactCard(SetRequest<'x, ContactCard>) = ContactCard,
        FileNode(SetRequest<'x, FileNode>) = FileNode,
        ShareNotification(SetRequest<'x, ShareNotification>) = ShareNotification,
        Calendar(SetRequest<'x, Calendar>) = Calendar,
        CalendarEvent(SetRequest<'x, CalendarEvent>) = CalendarEvent,
        CalendarEventNotification(SetRequest<'x, CalendarEventNotification>) = CalendarEventNotification,
        ParticipantIdentity(SetRequest<'x, ParticipantIdentity>) = ParticipantIdentity,
        Registry(SetRequest<'x, Registry>) = Registry(_),
    }
}

request_methods! {
    enum CopyRequestMethod<'x> in Copy {
        Email(CopyRequest<'x, Email>) = Email,
        ContactCard(CopyRequest<'x, ContactCard>) = ContactCard,
        CalendarEvent(CopyRequest<'x, CalendarEvent>) = CalendarEvent,
        FileNode(CopyRequest<'x, FileNode>) = FileNode,
        Blob(CopyBlobRequest) = Blob,
    }
}

request_methods! {
    enum QueryRequestMethod in Query {
        Email(QueryRequest<Email>) = Email,
        Mailbox(QueryRequest<Mailbox>) = Mailbox,
        EmailSubmission(QueryRequest<EmailSubmission>) = EmailSubmission,
        Sieve(QueryRequest<Sieve>) = SieveScript,
        Principal(QueryRequest<Principal>) = Principal,
        Quota(QueryRequest<Quota>) = Quota,
        AddressBook(QueryRequest<AddressBook>) = AddressBook,
        ContactCard(QueryRequest<ContactCard>) = ContactCard,
        FileNode(QueryRequest<FileNode>) = FileNode,
        Calendar(QueryRequest<Calendar>) = Calendar,
        CalendarEvent(QueryRequest<CalendarEvent>) = CalendarEvent,
        CalendarEventNotification(QueryRequest<CalendarEventNotification>) = CalendarEventNotification,
        ShareNotification(QueryRequest<ShareNotification>) = ShareNotification,
        Registry(QueryRequest<Registry>) = Registry(_),
    }
}

request_methods! {
    enum QueryChangesRequestMethod in QueryChanges {
        Email(QueryChangesRequest<Email>) = Email,
        Mailbox(QueryChangesRequest<Mailbox>) = Mailbox,
        EmailSubmission(QueryChangesRequest<EmailSubmission>) = EmailSubmission,
        Principal(QueryChangesRequest<Principal>) = Principal,
        Quota(QueryChangesRequest<Quota>) = Quota,
        ContactCard(QueryChangesRequest<ContactCard>) = ContactCard,
        FileNode(QueryChangesRequest<FileNode>) = FileNode,
        CalendarEvent(QueryChangesRequest<CalendarEvent>) = CalendarEvent,
        CalendarEventNotification(QueryChangesRequest<CalendarEventNotification>) = CalendarEventNotification,
        ShareNotification(QueryChangesRequest<ShareNotification>) = ShareNotification,
    }
}

request_methods! {
    enum ParseRequestMethod in Parse {
        Email(ParseRequest<Email>) = Email,
        ContactCard(ParseRequest<ContactCard>) = ContactCard,
        CalendarEvent(ParseRequest<CalendarEvent>) = CalendarEvent,
    }
}

impl Request<'_> {
    pub fn has_writes(&self) -> bool {
        self.method_calls.iter().any(|call| call.method.is_write())
    }
}

impl RequestMethod<'_> {
    pub fn is_write(&self) -> bool {
        match self {
            RequestMethod::Set(_)
            | RequestMethod::Copy(_)
            | RequestMethod::ImportEmail(_)
            | RequestMethod::MdnSend(_)
            | RequestMethod::UploadBlob(_) => true,
            RequestMethod::Get(_)
            | RequestMethod::Changes(_)
            | RequestMethod::Parse(_)
            | RequestMethod::MdnParse(_)
            | RequestMethod::Query(_)
            | RequestMethod::QueryChanges(_)
            | RequestMethod::SearchSnippet(_)
            | RequestMethod::ValidateScript(_)
            | RequestMethod::PasskeyRegistrationOptions(_)
            | RequestMethod::LookupBlob(_)
            | RequestMethod::Echo(_)
            | RequestMethod::Error(_) => false,
        }
    }

    pub fn account_id_mut(&mut self) -> Option<&mut Id> {
        Some(match self {
            RequestMethod::Get(request) => request.account_id_mut(),
            RequestMethod::Set(request) => request.account_id_mut(),
            RequestMethod::Changes(request) => &mut request.account_id,
            RequestMethod::Copy(request) => request.account_id_mut(),
            RequestMethod::ImportEmail(request) => &mut request.account_id,
            RequestMethod::Parse(request) => request.account_id_mut(),
            RequestMethod::MdnSend(request) => &mut request.account_id,
            RequestMethod::MdnParse(request) => &mut request.account_id,
            RequestMethod::Query(request) => request.account_id_mut(),
            RequestMethod::QueryChanges(request) => request.account_id_mut(),
            RequestMethod::SearchSnippet(request) => &mut request.account_id,
            RequestMethod::ValidateScript(request) => &mut request.account_id,
            RequestMethod::PasskeyRegistrationOptions(request) => &mut request.account_id,
            RequestMethod::LookupBlob(request) => &mut request.account_id,
            RequestMethod::UploadBlob(request) => &mut request.account_id,
            RequestMethod::Echo(_) | RequestMethod::Error(_) => return None,
        })
    }
}

impl CopyRequestMethod<'_> {
    pub fn from_account_id_mut(&mut self) -> &mut Id {
        match self {
            CopyRequestMethod::Email(request) => &mut request.from_account_id,
            CopyRequestMethod::ContactCard(request) => &mut request.from_account_id,
            CopyRequestMethod::CalendarEvent(request) => &mut request.from_account_id,
            CopyRequestMethod::FileNode(request) => &mut request.from_account_id,
            CopyRequestMethod::Blob(request) => &mut request.from_account_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaybeInvalid<V: FromStr> {
    Value(V),
    Invalid(String),
}

impl<'de, V: FromStr> serde::Deserialize<'de> for MaybeInvalid<V> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let CowStr(value) = CowStr::deserialize(deserializer)?;

        if let Ok(id) = V::from_str(&value) {
            Ok(MaybeInvalid::Value(id))
        } else {
            Ok(MaybeInvalid::Invalid(value.into_owned()))
        }
    }
}

impl<V: FromStr + serde::Serialize> serde::Serialize for MaybeInvalid<V> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            MaybeInvalid::Value(v) => v.serialize(serializer),
            MaybeInvalid::Invalid(s) => serializer.serialize_str(s),
        }
    }
}

impl<V: FromStr> From<V> for MaybeInvalid<V> {
    fn from(value: V) -> Self {
        MaybeInvalid::Value(value)
    }
}

impl<V: FromStr> Default for MaybeInvalid<V> {
    fn default() -> Self {
        MaybeInvalid::Invalid("".to_string())
    }
}

#[allow(clippy::derivable_impls)]
impl Default for Request<'_> {
    fn default() -> Self {
        Request {
            using: CapabilityIds::default(),
            method_calls: Vec::new(),
            created_ids: None,
            unknown_capability: None,
        }
    }
}

impl<T> MaybeInvalid<T>
where
    T: FromStr,
{
    pub fn try_unwrap(self) -> Option<T> {
        match self {
            MaybeInvalid::Value(id) => Some(id),
            MaybeInvalid::Invalid(_) => None,
        }
    }
}

pub trait IntoValid {
    type Item;

    fn into_valid(self) -> impl Iterator<Item = Self::Item>;
}

impl<T: FromStr> IntoValid for Vec<MaybeInvalid<T>> {
    type Item = T;

    fn into_valid(self) -> impl Iterator<Item = Self::Item> {
        self.into_iter().filter_map(|v| v.try_unwrap())
    }
}

impl<T: FromStr> IntoValid for Vec<MaybeIdReference<T>> {
    type Item = T;

    fn into_valid(self) -> impl Iterator<Item = Self::Item> {
        self.into_iter().filter_map(|v| v.try_unwrap())
    }
}

impl<T: FromStr + Eq, V> IntoValid for VecMap<MaybeInvalid<T>, V> {
    type Item = (T, V);

    fn into_valid(self) -> impl Iterator<Item = Self::Item> {
        self.into_iter()
            .filter_map(|(k, v)| k.try_unwrap().map(|k| (k, v)))
    }
}

impl<T: FromStr + Eq, V> IntoValid for VecMap<MaybeIdReference<T>, V> {
    type Item = (T, V);

    fn into_valid(self) -> impl Iterator<Item = Self::Item> {
        self.into_iter()
            .filter_map(|(k, v)| k.try_unwrap().map(|k| (k, v)))
    }
}
