/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod macros;
pub mod serialize;
#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap-proto/src/response/sonic_tests.rs"]
mod sonic_tests;
pub mod status;

use crate::{
    error::method::MethodErrorWrapper,
    method::{
        availability::GetAvailabilityResponse,
        changes::ChangesResponse,
        copy::{CopyBlobResponse, CopyResponse},
        get::GetResponse,
        import::ImportEmailResponse,
        lookup::BlobLookupResponse,
        mdn::{MdnParseResponse, MdnSendResponse},
        parse::ParseResponse,
        passkey::PasskeyRegistrationOptionsResponse,
        query::QueryResponse,
        query_changes::QueryChangesResponse,
        search_snippet::GetSearchSnippetResponse,
        set::SetResponse,
        upload::BlobUploadResponse,
        validate::ValidateSieveScriptResponse,
    },
    object::{
        AnyId,
        addressbook::AddressBook,
        blob::Blob,
        calendar::Calendar,
        calendar_event::CalendarEvent,
        calendar_event_notification::{
            CalendarEventNotification, CalendarEventNotificationGetResponse,
        },
        contact::ContactCard,
        email::Email,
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
    references::jsptr::{ReferenceResults, ResponsePtr},
    request::{Call, method::MethodName},
    response::macros::{response_methods, single_response_methods},
};
use ahash::AHashMap;
use jmap_tools::{JsonPointerIter, Null, Value};
use serde::{Serialize, Serializer, ser::SerializeStruct};

type Inline<T> = T;

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum ResponseMethod<'x> {
    Get(GetResponseMethod),
    Set(SetResponseMethod),
    Changes(ChangesResponseMethod),
    Copy(CopyResponseMethod),
    ImportEmail(ImportEmailResponse),
    Parse(ParseResponseMethod),
    MdnSend(MdnSendResponse),
    MdnParse(MdnParseResponse),
    QueryChanges(QueryChangesResponse),
    Query(QueryResponse),
    SearchSnippet(GetSearchSnippetResponse),
    ValidateScript(ValidateSieveScriptResponse),
    PasskeyRegistrationOptions(Box<PasskeyRegistrationOptionsResponse>),
    LookupBlob(BlobLookupResponse),
    UploadBlob(BlobUploadResponse),
    Echo(Value<'x, Null, Null>),
    Error(MethodErrorWrapper),
}

response_methods! {
    enum GetResponseMethod: Inline in Get {
        Email(GetResponse<Email>),
        Mailbox(GetResponse<Mailbox>),
        Thread(GetResponse<Thread>),
        Identity(GetResponse<Identity>),
        EmailSubmission(GetResponse<EmailSubmission>),
        PushSubscription(GetResponse<PushSubscription>),
        Sieve(GetResponse<Sieve>),
        VacationResponse(GetResponse<VacationResponse>),
        Principal(GetResponse<Principal>),
        PrincipalAvailability(GetAvailabilityResponse),
        Quota(GetResponse<Quota>),
        Blob(GetResponse<Blob>),
        AddressBook(GetResponse<AddressBook>),
        ContactCard(GetResponse<ContactCard>),
        FileNode(GetResponse<FileNode>),
        Calendar(GetResponse<Calendar>),
        CalendarEvent(GetResponse<CalendarEvent>),
        CalendarEventNotification(CalendarEventNotificationGetResponse),
        ParticipantIdentity(GetResponse<ParticipantIdentity>),
        ShareNotification(GetResponse<ShareNotification>),
        Registry(GetResponse<Registry>),
    }
}

response_methods! {
    enum SetResponseMethod: Box in Set with created_ids {
        Email(SetResponse<Email>),
        Mailbox(SetResponse<Mailbox>),
        Identity(SetResponse<Identity>),
        EmailSubmission(SetResponse<EmailSubmission>),
        PushSubscription(SetResponse<PushSubscription>),
        Sieve(SetResponse<Sieve>),
        VacationResponse(SetResponse<VacationResponse>),
        AddressBook(SetResponse<AddressBook>),
        ContactCard(SetResponse<ContactCard>),
        FileNode(SetResponse<FileNode>),
        ShareNotification(SetResponse<ShareNotification>),
        Calendar(SetResponse<Calendar>),
        CalendarEvent(SetResponse<CalendarEvent>),
        CalendarEventNotification(SetResponse<CalendarEventNotification>),
        ParticipantIdentity(SetResponse<ParticipantIdentity>),
        Registry(SetResponse<Registry>),
    }
}

response_methods! {
    enum ChangesResponseMethod: Box in Changes {
        Email(ChangesResponse<Email>),
        Mailbox(ChangesResponse<Mailbox>),
        Thread(ChangesResponse<Thread>),
        Identity(ChangesResponse<Identity>),
        EmailSubmission(ChangesResponse<EmailSubmission>),
        AddressBook(ChangesResponse<AddressBook>),
        ContactCard(ChangesResponse<ContactCard>),
        FileNode(ChangesResponse<FileNode>),
        Calendar(ChangesResponse<Calendar>),
        CalendarEvent(ChangesResponse<CalendarEvent>),
        CalendarEventNotification(ChangesResponse<CalendarEventNotification>),
        ShareNotification(ChangesResponse<ShareNotification>),
        ParticipantIdentity(ChangesResponse<ParticipantIdentity>),
    }
}

response_methods! {
    enum CopyResponseMethod: Inline in Copy with created_ids {
        Email(CopyResponse<Email>),
        ContactCard(CopyResponse<ContactCard>),
        CalendarEvent(CopyResponse<CalendarEvent>),
        FileNode(CopyResponse<FileNode>),
        Blob(CopyBlobResponse),
    }
}

response_methods! {
    enum ParseResponseMethod: Inline in Parse {
        Email(ParseResponse<Email>),
        ContactCard(ParseResponse<ContactCard>),
        CalendarEvent(ParseResponse<CalendarEvent>),
    }
}

#[derive(Debug)]
pub struct Response<'x> {
    pub method_responses: Vec<Call<ResponseMethod<'x>>>,
    pub session_state: u32,
    pub created_ids: AHashMap<String, AnyId>,
    pub echo_created_ids: bool,
    pub max_objects_in_set: usize,
}

impl Serialize for Response<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut response =
            serializer.serialize_struct("Response", 2 + usize::from(self.echo_created_ids))?;
        response.serialize_field("methodResponses", &self.method_responses)?;
        response.serialize_field("sessionState", &format_args!("{:x}", self.session_state))?;
        if self.echo_created_ids {
            response.serialize_field("createdIds", &self.created_ids)?;
        } else {
            response.skip_field("createdIds")?;
        }
        response.end()
    }
}

impl<'x> Response<'x> {
    pub fn to_json(&self) -> Result<String, sonic_rs::Error> {
        sonic_rs::to_string(self)
    }

    pub fn new(
        session_state: u32,
        created_ids: Option<AHashMap<String, AnyId>>,
        capacity: usize,
    ) -> Self {
        Response {
            session_state,
            echo_created_ids: created_ids.is_some(),
            created_ids: created_ids.unwrap_or_default(),
            method_responses: Vec::with_capacity(capacity),
            max_objects_in_set: usize::MAX,
        }
    }

    pub fn with_max_objects_in_set(mut self, max_objects_in_set: usize) -> Self {
        self.max_objects_in_set = max_objects_in_set;
        self
    }

    pub fn push_response(
        &mut self,
        id: String,
        name: MethodName,
        method: impl Into<ResponseMethod<'x>>,
    ) {
        self.method_responses.push(Call {
            id,
            method: method.into(),
            name,
        });
    }

    pub fn push_error(&mut self, id: String, err: impl Into<MethodErrorWrapper>) {
        self.method_responses.push(Call {
            id,
            method: ResponseMethod::Error(err.into()),
            name: MethodName::error(),
        });
    }
}

impl ResponseMethod<'_> {
    pub fn update_created_ids(&self, response: &mut Response) {
        match self {
            ResponseMethod::Set(method) => method.update_created_ids(response),
            ResponseMethod::Copy(method) => method.update_created_ids(response),
            ResponseMethod::ImportEmail(method) => method.update_created_ids(response),
            ResponseMethod::UploadBlob(method) => method.update_created_ids(response),
            _ => {}
        }
    }
}

impl From<trc::Error> for ResponseMethod<'_> {
    fn from(error: trc::Error) -> Self {
        ResponseMethod::Error(error.into())
    }
}

impl<'x, T: Into<ResponseMethod<'x>>> From<trc::Result<T>> for ResponseMethod<'x> {
    fn from(result: trc::Result<T>) -> Self {
        match result {
            Ok(value) => value.into(),
            Err(error) => error.into(),
        }
    }
}

single_response_methods! {
    MdnSend(MdnSendResponse),
    MdnParse(MdnParseResponse),
    ImportEmail(ImportEmailResponse),
    QueryChanges(QueryChangesResponse),
    Query(QueryResponse),
    SearchSnippet(GetSearchSnippetResponse),
    ValidateScript(ValidateSieveScriptResponse),
    PasskeyRegistrationOptions(PasskeyRegistrationOptionsResponse),
    LookupBlob(BlobLookupResponse),
    UploadBlob(BlobUploadResponse),
    Error(MethodErrorWrapper),
}

impl<'x> From<Value<'x, Null, Null>> for ResponseMethod<'x> {
    fn from(value: Value<'x, Null, Null>) -> Self {
        ResponseMethod::Echo(value)
    }
}
