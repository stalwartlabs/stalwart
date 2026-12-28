/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::request::capability::Capability;
use registry::{
    schema::prelude::{
        OBJ_NO_CREATE, OBJ_NO_DESTROY, OBJ_NO_GET, OBJ_NO_QUERY, OBJ_NO_UPDATE, OBJ_SINGLETON,
        ObjectType,
    },
    types::EnumImpl,
};
use std::{
    borrow::Cow,
    fmt::{self, Display},
};
use utils::text::CowStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodName {
    pub obj: MethodObject,
    pub fnc: MethodFunction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodObject {
    Email,
    Mailbox,
    Core,
    Blob,
    PushSubscription,
    Thread,
    SearchSnippet,
    Identity,
    EmailSubmission,
    VacationResponse,
    SieveScript,
    Principal,
    Quota,
    Calendar,
    CalendarEvent,
    CalendarEventNotification,
    AddressBook,
    ContactCard,
    FileNode,
    ParticipantIdentity,
    ShareNotification,
    Mdn,
    Registry(ObjectType),
}

impl MethodObject {
    pub fn capability(&self) -> Capability {
        match self {
            MethodObject::Email
            | MethodObject::Mailbox
            | MethodObject::Thread
            | MethodObject::SearchSnippet => Capability::Mail,
            MethodObject::Core | MethodObject::PushSubscription => Capability::Core,
            MethodObject::Blob => Capability::Blob,
            MethodObject::Identity | MethodObject::EmailSubmission => Capability::Submission,
            MethodObject::VacationResponse => Capability::VacationResponse,
            MethodObject::SieveScript => Capability::Sieve,
            MethodObject::Principal | MethodObject::ShareNotification => Capability::Principals,
            MethodObject::Quota => Capability::Quota,
            MethodObject::Calendar
            | MethodObject::CalendarEvent
            | MethodObject::CalendarEventNotification
            | MethodObject::ParticipantIdentity => Capability::Calendars,
            MethodObject::AddressBook | MethodObject::ContactCard => Capability::Contacts,
            MethodObject::FileNode => Capability::FileNode,
            MethodObject::Mdn => Capability::Mdn,
            MethodObject::Registry(_) => Capability::Stalwart,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodFunction {
    Get,
    Set,
    Changes,
    Query,
    QueryChanges,
    Copy,
    Import,
    Parse,
    Validate,
    Lookup,
    Upload,
    Echo,
    GetAvailability,
    RegistrationOptions,
    Send,
}

impl Display for MethodName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.obj {
            MethodObject::Registry(_) => write!(f, "{}/{}", self.obj, self.fnc.as_str()),
            _ => f.write_str(self.as_static_str()),
        }
    }
}

macro_rules! method_names {
    ($($name:literal => $object:ident, $function:ident;)+) => {
        impl MethodName {
            fn as_static_str(&self) -> &'static str {
                match (self.obj, self.fnc) {
                    $((MethodObject::$object, MethodFunction::$function) => $name,)+
                    _ => "error",
                }
            }

            fn parse_standard(name: &str) -> Option<Self> {
                hashify::map!(name.as_bytes(), MethodName,
                    $($name => MethodName {
                        obj: MethodObject::$object,
                        fnc: MethodFunction::$function,
                    },)+
                )
                .copied()
            }
        }
    };
}

method_names! {
    "PushSubscription/get" => PushSubscription, Get;
    "PushSubscription/set" => PushSubscription, Set;

    "Mailbox/get" => Mailbox, Get;
    "Mailbox/changes" => Mailbox, Changes;
    "Mailbox/query" => Mailbox, Query;
    "Mailbox/queryChanges" => Mailbox, QueryChanges;
    "Mailbox/set" => Mailbox, Set;

    "Thread/get" => Thread, Get;
    "Thread/changes" => Thread, Changes;

    "Email/get" => Email, Get;
    "Email/changes" => Email, Changes;
    "Email/query" => Email, Query;
    "Email/queryChanges" => Email, QueryChanges;
    "Email/set" => Email, Set;
    "Email/copy" => Email, Copy;
    "Email/import" => Email, Import;
    "Email/parse" => Email, Parse;

    "SearchSnippet/get" => SearchSnippet, Get;

    "Identity/get" => Identity, Get;
    "Identity/changes" => Identity, Changes;
    "Identity/set" => Identity, Set;

    "EmailSubmission/get" => EmailSubmission, Get;
    "EmailSubmission/changes" => EmailSubmission, Changes;
    "EmailSubmission/query" => EmailSubmission, Query;
    "EmailSubmission/queryChanges" => EmailSubmission, QueryChanges;
    "EmailSubmission/set" => EmailSubmission, Set;

    "VacationResponse/get" => VacationResponse, Get;
    "VacationResponse/set" => VacationResponse, Set;

    "SieveScript/get" => SieveScript, Get;
    "SieveScript/set" => SieveScript, Set;
    "SieveScript/query" => SieveScript, Query;
    "SieveScript/validate" => SieveScript, Validate;

    "Principal/get" => Principal, Get;
    "Principal/set" => Principal, Set;
    "Principal/query" => Principal, Query;
    "Principal/changes" => Principal, Changes;
    "Principal/queryChanges" => Principal, QueryChanges;
    "Principal/getAvailability" => Principal, GetAvailability;

    "Quota/get" => Quota, Get;
    "Quota/changes" => Quota, Changes;
    "Quota/query" => Quota, Query;
    "Quota/queryChanges" => Quota, QueryChanges;

    "Blob/get" => Blob, Get;
    "Blob/copy" => Blob, Copy;
    "Blob/lookup" => Blob, Lookup;
    "Blob/upload" => Blob, Upload;

    "AddressBook/get" => AddressBook, Get;
    "AddressBook/changes" => AddressBook, Changes;
    "AddressBook/set" => AddressBook, Set;
    "AddressBook/query" => AddressBook, Query;

    "ContactCard/get" => ContactCard, Get;
    "ContactCard/changes" => ContactCard, Changes;
    "ContactCard/query" => ContactCard, Query;
    "ContactCard/queryChanges" => ContactCard, QueryChanges;
    "ContactCard/set" => ContactCard, Set;
    "ContactCard/copy" => ContactCard, Copy;
    "ContactCard/parse" => ContactCard, Parse;

    "FileNode/get" => FileNode, Get;
    "FileNode/changes" => FileNode, Changes;
    "FileNode/query" => FileNode, Query;
    "FileNode/queryChanges" => FileNode, QueryChanges;
    "FileNode/set" => FileNode, Set;
    "FileNode/copy" => FileNode, Copy;

    "ShareNotification/get" => ShareNotification, Get;
    "ShareNotification/changes" => ShareNotification, Changes;
    "ShareNotification/set" => ShareNotification, Set;
    "ShareNotification/query" => ShareNotification, Query;
    "ShareNotification/queryChanges" => ShareNotification, QueryChanges;

    "Calendar/get" => Calendar, Get;
    "Calendar/changes" => Calendar, Changes;
    "Calendar/set" => Calendar, Set;
    "Calendar/query" => Calendar, Query;

    "CalendarEvent/get" => CalendarEvent, Get;
    "CalendarEvent/changes" => CalendarEvent, Changes;
    "CalendarEvent/query" => CalendarEvent, Query;
    "CalendarEvent/queryChanges" => CalendarEvent, QueryChanges;
    "CalendarEvent/set" => CalendarEvent, Set;
    "CalendarEvent/copy" => CalendarEvent, Copy;
    "CalendarEvent/parse" => CalendarEvent, Parse;

    "CalendarEventNotification/get" => CalendarEventNotification, Get;
    "CalendarEventNotification/changes" => CalendarEventNotification, Changes;
    "CalendarEventNotification/set" => CalendarEventNotification, Set;
    "CalendarEventNotification/query" => CalendarEventNotification, Query;
    "CalendarEventNotification/queryChanges" => CalendarEventNotification, QueryChanges;

    "ParticipantIdentity/get" => ParticipantIdentity, Get;
    "ParticipantIdentity/changes" => ParticipantIdentity, Changes;
    "ParticipantIdentity/set" => ParticipantIdentity, Set;

    "MDN/send" => Mdn, Send;
    "MDN/parse" => Mdn, Parse;

    "Core/echo" => Core, Echo;
}

impl MethodName {
    pub fn new(obj: MethodObject, fnc: MethodFunction) -> Self {
        Self { obj, fnc }
    }

    pub fn error() -> Self {
        Self {
            obj: MethodObject::Thread,
            fnc: MethodFunction::Echo,
        }
    }

    pub fn capability(&self) -> Capability {
        match (self.obj, self.fnc) {
            (MethodObject::Principal, MethodFunction::GetAvailability) => {
                Capability::PrincipalsAvailability
            }
            (obj, _) => obj.capability(),
        }
    }

    pub fn as_str(&self) -> Cow<'static, str> {
        match self.obj {
            MethodObject::Registry(_) => Cow::Owned(self.to_string()),
            _ => Cow::Borrowed(self.as_static_str()),
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::parse_standard(s).or_else(|| {
            let (obj, fnc) = s.strip_prefix("x:")?.split_once('/')?;
            let obj = ObjectType::parse(obj)?;
            let fnc = hashify::map!(fnc.as_bytes(), MethodFunction,
                "get" => MethodFunction::Get,
                "set" => MethodFunction::Set,
                "query" => MethodFunction::Query,
                "registrationOptions" => MethodFunction::RegistrationOptions,
            )
            .copied()?;

            let flags = obj.flags();
            let offered = match fnc {
                MethodFunction::Get => flags & OBJ_NO_GET == 0,
                MethodFunction::Query => flags & (OBJ_SINGLETON | OBJ_NO_QUERY) == 0,
                MethodFunction::Set => {
                    flags & (OBJ_NO_CREATE | OBJ_NO_UPDATE | OBJ_NO_DESTROY)
                        != (OBJ_NO_CREATE | OBJ_NO_UPDATE | OBJ_NO_DESTROY)
                }
                MethodFunction::RegistrationOptions => obj == ObjectType::Passkey,
                _ => true,
            };

            offered.then_some(MethodName {
                obj: MethodObject::Registry(obj),
                fnc,
            })
        })
    }
}

impl Display for MethodObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            MethodObject::Blob => "Blob",
            MethodObject::EmailSubmission => "EmailSubmission",
            MethodObject::SearchSnippet => "SearchSnippet",
            MethodObject::Identity => "Identity",
            MethodObject::VacationResponse => "VacationResponse",
            MethodObject::PushSubscription => "PushSubscription",
            MethodObject::SieveScript => "SieveScript",
            MethodObject::Principal => "Principal",
            MethodObject::Core => "Core",
            MethodObject::Mailbox => "Mailbox",
            MethodObject::Thread => "Thread",
            MethodObject::Email => "Email",
            MethodObject::Quota => "Quota",
            MethodObject::AddressBook => "AddressBook",
            MethodObject::ContactCard => "ContactCard",
            MethodObject::FileNode => "FileNode",
            MethodObject::ParticipantIdentity => "ParticipantIdentity",
            MethodObject::Calendar => "Calendar",
            MethodObject::CalendarEvent => "CalendarEvent",
            MethodObject::CalendarEventNotification => "CalendarEventNotification",
            MethodObject::ShareNotification => "ShareNotification",
            MethodObject::Mdn => "MDN",
            MethodObject::Registry(obj) => {
                f.write_str("x:")?;
                return f.write_str(obj.as_str());
            }
        })
    }
}

impl MethodFunction {
    pub fn as_str(&self) -> &'static str {
        match self {
            MethodFunction::Get => "get",
            MethodFunction::Set => "set",
            MethodFunction::Changes => "changes",
            MethodFunction::Query => "query",
            MethodFunction::QueryChanges => "queryChanges",
            MethodFunction::Copy => "copy",
            MethodFunction::Import => "import",
            MethodFunction::Parse => "parse",
            MethodFunction::Validate => "validate",
            MethodFunction::Lookup => "lookup",
            MethodFunction::Upload => "upload",
            MethodFunction::Echo => "echo",
            MethodFunction::GetAvailability => "getAvailability",
            MethodFunction::RegistrationOptions => "registrationOptions",
            MethodFunction::Send => "send",
        }
    }
}

impl MethodObject {
    pub fn registry_object(self) -> trc::Result<ObjectType> {
        match self {
            MethodObject::Registry(obj) => Ok(obj),
            _ => Err(trc::JmapEvent::UnknownMethod.into_err()),
        }
    }
}

impl<'de> serde::Deserialize<'de> for MethodName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let CowStr(value) = CowStr::deserialize(deserializer)?;

        MethodName::parse(value.as_ref())
            .ok_or_else(|| serde::de::Error::custom(format!("Invalid method name: {:?}", value)))
    }
}

impl serde::Serialize for MethodName {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self.obj {
            MethodObject::Registry(_) => serializer.collect_str(self),
            _ => serializer.serialize_str(self.as_static_str()),
        }
    }
}
