/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    responses::{WriteXml, XmlEscape},
    schema::{
        Namespace, Namespaces,
        response::{BaseCondition, CalCondition, CardCondition, Condition, ErrorResponse},
    },
};

impl WriteXml for ErrorResponse {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:error ");
        self.namespaces.write_xml(out);
        out.push('>');

        match &self.error {
            Condition::Base(e) => e.write_xml(out),
            Condition::Cal(e) => e.write_xml(out),
            Condition::Card(e) => e.write_xml(out),
        }

        out.push_str("</D:error>");
    }
}

impl WriteXml for Condition {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:error>");

        match self {
            Condition::Base(e) => e.write_xml(out),
            Condition::Cal(e) => e.write_xml(out),
            Condition::Card(e) => e.write_xml(out),
        }

        out.push_str("</D:error>");
    }
}

impl WriteXml for BaseCondition {
    fn write_xml(&self, out: &mut String) {
        match self {
            BaseCondition::NoConflictingLock(items) => {
                out.push_str("<D:no-conflicting-lock>");
                items.write_xml(out);
                out.push_str("</D:no-conflicting-lock>");
            }
            BaseCondition::LockTokenSubmitted(items) => {
                out.push_str("<D:lock-token-submitted>");
                items.write_xml(out);
                out.push_str("</D:lock-token-submitted>");
            }
            BaseCondition::LockTokenMatchesRequestUri => {
                out.push_str("<D:lock-token-matches-request-uri/>")
            }
            BaseCondition::CannotModifyProtectedProperty => {
                out.push_str("<D:cannot-modify-protected-property/>")
            }
            BaseCondition::NoExternalEntities => out.push_str("<D:no-external-entities/>"),
            BaseCondition::PreservedLiveProperties => {
                out.push_str("<D:preserved-live-properties/>")
            }
            BaseCondition::PropFindFiniteDepth => out.push_str("<D:propfind-finite-depth/>"),
            BaseCondition::ResourceMustBeNull => out.push_str("<D:resource-must-be-null/>"),
            BaseCondition::NeedPrivileges(resources) => {
                out.push_str("<D:need-privileges>");
                resources.write_xml(out);
                out.push_str("</D:need-privileges>");
            }
            BaseCondition::NumberOfMatchesWithinLimit => {
                out.push_str("<D:number-of-matches-within-limits/>")
            }
            BaseCondition::QuotaNotExceeded => out.push_str("<D:quota-not-exceeded/>"),
            BaseCondition::ValidResourceType => out.push_str("<D:valid-resourcetype/>"),
            BaseCondition::ValidSyncToken => out.push_str("<D:valid-sync-token/>"),
            BaseCondition::NoAceConflict => out.push_str("<D:no-ace-conflict/>"),
            BaseCondition::NoProtectedAceConflict => out.push_str("<D:no-protected-ace-conflict/>"),
            BaseCondition::NoInheritedAceConflict => out.push_str("<D:no-inherited-ace-conflict/>"),
            BaseCondition::LimitedNumberOfAces => out.push_str("<D:limited-number-of-aces/>"),
            BaseCondition::DenyBeforeGrant => out.push_str("<D:deny-before-grant/>"),
            BaseCondition::GrantOnly => out.push_str("<D:grant-only/>"),
            BaseCondition::NoInvert => out.push_str("<D:no-invert/>"),
            BaseCondition::NoAbstract => out.push_str("<D:no-abstract/>"),
            BaseCondition::NotSupportedPrivilege => out.push_str("<D:not-supported-privilege/>"),
            BaseCondition::MissingRequiredPrincipal => {
                out.push_str("<D:missing-required-principal/>")
            }
            BaseCondition::RecognizedPrincipal => out.push_str("<D:recognized-principal/>"),
            BaseCondition::AllowedPrincipal => out.push_str("<D:allowed-principal/>"),
        }
    }
}

impl WriteXml for CalCondition {
    fn write_xml(&self, out: &mut String) {
        match self {
            CalCondition::CalendarCollectionLocationOk => {
                out.push_str("<A:calendar-collection-location-ok/>")
            }
            CalCondition::ValidCalendarData => out.push_str("<A:valid-calendar-data/>"),
            CalCondition::ValidFilter => out.push_str("<A:valid-filter/>"),
            CalCondition::ValidTimezone => out.push_str("<A:valid-timezone/>"),
            CalCondition::ValidCalendarObjectResource => {
                out.push_str("<A:valid-calendar-object-resource/>")
            }
            CalCondition::NoUidConflict(uid) => {
                out.push_str("<A:no-uid-conflict>");
                uid.write_xml(out);
                out.push_str("</A:no-uid-conflict>");
            }
            CalCondition::InitializeCalendarCollection => {
                out.push_str("<A:initialize-calendar-collection/>")
            }
            CalCondition::SupportedCalendarData => out.push_str("<A:supported-calendar-data/>"),
            CalCondition::SupportedFilter => out.push_str("<A:supported-filter/>"),
            CalCondition::SupportedCollation(c) => {
                out.push_str("<A:supported-collation>");
                c.write_escaped_to(out);
                out.push_str("</A:supported-collation>")
            }
            CalCondition::MinDateTime => out.push_str("<A:min-date-time/>"),
            CalCondition::MaxDateTime => out.push_str("<A:max-date-time/>"),
            CalCondition::MaxResourceSize(l) => {
                out.push_str("<A:max-resource-size>");
                l.write_xml(out);
                out.push_str("</A:max-resource-size>");
            }
            CalCondition::MaxInstances => out.push_str("<A:max-instances/>"),
            CalCondition::MaxAttendeesPerInstance => {
                out.push_str("<A:max-attendees-per-instance/>")
            }
            CalCondition::UniqueSchedulingObjectResource(href) => {
                out.push_str("<A:unique-scheduling-object-resource>");
                href.write_xml(out);
                out.push_str("</A:unique-scheduling-object-resource>");
            }
            CalCondition::SameOrganizerInAllComponents => {
                out.push_str("<A:same-organizer-in-all-components/>")
            }
            CalCondition::AllowedOrganizerObjectChange => {
                out.push_str("<A:allowed-organizer-scheduling-object-change/>")
            }
            CalCondition::AllowedAttendeeObjectChange => {
                out.push_str("<A:allowed-attendee-scheduling-object-change/>")
            }
            CalCondition::DefaultCalendarNeeded => out.push_str("<A:default-calendar-needed/>"),
            CalCondition::ValidScheduleDefaultCalendarUrl => {
                out.push_str("<A:valid-schedule-default-calendar-URL/>")
            }
            CalCondition::ValidSchedulingMessage => out.push_str("<A:valid-scheduling-message/>"),
            CalCondition::ValidOrganizer => out.push_str("<A:valid-organizer/>"),
            CalCondition::SupportedCalendarComponent => {
                out.push_str("<A:supported-calendar-component/>")
            }
        }
    }
}

impl WriteXml for CardCondition {
    fn write_xml(&self, out: &mut String) {
        match self {
            CardCondition::SupportedAddressData => out.push_str("<B:supported-address-data/>"),
            CardCondition::SupportedAddressDataConversion => {
                out.push_str("<B:supported-address-data-conversion/>")
            }
            CardCondition::SupportedFilter => out.push_str("<B:supported-filter/>"),
            CardCondition::SupportedCollation(c) => {
                out.push_str("<B:supported-collation>");
                c.write_escaped_to(out);
                out.push_str("</B:supported-collation>")
            }
            CardCondition::ValidAddressData => out.push_str("<B:valid-address-data/>"),
            CardCondition::NoUidConflict(uid) => {
                out.push_str("<B:no-uid-conflict>");
                uid.write_xml(out);
                out.push_str("</B:no-uid-conflict>");
            }
            CardCondition::MaxResourceSize(l) => {
                out.push_str("<B:max-resource-size>");
                l.write_xml(out);
                out.push_str("</B:max-resource-size>");
            }
            CardCondition::AddressBookCollectionLocationOk => {
                out.push_str("<B:addressbook-collection-location-ok/>")
            }
        }
    }
}

impl From<CalCondition> for Condition {
    fn from(error: CalCondition) -> Self {
        Condition::Cal(error)
    }
}

impl From<CardCondition> for Condition {
    fn from(error: CardCondition) -> Self {
        Condition::Card(error)
    }
}

impl From<BaseCondition> for Condition {
    fn from(error: BaseCondition) -> Self {
        Condition::Base(error)
    }
}

impl ErrorResponse {
    pub fn to_xml(&self) -> String {
        self.to_document()
    }

    pub fn new(error: impl Into<Condition>) -> Self {
        ErrorResponse {
            namespaces: Namespaces::default(),
            error: error.into(),
        }
    }

    pub fn with_namespace(mut self, namespace: impl Into<Namespace>) -> Self {
        self.namespaces.set(namespace.into());
        self
    }
}
