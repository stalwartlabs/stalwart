/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::schema::property::{
    AvailabilityNamespace, CalDavProperty, CardDavProperty, DavProperty, PrincipalProperty,
    WebDavProperty,
};
use types::metadata::XmlName;

pub(super) struct Tag {
    pub name: &'static str,
    pub open: &'static str,
    pub close: &'static str,
    pub empty: &'static str,
}

pub(super) enum PropertyTag<'x> {
    Live(&'static Tag),
    Dead(&'x XmlName<'static>),
}

macro_rules! tag {
    ($name:literal) => {
        &Tag {
            name: $name,
            open: concat!("<", $name, ">"),
            close: concat!("</", $name, ">"),
            empty: concat!("<", $name, "/>"),
        }
    };
}

impl DavProperty {
    pub(super) fn tag(&self) -> PropertyTag<'_> {
        PropertyTag::Live(match self {
            DavProperty::WebDav(property) => property.tag(),
            DavProperty::CardDav(property) => property.tag(),
            DavProperty::CalDav(property) => property.tag(),
            DavProperty::Principal(property) => property.tag(),
            DavProperty::Dead(name) => return PropertyTag::Dead(name),
        })
    }
}

impl WebDavProperty {
    fn tag(&self) -> &'static Tag {
        match self {
            WebDavProperty::CreationDate => tag!("D:creationdate"),
            WebDavProperty::DisplayName => tag!("D:displayname"),
            WebDavProperty::GetContentLanguage => tag!("D:getcontentlanguage"),
            WebDavProperty::GetContentLength => tag!("D:getcontentlength"),
            WebDavProperty::GetContentType => tag!("D:getcontenttype"),
            WebDavProperty::GetETag => tag!("D:getetag"),
            WebDavProperty::GetLastModified => tag!("D:getlastmodified"),
            WebDavProperty::ResourceType => tag!("D:resourcetype"),
            WebDavProperty::LockDiscovery => tag!("D:lockdiscovery"),
            WebDavProperty::SupportedLock => tag!("D:supportedlock"),
            WebDavProperty::CurrentUserPrincipal => tag!("D:current-user-principal"),
            WebDavProperty::QuotaAvailableBytes => tag!("D:quota-available-bytes"),
            WebDavProperty::QuotaUsedBytes => tag!("D:quota-used-bytes"),
            WebDavProperty::SupportedReportSet => tag!("D:supported-report-set"),
            WebDavProperty::SyncToken => tag!("D:sync-token"),
            WebDavProperty::Owner => tag!("D:owner"),
            WebDavProperty::Group => tag!("D:group"),
            WebDavProperty::SupportedPrivilegeSet => tag!("D:supported-privilege-set"),
            WebDavProperty::CurrentUserPrivilegeSet => tag!("D:current-user-privilege-set"),
            WebDavProperty::Acl => tag!("D:acl"),
            WebDavProperty::AclRestrictions => tag!("D:acl-restrictions"),
            WebDavProperty::InheritedAclSet => tag!("D:inherited-acl-set"),
            WebDavProperty::PrincipalCollectionSet => tag!("D:principal-collection-set"),
            WebDavProperty::GetCTag => tag!("C:getctag"),
        }
    }
}

impl CardDavProperty {
    fn tag(&self) -> &'static Tag {
        match self {
            CardDavProperty::AddressbookDescription => tag!("B:addressbook-description"),
            CardDavProperty::SupportedAddressData => tag!("B:supported-address-data"),
            CardDavProperty::SupportedCollationSet => tag!("B:supported-collation-set"),
            CardDavProperty::MaxResourceSize => tag!("B:max-resource-size"),
            CardDavProperty::AddressData { .. } => tag!("B:address-data"),
        }
    }
}

impl CalDavProperty {
    fn tag(&self) -> &'static Tag {
        match self {
            CalDavProperty::CalendarDescription => tag!("A:calendar-description"),
            CalDavProperty::CalendarTimezone => tag!("A:calendar-timezone"),
            CalDavProperty::SupportedCalendarComponentSet => {
                tag!("A:supported-calendar-component-set")
            }
            CalDavProperty::SupportedCalendarData => tag!("A:supported-calendar-data"),
            CalDavProperty::SupportedCollationSet => tag!("A:supported-collation-set"),
            CalDavProperty::MaxResourceSize => tag!("A:max-resource-size"),
            CalDavProperty::MinDateTime => tag!("A:min-date-time"),
            CalDavProperty::MaxDateTime => tag!("A:max-date-time"),
            CalDavProperty::MaxInstances => tag!("A:max-instances"),
            CalDavProperty::MaxAttendeesPerInstance => tag!("A:max-attendees-per-instance"),
            CalDavProperty::CalendarData(_) => tag!("A:calendar-data"),
            CalDavProperty::TimezoneServiceSet => tag!("A:timezone-service-set"),
            CalDavProperty::TimezoneId => tag!("A:calendar-timezone-id"),
            CalDavProperty::ScheduleDefaultCalendarURL => tag!("A:schedule-default-calendar-URL"),
            CalDavProperty::ScheduleTag => tag!("A:schedule-tag"),
            CalDavProperty::ScheduleCalendarTransp => tag!("A:schedule-calendar-transp"),
            CalDavProperty::CalendarAvailability(AvailabilityNamespace::CalDav) => {
                tag!("A:calendar-availability")
            }
            CalDavProperty::CalendarAvailability(AvailabilityNamespace::CalendarServer) => {
                tag!("C:calendar-availability")
            }
            CalDavProperty::CalendarColor => tag!("E:calendar-color"),
            CalDavProperty::CalendarOrder => tag!("E:calendar-order"),
        }
    }
}

impl PrincipalProperty {
    fn tag(&self) -> &'static Tag {
        match self {
            PrincipalProperty::AlternateURISet => tag!("D:alternate-URI-set"),
            PrincipalProperty::PrincipalURL => tag!("D:principal-URL"),
            PrincipalProperty::GroupMemberSet => tag!("D:group-member-set"),
            PrincipalProperty::GroupMembership => tag!("D:group-membership"),
            PrincipalProperty::CalendarHomeSet => tag!("A:calendar-home-set"),
            PrincipalProperty::AddressbookHomeSet => tag!("B:addressbook-home-set"),
            PrincipalProperty::PrincipalAddress => tag!("B:principal-address"),
            PrincipalProperty::CalendarUserAddressSet => tag!("A:calendar-user-address-set"),
            PrincipalProperty::CalendarUserType => tag!("A:calendar-user-type"),
            PrincipalProperty::ScheduleInboxURL => tag!("A:schedule-inbox-URL"),
            PrincipalProperty::ScheduleOutboxURL => tag!("A:schedule-outbox-URL"),
            PrincipalProperty::EmailAddressSet => tag!("C:email-address-set"),
        }
    }
}
