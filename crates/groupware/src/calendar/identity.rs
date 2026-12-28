/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    ArchivedParticipantIdentities, ParticipantIdentities, ParticipantIdentity,
    ParticipantIdentityChange, ParticipantIdentityChangeType,
};
use crate::is_same_mailbox;
use calcard::{
    icalendar::{
        ArchivedICalendar, ArchivedICalendarComponent, ArchivedICalendarComponentType,
        ArchivedICalendarEntry, ArchivedICalendarProperty, ICalendar, ICalendarComponent,
        ICalendarComponentType, ICalendarEntry, ICalendarParameter, ICalendarParameterName,
        ICalendarProperty, object::ObjectKind,
    },
    jscalendar::{export::ExportOptions, import::ImportOptions},
};
use common::{Server, auth::AccountInfo};
use jmap_tools::{JsonPointer, JsonPointerItem, Null, Value};
use std::{borrow::Cow, iter};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{blob::BlobId, collection::Collection, field::PrincipalField, id::Id};

const MAILTO_SCHEME: &str = "mailto";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CalendarAddresses(Vec<String>);

impl CalendarAddresses {
    pub fn from_emails<'x>(emails: impl IntoIterator<Item = &'x str>) -> Self {
        let mut addresses = CalendarAddresses::default();
        for email in emails {
            addresses.push(CalendarAddresses::normalize(email));
        }
        addresses
    }

    pub fn contains(&self, calendar_address: &str) -> bool {
        self.contains_normalized(&CalendarAddresses::normalize(calendar_address))
    }

    pub(crate) fn contains_normalized(&self, calendar_address: &str) -> bool {
        self.0.iter().any(|address| address == calendar_address)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn push(&mut self, address: Cow<'_, str>) {
        if !self.0.iter().any(|existing| existing == address.as_ref()) {
            self.0.push(address.into_owned());
        }
    }

    pub fn normalize(calendar_address: &str) -> Cow<'_, str> {
        let calendar_address = calendar_address.trim();
        let (scheme, rest) = match calendar_address.split_once(':') {
            Some((scheme, rest)) if is_scheme(scheme) => (scheme, rest),
            _ => {
                let mut address =
                    String::with_capacity(MAILTO_SCHEME.len() + 1 + calendar_address.len());
                address.push_str(MAILTO_SCHEME);
                address.push(':');
                address.push_str(&normalize_percent_encoding(calendar_address).to_lowercase());
                return Cow::Owned(address);
            }
        };

        if scheme == MAILTO_SCHEME
            && !rest
                .bytes()
                .any(|b| b.is_ascii_uppercase() || b == b'%' || !b.is_ascii())
        {
            return Cow::Borrowed(calendar_address);
        }

        let scheme = scheme.to_ascii_lowercase();
        let rest = normalize_percent_encoding(rest);
        let rest = if scheme == MAILTO_SCHEME {
            rest.to_lowercase()
        } else {
            normalize_hierarchical_part(&rest)
        };
        let mut address = String::with_capacity(scheme.len() + 1 + rest.len());
        address.push_str(&scheme);
        address.push(':');
        address.push_str(&rest);
        Cow::Owned(address)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventOwnership {
    NoOwner,
    Owner,
    NotOwner,
}

impl CalendarAddresses {
    pub fn event_ownership(&self, ical: &ICalendar) -> EventOwnership {
        self.ownership_of(ical)
    }

    pub fn archived_event_ownership(&self, ical: &ArchivedICalendar) -> EventOwnership {
        self.ownership_of(ical)
    }

    fn ownership_of<T: OwnedCalendar>(&self, ical: &T) -> EventOwnership {
        let scheduling_components = || {
            ical.top_components()
                .filter(|component| component.is_scheduling_component())
        };
        let has_series =
            scheduling_components().any(|component| !component.is_occurrence_component());
        let mut ownership = EventOwnership::NoOwner;
        for component in scheduling_components()
            .filter(|component| component.is_occurrence_component() != has_series)
        {
            for entry in component.owner_entries() {
                if entry
                    .owner_address()
                    .is_some_and(|address| self.contains(address))
                {
                    return EventOwnership::Owner;
                }
                ownership = EventOwnership::NotOwner;
            }
            if ownership == EventOwnership::NoOwner {
                for participant in ical
                    .participant_components(component)
                    .filter(|participant| participant.is_owner_participant())
                {
                    if participant
                        .address_entries()
                        .filter_map(OwnerJsprop::owner_address)
                        .any(|address| self.contains(address))
                    {
                        return EventOwnership::Owner;
                    }
                    ownership = EventOwnership::NotOwner;
                }
                if component
                    .owner_flags(EVENT_OWNER_PATH)
                    .any(|is_owner| is_owner)
                {
                    ownership = EventOwnership::NotOwner;
                }
            }
        }

        ownership
    }
}

pub trait ICalendarOrigin {
    fn stated_organizer(&self) -> Option<&str>;

    fn is_origin(&self, addresses: &[String]) -> bool {
        self.stated_organizer().is_none_or(|organizer| {
            addresses
                .iter()
                .any(|address| is_same_mailbox(organizer, address))
        })
    }
}

impl ICalendarOrigin for ICalendar {
    fn stated_organizer(&self) -> Option<&str> {
        self.main_object(ObjectKind::Scheduling)
            .and_then(|component| component.property(&ICalendarProperty::Organizer))
            .and_then(|entry| entry.calendar_address())
    }
}

impl ICalendarOrigin for ArchivedICalendar {
    fn stated_organizer(&self) -> Option<&str> {
        self.main_object(ObjectKind::Scheduling)
            .and_then(|component| component.property(&ICalendarProperty::Organizer))
            .and_then(|entry| entry.calendar_address())
    }
}

trait OwnedCalendar {
    type Component: OwnedComponent;

    fn top_components(&self) -> impl Iterator<Item = &Self::Component>;

    fn participant_components<'x>(
        &'x self,
        component: &'x Self::Component,
    ) -> impl Iterator<Item = &'x Self::Component>;
}

impl OwnedCalendar for ICalendar {
    type Component = ICalendarComponent;

    fn top_components(&self) -> impl Iterator<Item = &ICalendarComponent> {
        self.components.first().into_iter().flat_map(|root| {
            iter::once(root).chain(
                root.component_ids
                    .iter()
                    .filter_map(|id| self.components.get(*id as usize)),
            )
        })
    }

    fn participant_components<'x>(
        &'x self,
        component: &'x ICalendarComponent,
    ) -> impl Iterator<Item = &'x ICalendarComponent> {
        component
            .component_ids
            .iter()
            .filter_map(|id| self.components.get(*id as usize))
            .filter(|child| child.component_type == ICalendarComponentType::Participant)
    }
}

impl OwnedCalendar for ArchivedICalendar {
    type Component = ArchivedICalendarComponent;

    fn top_components(&self) -> impl Iterator<Item = &ArchivedICalendarComponent> {
        self.components.first().into_iter().flat_map(|root| {
            iter::once(root).chain(
                root.component_ids
                    .iter()
                    .filter_map(|id| self.components.get(id.to_native() as usize)),
            )
        })
    }

    fn participant_components<'x>(
        &'x self,
        component: &'x ArchivedICalendarComponent,
    ) -> impl Iterator<Item = &'x ArchivedICalendarComponent> {
        component
            .component_ids
            .iter()
            .filter_map(|id| self.components.get(id.to_native() as usize))
            .filter(|child| {
                matches!(
                    child.component_type,
                    ArchivedICalendarComponentType::Participant
                )
            })
    }
}

impl EventOwnership {
    pub fn may_write_own(self) -> bool {
        self != EventOwnership::NotOwner
    }

    pub fn has_owner(self) -> bool {
        self != EventOwnership::NoOwner
    }
}

trait OwnedComponent: OwnerParticipant {
    type Entry: OwnerJsprop;

    fn is_scheduling_component(&self) -> bool;

    fn is_occurrence_component(&self) -> bool;

    fn owner_entries(&self) -> impl Iterator<Item = &Self::Entry>;

    fn address_entries(&self) -> impl Iterator<Item = &Self::Entry>;
}

impl OwnedComponent for ICalendarComponent {
    type Entry = ICalendarEntry;

    fn is_scheduling_component(&self) -> bool {
        self.component_type.is_scheduling_object()
    }

    fn is_occurrence_component(&self) -> bool {
        self.is_recurrence_override()
    }

    fn address_entries(&self) -> impl Iterator<Item = &ICalendarEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.name == ICalendarProperty::CalendarAddress)
    }

    fn owner_entries(&self) -> impl Iterator<Item = &ICalendarEntry> {
        let has_stated_owner = self.has_stated_owner();
        self.entries.iter().filter(move |entry| match entry.name {
            ICalendarProperty::Organizer => entry.organizer_is_participant(has_stated_owner),
            _ => entry.is_owner(),
        })
    }
}

impl OwnedComponent for ArchivedICalendarComponent {
    type Entry = ArchivedICalendarEntry;

    fn is_scheduling_component(&self) -> bool {
        self.component_type.is_scheduling_object()
    }

    fn is_occurrence_component(&self) -> bool {
        self.is_recurrence_override()
    }

    fn address_entries(&self) -> impl Iterator<Item = &ArchivedICalendarEntry> {
        self.entries
            .iter()
            .filter(|entry| matches!(entry.name, ArchivedICalendarProperty::CalendarAddress))
    }

    fn owner_entries(&self) -> impl Iterator<Item = &ArchivedICalendarEntry> {
        let has_stated_owner = self.has_stated_owner();
        self.entries.iter().filter(move |entry| match entry.name {
            ArchivedICalendarProperty::Organizer => {
                entry.organizer_is_participant(has_stated_owner)
            }
            _ => entry.is_owner(),
        })
    }
}

#[derive(Clone, Copy)]
enum OwnerPathItem {
    Key(&'static str),
    AnyKey,
}

#[derive(Clone, Copy)]
pub(crate) struct OwnerPath<'x>(&'x [OwnerPathItem]);

const PARTICIPANT_OWNER_PATH: OwnerPath<'static> = OwnerPath(&[OwnerPathItem::Key("isOwner")]);
const EVENT_OWNER_PATH: OwnerPath<'static> = OwnerPath(&[
    OwnerPathItem::Key("participants"),
    OwnerPathItem::AnyKey,
    OwnerPathItem::Key("isOwner"),
]);
const PARTICIPANT_OWNER_ROLE_PATH: OwnerPath<'static> =
    OwnerPath(&[OwnerPathItem::Key("roles"), OwnerPathItem::Key("owner")]);

trait OwnerJsprop {
    fn jsprop(&self) -> Option<(&str, &str)>;

    fn owner_address(&self) -> Option<&str>;

    fn owner_flag(&self, path: OwnerPath<'_>) -> Option<bool> {
        self.jsprop()
            .and_then(|(pointer, value)| path.value_in(pointer, value))
    }
}

impl OwnerJsprop for ICalendarEntry {
    fn jsprop(&self) -> Option<(&str, &str)> {
        if self.name != ICalendarProperty::Jsprop {
            return None;
        }
        self.parameter(&ICalendarParameterName::Jsptr)
            .and_then(|pointer| pointer.as_text())
            .zip(self.values.first().and_then(|value| value.as_text()))
    }

    fn owner_address(&self) -> Option<&str> {
        self.calendar_address()
    }
}

impl OwnerJsprop for ArchivedICalendarEntry {
    fn jsprop(&self) -> Option<(&str, &str)> {
        if !matches!(self.name, ArchivedICalendarProperty::Jsprop) {
            return None;
        }
        self.parameters(&ICalendarParameterName::Jsptr)
            .next()
            .and_then(|pointer| pointer.as_text())
            .zip(self.values.first().and_then(|value| value.as_text()))
    }

    fn owner_address(&self) -> Option<&str> {
        self.values.first().and_then(|value| value.as_text())
    }
}

pub(crate) trait OwnerParticipant {
    fn has_calendar_address(&self) -> bool;

    fn owner_flags(&self, path: OwnerPath<'static>) -> impl Iterator<Item = bool>;

    fn is_owner_participant(&self) -> bool {
        self.owner_flags(PARTICIPANT_OWNER_PATH)
            .next()
            .unwrap_or_else(|| {
                self.owner_flags(PARTICIPANT_OWNER_ROLE_PATH)
                    .any(|is_owner| is_owner)
                    && !self.has_calendar_address()
            })
    }
}

impl OwnerParticipant for ICalendarComponent {
    fn has_calendar_address(&self) -> bool {
        self.has_property(&ICalendarProperty::CalendarAddress)
    }

    fn owner_flags(&self, path: OwnerPath<'static>) -> impl Iterator<Item = bool> {
        self.entries
            .iter()
            .filter_map(move |entry| entry.owner_flag(path))
    }
}

impl OwnerParticipant for ArchivedICalendarComponent {
    fn has_calendar_address(&self) -> bool {
        self.has_property(&ICalendarProperty::CalendarAddress)
    }

    fn owner_flags(&self, path: OwnerPath<'static>) -> impl Iterator<Item = bool> {
        self.entries
            .iter()
            .filter_map(move |entry| entry.owner_flag(path))
    }
}

pub trait StoredOwnerRoles {
    fn has_owner_roles(&self) -> bool;

    fn convert_owner_roles(&mut self, max_instances: usize) -> bool;
}

impl StoredOwnerRoles for ICalendar {
    fn has_owner_roles(&self) -> bool {
        self.components.iter().any(|component| {
            component.entries.iter().any(|entry| {
                entry.name == ICalendarProperty::Attendee
                    && entry.params.iter().any(ICalendarParameter::is_owner_role)
            }) || (component.component_type == ICalendarComponentType::Participant
                && !component.has_calendar_address()
                && component
                    .owner_flags(PARTICIPANT_OWNER_ROLE_PATH)
                    .any(|is_owner| is_owner))
        })
    }

    fn convert_owner_roles(&mut self, max_instances: usize) -> bool {
        if !self.has_owner_roles() {
            return false;
        }
        let mut ical = self.clone();
        ical.detach_iana_timezones();
        let Some(mut converted) = ical
            .into_jscalendar_with::<Id, BlobId, _>(ImportOptions::new().copy_prod_id(true))
            .ok()
            .and_then(|group| {
                group
                    .into_icalendar_with(ExportOptions::new().max_expansions(max_instances))
                    .ok()
            })
        else {
            return false;
        };
        converted.add_missing_timezones();
        *self = converted;
        true
    }
}

pub(crate) trait OwnerEntry {
    fn owner_participant_id(&self) -> Option<&str>;
}

impl OwnerEntry for ICalendarEntry {
    fn owner_participant_id(&self) -> Option<&str> {
        if self.owner_flag(EVENT_OWNER_PATH) != Some(true) {
            return None;
        }
        self.parameter(&ICalendarParameterName::Jsptr)
            .and_then(|pointer| pointer.as_text())
            .map(|pointer| pointer.strip_prefix('/').unwrap_or(pointer))
            .and_then(|pointer| pointer.split('/').nth(1))
    }
}

impl OwnerPath<'_> {
    fn value_in(self, pointer: &str, value: &str) -> Option<bool> {
        let Some(OwnerPathItem::Key(first)) = self.0.first() else {
            return None;
        };
        if !pointer
            .strip_prefix('/')
            .unwrap_or(pointer)
            .starts_with(first)
        {
            return None;
        }

        let pointer = JsonPointer::<Null>::parse(pointer);
        let mut rest = self.0;
        for item in pointer.as_slice() {
            let (expected, tail) = rest.split_first()?;
            let matches = match (expected, item) {
                (OwnerPathItem::Key(name), JsonPointerItem::Key(key)) => key == name,
                (OwnerPathItem::AnyKey, JsonPointerItem::Key(_) | JsonPointerItem::Number(_)) => {
                    true
                }
                _ => false,
            };
            if !matches {
                return None;
            }
            rest = tail;
        }

        Value::<Null, Null>::parse_json(value)
            .ok()
            .and_then(|value| OwnerPath(rest).flag_in(&value))
    }

    fn flag_in(self, value: &Value<'_, Null, Null>) -> Option<bool> {
        let Some((item, rest)) = self.0.split_first() else {
            return value.as_bool();
        };
        value
            .as_object()?
            .iter()
            .filter(|(key, _)| match item {
                OwnerPathItem::Key(name) => *key == name,
                OwnerPathItem::AnyKey => true,
            })
            .filter_map(|(_, value)| OwnerPath(rest).flag_in(value))
            .max()
    }
}

const MAX_IDENTITY_CHANGES: usize = 16;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IdentityChanges {
    pub created: Vec<u32>,
    pub updated: Vec<u32>,
    pub destroyed: Vec<u32>,
    pub new_change_id: u32,
    pub has_more_changes: bool,
}

struct PendingIdentityChange {
    id: u32,
    first: ParticipantIdentityChangeType,
    last: ParticipantIdentityChangeType,
}

impl ArchivedParticipantIdentities {
    pub fn has_stale_addresses(&self, allowed: &CalendarAddresses) -> bool {
        self.identities
            .iter()
            .any(|identity| !allowed.contains(&identity.calendar_address))
    }
}

impl ParticipantIdentities {
    pub fn remove_stale_addresses(
        &mut self,
        allowed: &CalendarAddresses,
        addresses: &[String],
    ) -> bool {
        let stale = self
            .identities
            .iter()
            .filter(|identity| !allowed.contains(&identity.calendar_address))
            .map(|identity| identity.id)
            .collect::<Vec<_>>();
        let Some(&max_stale_id) = stale.iter().max() else {
            return false;
        };

        self.begin_changes();
        self.identities
            .retain(|identity| !stale.contains(&identity.id));
        for &id in &stale {
            self.record_change(id, ParticipantIdentityChangeType::Destroyed);
        }

        let mut created = false;
        if self.identities.is_empty() {
            created = true;
            for (id, email) in (max_stale_id.saturating_add(1)..).zip(addresses) {
                self.identities.push(ParticipantIdentity {
                    id,
                    name: None,
                    calendar_address: format!("{MAILTO_SCHEME}:{email}"),
                });
                self.record_change(id, ParticipantIdentityChangeType::Created);
            }
        }

        if !self
            .identities
            .iter()
            .any(|identity| identity.id == self.default)
            && let Some(first_id) = self.identities.first().map(|identity| identity.id)
        {
            self.default = first_id;
            if !created {
                self.record_change(first_id, ParticipantIdentityChangeType::Updated);
            }
        }

        true
    }

    pub fn begin_changes(&mut self) {
        self.change_id += 1;
    }

    pub fn record_change(&mut self, id: u32, change_type: ParticipantIdentityChangeType) {
        self.changes.push(ParticipantIdentityChange {
            change_id: self.change_id,
            id,
            change_type,
        });
        while self.changes.len() > MAX_IDENTITY_CHANGES {
            let Some(oldest) = self.changes.first().map(|change| change.change_id) else {
                break;
            };
            self.changes.retain(|change| change.change_id != oldest);
            self.trimmed_change_id = oldest;
        }
    }

    pub fn changes_since(&self, since: u32, max_changes: usize) -> Option<IdentityChanges> {
        if since > self.change_id || since < self.trimmed_change_id {
            return None;
        }

        let mut changes = IdentityChanges {
            new_change_id: since,
            ..Default::default()
        };
        let mut pending: Vec<PendingIdentityChange> = Vec::new();
        let mut total = 0;
        for group in self
            .changes
            .chunk_by(|a, b| a.change_id == b.change_id)
            .filter(|group| group.first().is_some_and(|change| change.change_id > since))
        {
            if total + group.len() > max_changes {
                if total == 0 {
                    return None;
                }
                changes.has_more_changes = true;
                break;
            }
            total += group.len();
            for change in group {
                match pending.iter_mut().find(|pending| pending.id == change.id) {
                    Some(pending) => pending.last = change.change_type,
                    None => pending.push(PendingIdentityChange {
                        id: change.id,
                        first: change.change_type,
                        last: change.change_type,
                    }),
                }
            }
            if let Some(change) = group.first() {
                changes.new_change_id = change.change_id;
            }
        }
        if !changes.has_more_changes {
            changes.new_change_id = self.change_id.max(changes.new_change_id);
        }

        for pending in pending {
            match (pending.first, pending.last) {
                (
                    ParticipantIdentityChangeType::Created,
                    ParticipantIdentityChangeType::Destroyed,
                ) => {}
                (ParticipantIdentityChangeType::Created, _) => changes.created.push(pending.id),
                (_, ParticipantIdentityChangeType::Destroyed) => changes.destroyed.push(pending.id),
                _ => changes.updated.push(pending.id),
            }
        }

        Some(changes)
    }

    pub fn calendar_addresses(&self, allowed: &CalendarAddresses) -> CalendarAddresses {
        let mut addresses = CalendarAddresses::default();
        for address in self
            .identities
            .iter()
            .map(|identity| CalendarAddresses::normalize(&identity.calendar_address))
        {
            if allowed.0.iter().any(|allowed| allowed == address.as_ref()) {
                addresses.push(address);
            }
        }
        addresses
    }
}

pub trait ParticipantIdentityAddresses: Sync + Send {
    fn account_identity_addresses(
        &self,
        account_id: u32,
    ) -> impl Future<Output = trc::Result<CalendarAddresses>> + Send;

    fn identity_addresses(
        &self,
        account_id: u32,
        account_info: &AccountInfo,
    ) -> impl Future<Output = trc::Result<CalendarAddresses>> + Send;
}

impl ParticipantIdentityAddresses for Server {
    async fn account_identity_addresses(&self, account_id: u32) -> trc::Result<CalendarAddresses> {
        let account_info = self
            .account_info(account_id)
            .await
            .caused_by(trc::location!())?;
        self.identity_addresses(account_id, &account_info).await
    }

    async fn identity_addresses(
        &self,
        account_id: u32,
        account_info: &AccountInfo,
    ) -> trc::Result<CalendarAddresses> {
        let allowed =
            CalendarAddresses::from_emails(account_info.addresses().iter().map(String::as_str));
        let Some(archive) = self
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                account_id,
                Collection::Principal,
                0,
                PrincipalField::ParticipantIdentities,
            ))
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(allowed);
        };

        archive
            .deserialize::<ParticipantIdentities>()
            .map(|identities| identities.calendar_addresses(&allowed))
            .caused_by(trc::location!())
    }
}

fn is_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn normalize_percent_encoding(value: &str) -> Cow<'_, str> {
    if !value.contains('%') {
        return Cow::Borrowed(value);
    }

    let mut out = Vec::with_capacity(value.len());
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            out.push(byte);
            continue;
        }
        let mut lookahead = bytes.clone();
        match (
            lookahead.next().and_then(hex_value),
            lookahead.next().and_then(hex_value),
        ) {
            (Some(high), Some(low)) => {
                bytes = lookahead;
                let decoded = (high << 4) | low;
                if decoded.is_ascii_alphanumeric() || matches!(decoded, b'-' | b'.' | b'_' | b'~') {
                    out.push(decoded);
                } else {
                    out.push(b'%');
                    out.push(hex_digit(high));
                    out.push(hex_digit(low));
                }
            }
            _ => out.push(byte),
        }
    }

    String::from_utf8(out).map_or(Cow::Borrowed(value), Cow::Owned)
}

fn hex_value(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).map(|digit| digit as u8)
}

fn hex_digit(value: u8) -> u8 {
    b"0123456789ABCDEF"
        .get(value as usize)
        .copied()
        .unwrap_or(b'0')
}

fn normalize_hierarchical_part(rest: &str) -> String {
    let path_len = rest
        .bytes()
        .take_while(|b| !matches!(b, b'?' | b'#'))
        .count();
    let (before_query, query) = rest.split_at_checked(path_len).unwrap_or((rest, ""));
    let mut out = String::with_capacity(rest.len());
    let path = if let Some(authority_and_path) = before_query.strip_prefix("//") {
        let authority_len = authority_and_path
            .bytes()
            .take_while(|b| *b != b'/')
            .count();
        let (authority, path) = authority_and_path
            .split_at_checked(authority_len)
            .unwrap_or((authority_and_path, ""));
        out.push_str("//");
        match authority.rsplit_once('@') {
            Some((user_info, host)) => {
                out.push_str(user_info);
                out.push('@');
                out.push_str(&host.to_ascii_lowercase());
            }
            None => out.push_str(&authority.to_ascii_lowercase()),
        }
        path
    } else {
        before_query
    };

    if path.starts_with('/') || rest.starts_with("//") {
        remove_dot_segments(path, &mut out);
    } else {
        out.push_str(path);
    }
    out.push_str(query);
    out
}

fn remove_dot_segments(path: &str, out: &mut String) {
    let is_absolute = path.starts_with('/');
    let mut segments = Vec::new();
    let mut has_trailing_slash = false;
    let mut iter = path.split('/');
    if is_absolute {
        iter.next();
    }
    for segment in iter {
        match segment {
            "." => has_trailing_slash = true,
            ".." => {
                segments.pop();
                has_trailing_slash = true;
            }
            segment => {
                segments.push(segment);
                has_trailing_slash = false;
            }
        }
    }

    if is_absolute {
        out.push('/');
    }
    for (idx, segment) in segments.iter().enumerate() {
        if idx > 0 {
            out.push('/');
        }
        out.push_str(segment);
    }
    if has_trailing_slash && !segments.is_empty() {
        out.push('/');
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/calendar/identity/tests.rs"]
mod tests;
