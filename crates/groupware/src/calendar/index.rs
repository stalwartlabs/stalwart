/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    ArchivedCalendar, ArchivedCalendarEvent, ArchivedCalendarPreferences, ArchivedDefaultAlert,
    ArchivedTimezone, Calendar, CalendarEvent, CalendarPreferences, DefaultAlert, Timezone,
};
use crate::{
    MetaHasher, SizeWriter,
    calendar::{
        ArchivedCalendarEventContent, ArchivedCalendarEventNotification,
        ArchivedCalendarEventNotificationContent, ArchivedChangedBy, CalendarEventContent,
        CalendarEventNotification, CalendarEventNotificationContent, ChangedBy,
        EVENT_FLOATING_START, EVENT_HAS_ALARMS, EVENT_HAS_UNBOUNDED_TODO,
        EVENT_USES_DEFAULT_ALERTS, EventPreferences, PREF_HAS_ALERTS, event::stage::EventSizeState,
        participants::ArchivedParticipantEntry, privacy::ICalendarPrivacy,
    },
    strip_mailto_scheme,
};
use ahash::AHashSet;
use calcard::icalendar::{
    ArchivedICalendar, ArchivedICalendarComponentType, ArchivedICalendarParameterValue,
    ArchivedICalendarProperty, ArchivedICalendarValue, ICalendar, ICalendarComponentType,
    ICalendarParameterValue, ICalendarProperty, ICalendarValue,
};
use common::storage::{
    dav::PresenceBits,
    index::{
        ArchivedSplitObject, IndexValue, IndexableAndSerializableObject, IndexableObject,
        SEARCH_HASH_UNCHANGED, SerializableObject, SplitObject, UniqueClaim, serialize_object,
    },
};
use nlp::language::{
    Language,
    detect::{LanguageDetector, MIN_LANGUAGE_SCORE},
};
use registry::schema::enums::StorageQuota;
use store::{
    U32_LEN,
    search::{CalendarSearchField, IndexDocument, SearchField},
    write::{ArchiveCompression, BatchBuilder, Compression, Dictionary, SearchIndex, Slot},
    xxhash_rust::xxh3,
};
use types::{
    acl::AclGrant,
    collection::SyncCollection,
    field::{CalendarEventField, CalendarNotificationField, Field},
    metadata::MetadataKinds,
};

const EVENT_HASHED_FLAGS: u16 = !PresenceBits::CALENDAR_EVENT.mask();

impl IndexableObject for Calendar {
    fn index_values(&self) -> impl Iterator<Item = IndexValue<'_>> {
        [
            IndexValue::Acl {
                value: (&self.acls).into(),
                name: self
                    .preferences
                    .first()
                    .map_or(self.name.as_str(), |p| p.name.as_str()),
            },
            IndexValue::Quota {
                used: self.size() as u32,
            },
            IndexValue::LogContainer {
                sync_collection: SyncCollection::Calendar,
            },
        ]
        .into_iter()
    }

    fn metadata_kinds(&self) -> MetadataKinds {
        Calendar::metadata_kinds(self)
    }
}

impl IndexableObject for &ArchivedCalendar {
    fn index_values(&self) -> impl Iterator<Item = IndexValue<'_>> {
        [
            IndexValue::Acl {
                value: self
                    .acls
                    .iter()
                    .map(AclGrant::from)
                    .collect::<Vec<_>>()
                    .into(),
                name: self
                    .preferences
                    .first()
                    .map_or(self.name.as_str(), |p| p.name.as_str()),
            },
            IndexValue::Quota {
                used: self.size() as u32,
            },
            IndexValue::LogContainer {
                sync_collection: SyncCollection::Calendar,
            },
        ]
        .into_iter()
    }

    fn metadata_kinds(&self) -> MetadataKinds {
        ArchivedCalendar::metadata_kinds(self)
    }
}

impl IndexableAndSerializableObject for Calendar {
    fn is_versioned() -> bool {
        true
    }
}

impl SerializableObject for Calendar {
    fn serialize_into(self, batch: &mut BatchBuilder, pending_id: Option<Slot>) -> trc::Result<()> {
        serialize_object(self, batch, pending_id)
    }
}

impl IndexableObject for CalendarEvent {
    fn index_values(&self) -> impl Iterator<Item = IndexValue<'_>> {
        [
            IndexValue::SearchIndex {
                index: SearchIndex::Calendar,
                hash: SEARCH_HASH_UNCHANGED,
            },
            IndexValue::Index {
                field: CalendarEventField::Uid.into(),
                value: self.uid.as_str().into(),
            },
            IndexValue::Quota { used: self.size },
            IndexValue::LogItem {
                sync_collection: SyncCollection::Calendar,
                prefix: None,
            },
            IndexValue::ObjectCount(StorageQuota::MaxCalendarEvents),
            self.uid_claim(),
            self.name_claim(),
        ]
        .into_iter()
    }

    fn metadata_kinds(&self) -> MetadataKinds {
        CalendarEvent::metadata_kinds(self)
    }
}

impl IndexableObject for &ArchivedCalendarEvent {
    fn index_values(&self) -> impl Iterator<Item = IndexValue<'_>> {
        self.meta_index_values().into_iter()
    }

    fn metadata_kinds(&self) -> MetadataKinds {
        ArchivedCalendarEvent::metadata_kinds(self)
    }
}

impl IndexableAndSerializableObject for CalendarEvent {
    fn is_versioned() -> bool {
        true
    }

    fn set_pending_id(&mut self, document_id: u32) -> trc::Result<()> {
        let content_hash = self.etag ^ self.meta_hash();
        self.names
            .last_mut()
            .ok_or_else(|| {
                trc::StoreEvent::UnexpectedError
                    .caused_by(trc::location!())
                    .ctx(trc::Key::Reason, "Pending calendar id requires a name.")
            })?
            .parent_id = document_id;
        self.etag = content_hash ^ self.meta_hash();
        Ok(())
    }

    fn size_hint(&self) -> usize {
        self.meta_size_hint()
    }
}

impl SplitObject for CalendarEvent {
    type Content = CalendarEventContent;
    type Context = EventSizeState;

    const CONTENT_FIELD: Field = CalendarEventField::Content.field();

    fn meta_hash(&self) -> u32 {
        let mut hasher = MetaHasher::new();
        hasher.u32(self.names.len() as u32);
        for name in &self.names {
            hasher.str(&name.name).u32(name.parent_id);
        }
        hasher
            .str(&self.uid)
            .opt_str(self.display_name.as_deref())
            .i64(self.start)
            .u32(self.duration)
            .i64(self.created)
            .i64(self.modified)
            .u32(self.size)
            .u16(self.flags & EVENT_HASHED_FLAGS)
            .opt_u32(self.schedule_tag)
            .finish()
    }

    fn set_etag(&mut self, etag: u32) {
        self.etag = etag;
    }

    fn etag_value(&self) -> u32 {
        self.etag
    }

    fn refresh_from_content(&mut self, content: &CalendarEventContent, size: EventSizeState) {
        self.uid = content
            .data
            .event
            .object_uid()
            .unwrap_or_default()
            .to_string();
        let (start, duration) = content.data.event_range().unwrap_or_default();
        self.start = start;
        self.duration = duration;
        match size {
            EventSizeState::Outdated => self.size = SizeWriter::ical(&content.data.event) as u32,
            EventSizeState::Current => debug_assert_eq!(
                self.size,
                SizeWriter::ical(&content.data.event) as u32,
                "the event changed after its size was measured"
            ),
        }
        if content.data.has_unbounded_todo() {
            self.flags |= EVENT_HAS_UNBOUNDED_TODO;
        } else {
            self.flags &= !EVENT_HAS_UNBOUNDED_TODO;
        }
        if content.data.has_floating_start() {
            self.flags |= EVENT_FLOATING_START;
        } else {
            self.flags &= !EVENT_FLOATING_START;
        }
        let alarm_flags = if content
            .preferences
            .iter()
            .any(EventPreferences::use_default_alerts)
        {
            EVENT_HAS_ALARMS | EVENT_USES_DEFAULT_ALERTS
        } else if !content.data.alarms.is_empty()
            || content.preferences.iter().any(|preferences| {
                preferences.instances.iter().any(|instance| {
                    instance.flags & PREF_HAS_ALERTS != 0 && !instance.alerts.is_empty()
                })
            })
        {
            EVENT_HAS_ALARMS
        } else {
            0
        };
        self.flags = (self.flags & !(EVENT_HAS_ALARMS | EVENT_USES_DEFAULT_ALERTS)) | alarm_flags;
        self.flags = content.data.event.privacy().apply_to_flags(self.flags);
    }

    fn full_index_values<'x>(&'x self, content: &'x CalendarEventContent) -> Vec<IndexValue<'x>> {
        vec![
            IndexValue::SearchIndex {
                index: SearchIndex::Calendar,
                hash: content
                    .hashes()
                    .chain([content.data.event_range_start() as u64])
                    .fold(0, |acc, hash| acc ^ hash),
            },
            IndexValue::Index {
                field: CalendarEventField::Uid.into(),
                value: self.uid.as_str().into(),
            },
            IndexValue::Quota { used: self.size },
            IndexValue::LogItem {
                sync_collection: SyncCollection::Calendar,
                prefix: None,
            },
            IndexValue::ObjectCount(StorageQuota::MaxCalendarEvents),
            self.uid_claim(),
            self.name_claim(),
        ]
    }
}

impl ArchivedSplitObject for ArchivedCalendarEvent {
    type ArchivedContent = ArchivedCalendarEventContent;

    const CONTENT_FIELD: Field = CalendarEventField::Content.field();

    fn meta_hash(&self) -> u32 {
        let mut hasher = MetaHasher::new();
        hasher.u32(self.names.len() as u32);
        for name in self.names.iter() {
            hasher.str(&name.name).u32(name.parent_id.to_native());
        }
        hasher
            .str(&self.uid)
            .opt_str(self.display_name.as_deref())
            .i64(self.start.to_native())
            .u32(self.duration.to_native())
            .i64(self.created.to_native())
            .i64(self.modified.to_native())
            .u32(self.size.to_native())
            .u16(self.flags.to_native() & EVENT_HASHED_FLAGS)
            .opt_u32(self.schedule_tag.as_ref().map(|tag| tag.to_native()))
            .finish()
    }

    fn etag(&self) -> u32 {
        self.etag.to_native()
    }

    fn metadata_kinds(&self) -> MetadataKinds {
        ArchivedCalendarEvent::metadata_kinds(self)
    }

    fn meta_index_values(&self) -> Vec<IndexValue<'_>> {
        vec![
            IndexValue::SearchIndex {
                index: SearchIndex::Calendar,
                hash: SEARCH_HASH_UNCHANGED,
            },
            IndexValue::Index {
                field: CalendarEventField::Uid.into(),
                value: self.uid.as_str().into(),
            },
            IndexValue::Quota {
                used: self.size.to_native(),
            },
            IndexValue::LogItem {
                sync_collection: SyncCollection::Calendar,
                prefix: None,
            },
            IndexValue::ObjectCount(StorageQuota::MaxCalendarEvents),
            self.uid_claim(),
            self.name_claim(),
        ]
    }

    fn full_index_values<'x>(
        &'x self,
        content: &'x ArchivedCalendarEventContent,
    ) -> Vec<IndexValue<'x>> {
        vec![
            IndexValue::SearchIndex {
                index: SearchIndex::Calendar,
                hash: content
                    .hashes()
                    .chain([content.data.event_range_start() as u64])
                    .fold(0, |acc, hash| acc ^ hash),
            },
            IndexValue::Index {
                field: CalendarEventField::Uid.into(),
                value: self.uid.as_str().into(),
            },
            IndexValue::Quota {
                used: self.size.to_native(),
            },
            IndexValue::LogItem {
                sync_collection: SyncCollection::Calendar,
                prefix: None,
            },
            IndexValue::ObjectCount(StorageQuota::MaxCalendarEvents),
            self.uid_claim(),
            self.name_claim(),
        ]
    }
}

impl IndexableObject for CalendarEventNotification {
    fn index_values(&self) -> impl Iterator<Item = IndexValue<'_>> {
        [
            IndexValue::Quota { used: self.size },
            IndexValue::Index {
                field: CalendarNotificationField::Created.into(),
                value: self.created.into(),
            },
            IndexValue::LogItem {
                sync_collection: SyncCollection::CalendarEventNotification,
                prefix: None,
            },
            IndexValue::ObjectCount(StorageQuota::MaxCalendarEventNotifications),
        ]
        .into_iter()
    }
}

impl IndexableObject for &ArchivedCalendarEventNotification {
    fn index_values(&self) -> impl Iterator<Item = IndexValue<'_>> {
        self.meta_index_values().into_iter()
    }
}

impl IndexableAndSerializableObject for CalendarEventNotification {
    fn is_versioned() -> bool {
        false
    }

    fn set_pending_id(&mut self, document_id: u32) -> trc::Result<()> {
        let content_hash = self.etag ^ self.meta_hash();
        self.event_id = Some(document_id);
        self.etag = content_hash ^ self.meta_hash();
        Ok(())
    }

    fn size_hint(&self) -> usize {
        self.meta_size_hint()
    }
}

impl SplitObject for CalendarEventNotification {
    type Content = CalendarEventNotificationContent;
    type Context = ();

    const CONTENT_FIELD: Field = CalendarNotificationField::Content.field();

    fn meta_hash(&self) -> u32 {
        let mut hasher = MetaHasher::new();
        match &self.changed_by {
            ChangedBy::PrincipalId(id) => {
                hasher.u16(0).u32(*id);
            }
            ChangedBy::CalendarAddress(address) => {
                hasher.u16(1).str(address);
            }
        }
        for calendar_id in &self.calendar_ids {
            hasher.u32(*calendar_id);
        }
        hasher
            .opt_u32(self.event_id)
            .i64(self.created)
            .i64(self.modified)
            .u32(self.size)
            .u16(self.flags)
            .u32(self.calendar_ids.len() as u32)
            .finish()
    }

    fn set_etag(&mut self, etag: u32) {
        self.etag = etag;
    }

    fn etag_value(&self) -> u32 {
        self.etag
    }

    fn refresh_from_content(&mut self, content: &CalendarEventNotificationContent, _ctx: ()) {
        self.size = content
            .snapshots()
            .into_iter()
            .flatten()
            .filter(|snapshot| !snapshot.components.is_empty())
            .map(SizeWriter::ical)
            .sum::<usize>() as u32;
    }

    fn full_index_values<'x>(
        &'x self,
        _content: &'x CalendarEventNotificationContent,
    ) -> Vec<IndexValue<'x>> {
        self.index_values().collect()
    }
}

impl ArchivedSplitObject for ArchivedCalendarEventNotification {
    type ArchivedContent = ArchivedCalendarEventNotificationContent;

    const CONTENT_FIELD: Field = CalendarNotificationField::Content.field();

    fn meta_hash(&self) -> u32 {
        let mut hasher = MetaHasher::new();
        match &self.changed_by {
            ArchivedChangedBy::PrincipalId(id) => {
                hasher.u16(0).u32(id.to_native());
            }
            ArchivedChangedBy::CalendarAddress(address) => {
                hasher.u16(1).str(address);
            }
        }
        for calendar_id in self.calendar_ids.iter() {
            hasher.u32(calendar_id.to_native());
        }
        hasher
            .opt_u32(self.event_id.as_ref().map(|id| id.to_native()))
            .i64(self.created.to_native())
            .i64(self.modified.to_native())
            .u32(self.size.to_native())
            .u16(self.flags.to_native())
            .u32(self.calendar_ids.len() as u32)
            .finish()
    }

    fn etag(&self) -> u32 {
        self.etag.to_native()
    }

    fn meta_index_values(&self) -> Vec<IndexValue<'_>> {
        vec![
            IndexValue::Quota {
                used: self.size.to_native(),
            },
            IndexValue::Index {
                field: CalendarNotificationField::Created.into(),
                value: self.created.to_native().into(),
            },
            IndexValue::LogItem {
                sync_collection: SyncCollection::CalendarEventNotification,
                prefix: None,
            },
            IndexValue::ObjectCount(StorageQuota::MaxCalendarEventNotifications),
        ]
    }

    fn full_index_values<'x>(
        &'x self,
        _content: &'x ArchivedCalendarEventNotificationContent,
    ) -> Vec<IndexValue<'x>> {
        self.meta_index_values()
    }
}

pub trait ICalendarObjectUid {
    fn object_uid(&self) -> Option<&str>;
}

impl ICalendarObjectUid for ICalendar {
    fn object_uid(&self) -> Option<&str> {
        self.components
            .iter()
            .filter(|component| {
                matches!(
                    component.component_type,
                    ICalendarComponentType::VEvent
                        | ICalendarComponentType::VTodo
                        | ICalendarComponentType::VJournal
                        | ICalendarComponentType::VFreebusy
                        | ICalendarComponentType::VAvailability
                )
            })
            .find_map(|component| component.uid())
    }
}

impl ICalendarObjectUid for ArchivedICalendar {
    fn object_uid(&self) -> Option<&str> {
        self.components
            .iter()
            .filter(|component| {
                matches!(
                    component.component_type,
                    ArchivedICalendarComponentType::VEvent
                        | ArchivedICalendarComponentType::VTodo
                        | ArchivedICalendarComponentType::VJournal
                        | ArchivedICalendarComponentType::VFreebusy
                        | ArchivedICalendarComponentType::VAvailability
                )
            })
            .find_map(|component| component.uid())
    }
}

impl Calendar {
    pub fn size(&self) -> usize {
        self.preferences.iter().map(|p| p.size()).sum::<usize>()
            + self.name.len()
            + std::mem::size_of::<Calendar>()
    }
}

impl ArchivedCalendar {
    pub fn size(&self) -> usize {
        self.preferences.iter().map(|p| p.size()).sum::<usize>()
            + self.name.len()
            + std::mem::size_of::<Calendar>()
    }
}

impl CalendarEvent {
    pub fn meta_size_hint(&self) -> usize {
        self.uid.len()
            + self.display_name.as_ref().map_or(0, |n| n.len())
            + self.names.iter().map(|n| n.name.len()).sum::<usize>()
            + std::mem::size_of::<CalendarEvent>()
    }
}

impl ArchivedCalendarEvent {
    pub fn event_range_end(&self) -> i64 {
        self.start
            .to_native()
            .saturating_add(self.duration.to_native() as i64)
    }

    pub fn meta_size_hint(&self) -> usize {
        self.uid.len()
            + self.display_name.as_ref().map_or(0, |n| n.len())
            + self.names.iter().map(|n| n.name.len()).sum::<usize>()
            + std::mem::size_of::<CalendarEvent>()
    }
}

impl CalendarEventNotification {
    pub fn meta_size_hint(&self) -> usize {
        (match &self.changed_by {
            ChangedBy::PrincipalId(_) => U32_LEN,
            ChangedBy::CalendarAddress(v) => v.len(),
        }) + ((self.calendar_ids.len() + self.dismissed_by.len()) * U32_LEN)
            + std::mem::size_of::<CalendarEventNotification>()
    }
}

impl ArchivedCalendarEventNotification {
    pub fn meta_size_hint(&self) -> usize {
        (match &self.changed_by {
            ArchivedChangedBy::PrincipalId(_) => U32_LEN,
            ArchivedChangedBy::CalendarAddress(v) => v.len(),
        }) + ((self.calendar_ids.len() + self.dismissed_by.len()) * U32_LEN)
            + std::mem::size_of::<CalendarEventNotification>()
    }
}

impl CalendarPreferences {
    pub fn size(&self) -> usize {
        self.name.len()
            + self.default_alerts.iter().map(|a| a.size()).sum::<usize>()
            + self.description.as_ref().map_or(0, |n| n.len())
            + self.color.as_ref().map_or(0, |n| n.len())
            + self.time_zone.size()
            + std::mem::size_of::<CalendarPreferences>()
    }
}

impl ArchivedCalendarPreferences {
    pub fn size(&self) -> usize {
        self.name.len()
            + self.default_alerts.iter().map(|a| a.size()).sum::<usize>()
            + self.description.as_ref().map_or(0, |n| n.len())
            + self.color.as_ref().map_or(0, |n| n.len())
            + self.time_zone.size()
            + std::mem::size_of::<CalendarPreferences>()
    }
}

impl Timezone {
    pub fn size(&self) -> usize {
        match self {
            Timezone::IANA(_) => 2,
            Timezone::Custom(c) => c.size(),
            Timezone::Default => 0,
        }
    }
}

impl ArchivedTimezone {
    pub fn size(&self) -> usize {
        match self {
            ArchivedTimezone::IANA(_) => 2,
            ArchivedTimezone::Custom(c) => c.size(),
            ArchivedTimezone::Default => 0,
        }
    }
}

impl DefaultAlert {
    pub fn size(&self) -> usize {
        std::mem::size_of::<DefaultAlert>() + self.id.len()
    }
}

impl ArchivedDefaultAlert {
    pub fn size(&self) -> usize {
        std::mem::size_of::<DefaultAlert>() + self.id.len()
    }
}

impl CalendarEventContent {
    pub fn hashes(&self) -> impl Iterator<Item = u64> {
        self.data
            .event
            .components
            .iter()
            .filter(|e| e.component_type.is_scheduling_object())
            .flat_map(|e| {
                e.entries.iter().filter(|e| {
                    matches!(
                        e.name,
                        ICalendarProperty::Summary
                            | ICalendarProperty::Location
                            | ICalendarProperty::Description
                            | ICalendarProperty::Categories
                            | ICalendarProperty::Comment
                            | ICalendarProperty::Attendee
                            | ICalendarProperty::Organizer
                            | ICalendarProperty::Uid
                    )
                })
            })
            .flat_map(|e| {
                e.values
                    .iter()
                    .filter_map(|v| match v {
                        ICalendarValue::Text(v) => Some(v.as_str()),
                        ICalendarValue::Uri(uri) => uri.as_str(),
                        _ => None,
                    })
                    .chain(e.params.iter().filter_map(|p| match &p.value {
                        ICalendarParameterValue::Text(v) => Some(v.as_str()),
                        ICalendarParameterValue::Uri(uri) => uri.as_str(),
                        _ => None,
                    }))
            })
            .map(|v| xxh3::xxh3_64(v.as_bytes()))
    }
}

impl ArchivedCalendarEventContent {
    pub fn hashes(&self) -> impl Iterator<Item = u64> {
        self.data
            .event
            .components
            .iter()
            .filter(|e| e.component_type.is_scheduling_object())
            .flat_map(|e| {
                e.entries.iter().filter(|e| {
                    matches!(
                        e.name,
                        ArchivedICalendarProperty::Summary
                            | ArchivedICalendarProperty::Location
                            | ArchivedICalendarProperty::Description
                            | ArchivedICalendarProperty::Categories
                            | ArchivedICalendarProperty::Comment
                            | ArchivedICalendarProperty::Attendee
                            | ArchivedICalendarProperty::Organizer
                            | ArchivedICalendarProperty::Uid
                    )
                })
            })
            .flat_map(|e| {
                e.values
                    .iter()
                    .filter_map(|v| match v {
                        ArchivedICalendarValue::Text(v) => Some(v.as_str()),
                        ArchivedICalendarValue::Uri(uri) => uri.as_str(),
                        _ => None,
                    })
                    .chain(e.params.iter().filter_map(|p| match &p.value {
                        ArchivedICalendarParameterValue::Text(v) => Some(v.as_str()),
                        ArchivedICalendarParameterValue::Uri(uri) => uri.as_str(),
                        _ => None,
                    }))
            })
            .map(|v| xxh3::xxh3_64(v.as_bytes()))
    }
}

impl ArchivedCalendarEventContent {
    pub fn index_document(
        &self,
        account_id: u32,
        document_id: u32,
        index_fields: &AHashSet<SearchField>,
        default_language: Language,
    ) -> IndexDocument {
        let mut document = IndexDocument::new(SearchIndex::Calendar)
            .with_account_id(account_id)
            .with_document_id(document_id);

        let mut detector = LanguageDetector::new();
        for component in self
            .data
            .event
            .components
            .iter()
            .filter(|e| e.component_type.is_scheduling_object())
        {
            let has_stated_owner = component.has_stated_owner();
            for entry in component.entries.iter() {
                let is_owner_attendee = entry.is_owner();
                let (is_lang, is_keyword, field) = match entry.name {
                    ArchivedICalendarProperty::Summary => (true, false, CalendarSearchField::Title),
                    ArchivedICalendarProperty::Description => {
                        (true, false, CalendarSearchField::Description)
                    }
                    ArchivedICalendarProperty::Location => {
                        (false, false, CalendarSearchField::Location)
                    }
                    ArchivedICalendarProperty::Organizer
                        if entry.organizer_is_participant(has_stated_owner) =>
                    {
                        (false, false, CalendarSearchField::Owner)
                    }
                    ArchivedICalendarProperty::Attendee => {
                        (false, false, CalendarSearchField::Attendee)
                    }
                    _ => continue,
                };
                let field = SearchField::Calendar(field);

                if index_fields.is_empty() || index_fields.contains(&field) {
                    for value in entry
                        .values
                        .iter()
                        .filter_map(|v| match v {
                            ArchivedICalendarValue::Text(v) => Some(v.as_str()),
                            ArchivedICalendarValue::Uri(uri) => uri.as_str(),
                            _ => None,
                        })
                        .chain(entry.params.iter().filter_map(|p| match &p.value {
                            ArchivedICalendarParameterValue::Text(v) => Some(v.as_str()),
                            ArchivedICalendarParameterValue::Uri(uri) => uri.as_str(),
                            _ => None,
                        }))
                    {
                        let value = strip_mailto_scheme(value);
                        let lang = if is_lang {
                            detector.detect(value, MIN_LANGUAGE_SCORE);
                            Language::Unknown
                        } else {
                            Language::None
                        };

                        if !is_keyword {
                            document.index_text(field.clone(), value, lang);
                        } else {
                            document.index_keyword(field.clone(), value);
                        }
                    }
                }
                if is_owner_attendee {
                    let field = SearchField::Calendar(CalendarSearchField::Owner);
                    if index_fields.is_empty() || index_fields.contains(&field) {
                        for value in entry.name_and_address() {
                            document.index_text(
                                field.clone(),
                                strip_mailto_scheme(value),
                                Language::None,
                            );
                        }
                    }
                }
            }
        }

        document.set_unknown_language(
            detector
                .most_frequent_language()
                .unwrap_or(default_language),
        );

        document
    }
}

impl CalendarEvent {
    fn uid_claim(&self) -> IndexValue<'static> {
        IndexValue::Claim(UniqueClaim::new(
            CalendarEventField::UidClaim.into(),
            self.uid.as_bytes(),
            self.names.iter().map(|name| name.parent_id),
        ))
    }

    fn name_claim(&self) -> IndexValue<'static> {
        IndexValue::Claim(UniqueClaim::per_container(
            CalendarEventField::NameClaim.into(),
            self.names
                .iter()
                .map(|name| (name.name.as_bytes(), name.parent_id)),
        ))
    }
}

impl ArchivedCalendarEvent {
    fn uid_claim(&self) -> IndexValue<'static> {
        IndexValue::Claim(UniqueClaim::new(
            CalendarEventField::UidClaim.into(),
            self.uid.as_bytes(),
            self.names.iter().map(|name| name.parent_id.to_native()),
        ))
    }

    fn name_claim(&self) -> IndexValue<'static> {
        IndexValue::Claim(UniqueClaim::per_container(
            CalendarEventField::NameClaim.into(),
            self.names
                .iter()
                .map(|name| (name.name.as_bytes(), name.parent_id.to_native())),
        ))
    }
}

impl ArchiveCompression for Calendar {
    const COMPRESSION: Compression = Compression::None;
}

impl ArchiveCompression for CalendarEvent {
    const COMPRESSION: Compression = Compression::None;
}

impl ArchiveCompression for CalendarEventContent {
    const COMPRESSION: Compression = Compression::Zstd(Some(Dictionary::Calendar));
}

impl ArchiveCompression for CalendarEventNotification {
    const COMPRESSION: Compression = Compression::None;
}

impl ArchiveCompression for CalendarEventNotificationContent {
    const COMPRESSION: Compression = Compression::Zstd(Some(Dictionary::Calendar));
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/calendar/index/tests.rs"]
mod tests;
