/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::download::{BlobDownload, SharedItems};
use calcard::{
    common::{
        blob::{BlobIdGenerator, BlobIdOutcome},
        export::{ExportError, ImportError},
    },
    icalendar::{
        ICalendar, ICalendarComponentType, ICalendarEntry, ICalendarParameterName,
        ICalendarProperty, ICalendarValue,
    },
    jscalendar::{
        JSCalendar, JSCalendarProperty, JSCalendarValue,
        export::ExportOptions as CalendarExportOptions, ext::JSCalendarPatch,
    },
    jscontact::{JSContact, JSContactProperty, export::ExportOptions as ContactExportOptions},
    vcard::VCard,
};
use common::{
    PROD_ID, Server, auth::AccessToken, config::groupware::GroupwareConfig,
    network::memory::MemoryReservation,
};
use encodify::base64::LENIENT;
use groupware::{
    SizeWriter,
    cache::GroupwareCache,
    calendar::{
        CalendarEventContent,
        participants::UnaddressedParticipants,
        privacy::{CachedEventPrivacy, EventPrivacy},
    },
    contact::ContactCardContent,
};
use jmap_proto::error::set::{InvalidProperty, SetError};
use jmap_tools::{Key, Map, Property, Value};
use std::{borrow::Cow, future::Future};
use store::{
    ValueKey,
    ahash::{AHashMap, AHashSet},
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{
    blob::{BlobClass, BlobId},
    blob_hash::BlobHash,
    collection::{Collection, SyncCollection},
    field::{CalendarEventField, ContactField},
    id::Id,
};

#[derive(Debug, Clone, Copy)]
pub struct EmbeddedBlobIds {
    account_id: u32,
    collection: Collection,
    document_id: u32,
}

pub struct ResolvedBlobs {
    blobs: AHashMap<BlobId, Vec<u8>>,
    _memory: Vec<MemoryReservation>,
}

pub struct EventWithIgnoredGuests<'x>(JSCalendar<'x, Id, BlobId>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventSize {
    pub bytes: usize,
    pub participants: usize,
}

pub enum EmbeddingError {
    NotFound(Vec<BlobId>),
    TooLarge { max_size: usize },
}

const MAX_EVENT_TIME_ZONES: usize = 64;

type EventMap<'x> = Map<'x, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>;
type EventValue<'x> = Value<'x, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>;
type EventExportError = SetError<JSCalendarProperty<Id>>;

pub(crate) trait ImportFailure {
    fn into_event(self) -> trc::Error;
}

trait ExportFailure {
    fn into_set_error<P: Property>(self, object: &str, format: &str) -> SetError<P>;
}

trait EventBlobs {
    fn resolve_event_blobs(
        &self,
        access_token: &AccessToken,
        js_calendar: &JSCalendar<'_, Id, BlobId>,
    ) -> impl Future<Output = trc::Result<Result<ResolvedBlobs, EventExportError>>> + Send;
}

trait EventExport {
    fn export_event(
        self,
        limits: &GroupwareConfig,
        resolver: impl FnMut(&BlobId) -> Option<Vec<u8>>,
    ) -> Result<ICalendar, EventExportError>;
}

trait EventProductId {
    fn event_prod_id(&self) -> Option<String>;
}

trait ExportedCalendar {
    fn references_more_time_zones_than(&self, max: usize) -> bool;

    fn set_prod_id(&mut self, prod_id: Option<String>);
}

struct InstanceCopies<'a, 'x> {
    event: &'a EventMap<'x>,
    instances: usize,
}

pub trait EmbeddedBlobs: Sync + Send {
    fn embedded_blob(
        &self,
        blob_id: &BlobId,
    ) -> impl Future<Output = trc::Result<Option<Vec<u8>>>> + Send;

    fn resolve_blobs<'x>(
        &self,
        access_token: &AccessToken,
        blob_ids: impl Iterator<Item = &'x BlobId> + Send,
        max_size: usize,
    ) -> impl Future<Output = trc::Result<Result<ResolvedBlobs, EmbeddingError>>> + Send;

    fn has_access_embedded_blob(
        &self,
        access_token: &AccessToken,
        account_id: u32,
        collection: u8,
        document_id: u32,
    ) -> impl Future<Output = trc::Result<bool>> + Send;
}

pub trait EmbeddedExport: Sync + Send {
    fn export_icalendar(
        &self,
        access_token: &AccessToken,
        js_calendar: JSCalendar<'_, Id, BlobId>,
    ) -> impl Future<Output = trc::Result<Result<ICalendar, EventExportError>>> + Send;

    fn export_checked_icalendar(
        &self,
        access_token: &AccessToken,
        js_calendar: JSCalendar<'_, Id, BlobId>,
        with_ignored_guests: EventWithIgnoredGuests<'_>,
    ) -> impl Future<Output = trc::Result<Result<(ICalendar, EventSize), EventExportError>>> + Send;

    fn export_vcard(
        &self,
        access_token: &AccessToken,
        js_contact: JSContact<'_, Id, BlobId>,
    ) -> impl Future<Output = trc::Result<Result<VCard, SetError<JSContactProperty<Id>>>>> + Send;
}

impl EmbeddedBlobIds {
    pub fn new(account_id: u32, collection: Collection, document_id: u32) -> Self {
        EmbeddedBlobIds {
            account_id,
            collection,
            document_id,
        }
    }

    fn blob_id(&self, data: &[u8]) -> BlobId {
        BlobId::new(
            BlobHash::generate(data),
            BlobClass::Embedded {
                account_id: self.account_id,
                collection: self.collection.into(),
                document_id: self.document_id,
            },
        )
    }
}

impl BlobIdGenerator<BlobId> for EmbeddedBlobIds {
    fn blob_id(&mut self, data: Vec<u8>, _: Option<&str>) -> BlobIdOutcome<BlobId> {
        BlobIdOutcome::Generated(EmbeddedBlobIds::blob_id(self, &data))
    }
}

impl<'x> EventWithIgnoredGuests<'x> {
    pub fn new(js_calendar: JSCalendar<'x, Id, BlobId>) -> Self {
        EventWithIgnoredGuests(js_calendar)
    }

    fn check(
        self,
        blobs: &ResolvedBlobs,
        limits: &GroupwareConfig,
    ) -> Result<EventSize, EventExportError> {
        self.0
            .export_event(limits, |blob_id| blobs.get(blob_id).map(<[u8]>::to_vec))
            .map(|ical| EventSize::of(&ical))
    }
}

impl EventSize {
    fn of(ical: &ICalendar) -> Self {
        EventSize {
            bytes: SizeWriter::ical(ical),
            participants: ical.max_participants_per_component(),
        }
    }

    fn beyond(self, stored: EventSize) -> Self {
        EventSize {
            bytes: self.bytes.saturating_sub(stored.bytes),
            participants: self.participants.saturating_sub(stored.participants),
        }
    }
}

impl ResolvedBlobs {
    fn get(&self, blob_id: &BlobId) -> Option<&[u8]> {
        self.blobs.get(blob_id).map(Vec::as_slice)
    }

    pub fn take(&mut self, blob_id: &BlobId) -> Option<Vec<u8>> {
        self.blobs.remove(blob_id)
    }

    fn size<'x>(&self, blob_ids: impl Iterator<Item = &'x BlobId>) -> usize {
        blob_ids
            .filter_map(|blob_id| self.blobs.get(blob_id))
            .map(Vec::len)
            .fold(0, usize::saturating_add)
    }

    fn value_size(&self, value: &EventValue<'_>) -> usize {
        match value {
            Value::Element(JSCalendarValue::BlobId(blob_id)) => {
                self.blobs.get(blob_id).map_or(0, Vec::len)
            }
            Value::Str(text) => data_uri_size(text),
            Value::Array(values) => values
                .iter()
                .map(|value| self.value_size(value))
                .fold(0, usize::saturating_add),
            Value::Object(object) => object
                .values()
                .map(|value| self.value_size(value))
                .fold(0, usize::saturating_add),
            _ => 0,
        }
    }
}

impl<'a, 'x> InstanceCopies<'a, 'x> {
    fn of(js_calendar: &'a JSCalendar<'x, Id, BlobId>) -> Vec<Self> {
        js_calendar
            .0
            .as_object_and_get(&Key::Property(JSCalendarProperty::Entries))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .filter_map(|event| {
                let instances = event
                    .get(&Key::Property(JSCalendarProperty::RecurrenceOverrides))
                    .and_then(Value::as_object)?
                    .values()
                    .filter(|patch| patch.is_instance_patch())
                    .count();
                (instances > 0).then_some(InstanceCopies { event, instances })
            })
            .collect()
    }

    fn size(&self, resolved: &ResolvedBlobs) -> usize {
        self.event
            .iter()
            .filter(|(key, _)| {
                !matches!(key, Key::Property(JSCalendarProperty::RecurrenceOverrides))
            })
            .map(|(_, value)| resolved.value_size(value))
            .fold(0, usize::saturating_add)
            .saturating_mul(self.instances)
    }
}

impl EmbeddedBlobs for Server {
    async fn embedded_blob(&self, blob_id: &BlobId) -> trc::Result<Option<Vec<u8>>> {
        let BlobClass::Embedded {
            account_id,
            collection,
            document_id,
        } = blob_id.class
        else {
            return Ok(None);
        };

        match Collection::from(collection) {
            Collection::CalendarEvent => {
                let Some(archive) = self
                    .store()
                    .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                        account_id,
                        Collection::CalendarEvent,
                        document_id,
                        CalendarEventField::Content,
                    ))
                    .await
                    .caused_by(trc::location!())?
                else {
                    return Ok(None);
                };
                let content = archive
                    .unarchive::<CalendarEventContent>()
                    .caused_by(trc::location!())?;

                Ok(matching_binary(
                    content.unfiltered().event.blob_binaries(),
                    &blob_id.hash,
                ))
            }
            Collection::ContactCard => {
                let Some(archive) = self
                    .store()
                    .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                        account_id,
                        Collection::ContactCard,
                        document_id,
                        ContactField::Content,
                    ))
                    .await
                    .caused_by(trc::location!())?
                else {
                    return Ok(None);
                };
                let content = archive
                    .unarchive::<ContactCardContent>()
                    .caused_by(trc::location!())?;

                Ok(matching_binary(content.card.blob_binaries(), &blob_id.hash))
            }
            _ => Ok(None),
        }
    }

    async fn resolve_blobs<'x>(
        &self,
        access_token: &AccessToken,
        blob_ids: impl Iterator<Item = &'x BlobId> + Send,
        max_size: usize,
    ) -> trc::Result<Result<ResolvedBlobs, EmbeddingError>> {
        let mut resolved = AHashMap::new();
        let mut resolved_memory = Vec::new();
        let mut resolved_size = 0usize;
        let mut not_found = Vec::new();
        for blob_id in blob_ids {
            if resolved.contains_key(blob_id) || not_found.contains(blob_id) {
                continue;
            }
            match self.blob_download(blob_id, access_token).await? {
                Some(data) if !data.is_empty() => {
                    resolved_size = resolved_size.saturating_add(data.len());
                    if resolved_size > max_size {
                        return Ok(Err(EmbeddingError::TooLarge { max_size }));
                    }
                    let (data, memory) = data.into_parts();
                    resolved.insert(blob_id.clone(), data);
                    resolved_memory.push(memory);
                }
                _ => not_found.push(blob_id.clone()),
            }
        }

        Ok(if not_found.is_empty() {
            Ok(ResolvedBlobs {
                blobs: resolved,
                _memory: resolved_memory,
            })
        } else {
            Err(EmbeddingError::NotFound(not_found))
        })
    }

    async fn has_access_embedded_blob(
        &self,
        access_token: &AccessToken,
        account_id: u32,
        collection: u8,
        document_id: u32,
    ) -> trc::Result<bool> {
        let collection @ (Collection::CalendarEvent | Collection::ContactCard) =
            Collection::from(collection)
        else {
            return Ok(false);
        };
        let resources = self
            .fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::from(collection),
            )
            .await
            .caused_by(trc::location!())?;
        let Some(resource) = resources.item_by_id(document_id) else {
            return Ok(false);
        };

        Ok(if access_token.is_member(account_id) {
            true
        } else {
            resources.is_shared_item_readable(resource, access_token)
                && (collection == Collection::ContactCard
                    || resource
                        .event_privacy()
                        .is_some_and(EventPrivacy::is_public))
        })
    }
}

impl EventBlobs for Server {
    async fn resolve_event_blobs(
        &self,
        access_token: &AccessToken,
        js_calendar: &JSCalendar<'_, Id, BlobId>,
    ) -> trc::Result<Result<ResolvedBlobs, EventExportError>> {
        let max_instances = self.core.groupware.max_ical_instances;
        let instance_copies = InstanceCopies::of(js_calendar);
        if instance_copies
            .iter()
            .map(|copies| copies.instances)
            .sum::<usize>()
            > max_instances
        {
            return Ok(Err(SetError::invalid_properties()
                .with_property(JSCalendarProperty::RecurrenceOverrides)
                .with_description(format!(
                    "An event cannot have more than {max_instances} recurrence overrides."
                ))));
        }

        let max_size = self.core.groupware.max_ical_size;
        let resolved = match self
            .resolve_blobs(access_token, js_calendar.blob_ids(), max_size)
            .await?
        {
            Ok(resolved) => resolved,
            Err(err) => return Ok(Err(err.into())),
        };
        Ok(
            if instance_copies
                .iter()
                .map(|copies| copies.size(&resolved))
                .fold(resolved.size(js_calendar.blob_ids()), usize::saturating_add)
                > max_size
            {
                Err(EmbeddingError::TooLarge { max_size }.into())
            } else {
                Ok(resolved)
            },
        )
    }
}

impl EventExport for JSCalendar<'_, Id, BlobId> {
    fn export_event(
        self,
        limits: &GroupwareConfig,
        resolver: impl FnMut(&BlobId) -> Option<Vec<u8>>,
    ) -> Result<ICalendar, EventExportError> {
        let prod_id = self.event_prod_id();
        let (mut ical, rejected_patches) = self
            .into_icalendar_with_report(
                CalendarExportOptions::new()
                    .max_expansions(limits.max_ical_instances)
                    .max_embedded_size(limits.max_ical_size)
                    .max_output_size(limits.max_ical_size)
                    .with_blob_resolver(resolver),
            )
            .map_err(|err| err.into_set_error("calendar event", "iCalendar"))?;
        if let Some(rejected) = rejected_patches.into_iter().next() {
            return Err(ExportError::InvalidPatch {
                recurrence_id: rejected.recurrence_id,
                pointer: rejected.pointer,
            }
            .into_set_error("calendar event", "iCalendar"));
        }
        if ical.references_more_time_zones_than(MAX_EVENT_TIME_ZONES) {
            return Err(SetError::invalid_properties()
                .with_property(JSCalendarProperty::TimeZone)
                .with_description(format!(
                    "An event cannot reference more than {MAX_EVENT_TIME_ZONES} time zones."
                )));
        }
        ical.set_prod_id(prod_id);
        ical.add_missing_timezones();

        assert_embedded_size(
            ical.embedded_size(),
            ical,
            limits.max_attachments_size,
            "attachments",
        )
    }
}

impl EmbeddedExport for Server {
    async fn export_icalendar(
        &self,
        access_token: &AccessToken,
        js_calendar: JSCalendar<'_, Id, BlobId>,
    ) -> trc::Result<Result<ICalendar, EventExportError>> {
        Ok(
            match self.resolve_event_blobs(access_token, &js_calendar).await? {
                Ok(mut blobs) => {
                    js_calendar.export_event(&self.core.groupware, |blob_id| blobs.take(blob_id))
                }
                Err(err) => Err(err),
            },
        )
    }

    async fn export_checked_icalendar(
        &self,
        access_token: &AccessToken,
        js_calendar: JSCalendar<'_, Id, BlobId>,
        with_ignored_guests: EventWithIgnoredGuests<'_>,
    ) -> trc::Result<Result<(ICalendar, EventSize), EventExportError>> {
        let limits = &self.core.groupware;
        let mut blobs = match self
            .resolve_event_blobs(access_token, &with_ignored_guests.0)
            .await?
        {
            Ok(blobs) => blobs,
            Err(err) => return Ok(Err(err)),
        };
        Ok(with_ignored_guests
            .check(&blobs, limits)
            .and_then(|checked| {
                let ical = js_calendar.export_event(limits, |blob_id| blobs.take(blob_id))?;
                let ignored = checked.beyond(EventSize::of(&ical));
                Ok((ical, ignored))
            }))
    }

    async fn export_vcard(
        &self,
        access_token: &AccessToken,
        js_contact: JSContact<'_, Id, BlobId>,
    ) -> trc::Result<Result<VCard, SetError<JSContactProperty<Id>>>> {
        let max_size = self.core.groupware.max_vcard_size;
        let mut resolved = match self
            .resolve_blobs(access_token, js_contact.blob_ids(), max_size)
            .await?
        {
            Ok(resolved) => resolved,
            Err(err) => return Ok(Err(err.into())),
        };
        if resolved.size(js_contact.blob_ids()) > max_size {
            return Ok(Err(EmbeddingError::TooLarge { max_size }.into()));
        }

        let card = match js_contact.into_vcard_with(
            ContactExportOptions::new()
                .max_embedded_size(max_size)
                .max_output_size(max_size)
                .with_blob_resolver(|blob_id: &BlobId| resolved.take(blob_id)),
        ) {
            Ok(card) => card,
            Err(err) => return Ok(Err(err.into_set_error("contact", "vCard"))),
        };

        Ok(assert_embedded_size(
            card.embedded_size(),
            card,
            self.core.groupware.max_media_size,
            "media",
        ))
    }
}

impl<P: Property> From<EmbeddingError> for SetError<P> {
    fn from(err: EmbeddingError) -> Self {
        match err {
            EmbeddingError::NotFound(not_found) => SetError::invalid_properties().with_description(
                unresolved_description(not_found.iter().map(BlobId::to_string)),
            ),
            EmbeddingError::TooLarge { max_size } => {
                SetError::too_large().with_description(format!(
                    "The embedded binaries exceed the maximum object size of {max_size} bytes."
                ))
            }
        }
    }
}

impl ExportFailure for ExportError {
    fn into_set_error<P: Property>(self, object: &str, format: &str) -> SetError<P> {
        match self {
            ExportError::EmbeddedSizeExceeded { max } => SetError::too_large().with_description(
                format!("The embedded binaries exceed the maximum object size of {max} bytes."),
            ),
            ExportError::OutputSizeExceeded { max } => SetError::too_large().with_description(
                format!("The {format} exceeds the maximum size of {max} bytes."),
            ),
            ExportError::UnresolvedBlob { blob_id } => {
                SetError::invalid_properties().with_description(unresolved_description([blob_id]))
            }
            ExportError::InvalidPatch {
                recurrence_id,
                pointer,
            } => SetError::invalid_properties()
                .with_property(InvalidProperty::Path(vec![
                    Key::Owned("recurrenceOverrides".to_string()),
                    Key::Owned(escape_pointer_token(recurrence_id)),
                    Key::Owned(escape_pointer_token(pointer)),
                ]))
                .with_description(
                    "The patch object could not be applied to the recurrence override.",
                ),
            err => SetError::invalid_properties()
                .with_description(format!("Failed to convert {object} to {format}: {err}.")),
        }
    }
}

impl ImportFailure for ImportError {
    fn into_event(self) -> trc::Error {
        trc::StoreEvent::UnexpectedError
            .caused_by(trc::location!())
            .reason(self)
            .details("Failed to generate a blob id for an embedded binary.")
    }
}

impl EventProductId for JSCalendar<'_, Id, BlobId> {
    fn event_prod_id(&self) -> Option<String> {
        self.0
            .as_object_and_get(&Key::Property(JSCalendarProperty::Entries))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|event| event.as_object_and_get(&Key::Property(JSCalendarProperty::ProdId)))
            .find_map(Value::as_str)
            .map(Cow::into_owned)
    }
}

impl ExportedCalendar for ICalendar {
    fn references_more_time_zones_than(&self, max: usize) -> bool {
        let mut tz_ids = AHashSet::with_capacity(4);
        self.components
            .iter()
            .filter(|component| {
                !matches!(
                    component.component_type,
                    ICalendarComponentType::VTimezone
                        | ICalendarComponentType::Standard
                        | ICalendarComponentType::Daylight
                )
            })
            .flat_map(|component| &component.entries)
            .flat_map(|entry| &entry.params)
            .filter(|param| param.name == ICalendarParameterName::Tzid)
            .filter_map(|param| param.value.as_text())
            .any(|tz_id| tz_ids.insert(tz_id) && tz_ids.len() > max)
    }

    fn set_prod_id(&mut self, prod_id: Option<String>) {
        let Some(root) = self
            .components
            .first_mut()
            .filter(|root| root.component_type == ICalendarComponentType::VCalendar)
        else {
            return;
        };
        match root.property_mut(&ICalendarProperty::Prodid) {
            Some(entry) => {
                if let Some(prod_id) = prod_id {
                    entry.values = [ICalendarValue::Text(prod_id)].into();
                }
            }
            None => root.entries.push(
                ICalendarEntry::new(ICalendarProperty::Prodid)
                    .with_value(prod_id.unwrap_or_else(|| PROD_ID.to_string())),
            ),
        }
    }
}

fn unresolved_description(blob_ids: impl IntoIterator<Item = String>) -> String {
    let mut description =
        String::from("The following blobIds do not exist or are not accessible: ");
    for (pos, blob_id) in blob_ids.into_iter().enumerate() {
        if pos > 0 {
            description.push_str(", ");
        }
        description.push_str(&blob_id);
    }
    description.push('.');
    description
}

fn matching_binary<'x>(
    mut binaries: impl Iterator<Item = &'x [u8]>,
    hash: &BlobHash,
) -> Option<Vec<u8>> {
    binaries
        .find(|data| &BlobHash::generate(data) == hash)
        .map(<[u8]>::to_vec)
}

fn escape_pointer_token(token: String) -> String {
    if !token.contains(['~', '/']) {
        return token;
    }
    let mut escaped = String::with_capacity(token.len() + 8);
    for ch in token.chars() {
        match ch {
            '~' => escaped.push_str("~0"),
            '/' => escaped.push_str("~1"),
            ch => escaped.push(ch),
        }
    }
    escaped
}

fn data_uri_size(text: &str) -> usize {
    let Some((header, data)) = text.split_once(',').filter(|(header, _)| {
        header
            .as_bytes()
            .get(..5)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"data:"))
    }) else {
        return 0;
    };

    if header
        .rsplit_once(';')
        .is_some_and(|(_, encoding)| encoding.eq_ignore_ascii_case("base64"))
    {
        LENIENT.decoded_len(data).unwrap_or_default()
    } else {
        data.len()
    }
}

fn assert_embedded_size<T, P: Property>(
    size: usize,
    object: T,
    max_size: usize,
    kind: &str,
) -> Result<T, SetError<P>> {
    if max_size == 0 || size <= max_size {
        Ok(object)
    } else {
        Err(SetError::too_large().with_description(format!(
            "The size of the embedded {kind} ({size} bytes) exceeds the maximum of {max_size} bytes."
        )))
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap/src/blob/embedded/tests.rs"]
mod tests;
