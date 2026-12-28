/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use calcard::icalendar::{
    ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarParameter,
    ICalendarParameterName, ICalendarParameterValue, ICalendarProperty, ICalendarValue, Uri,
};
use smallvec::SmallVec;
use std::borrow::Cow;

pub const MAX_EVENT_FILES: usize = 256;

const FNV_OFFSET: u32 = 0x811c_9dc5;
const FNV_PRIME: u32 = 0x0100_0193;
const FIELD_SEPARATOR: u8 = 0xff;
const MAX_ATTACHMENTS: usize = u16::MAX as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventAttachment<'x> {
    pub index: u16,
    pub name: Option<&'x str>,
    pub content_type: Option<&'x str>,
    pub data: &'x [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EventAttachmentRef {
    pub index: u16,
    pub fingerprint: u32,
}

#[derive(Debug, Clone)]
pub struct NewEventAttachment<'x> {
    pub name: &'x str,
    pub content_type: Option<&'x str>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachError {
    NoMaster,
    NotFound,
    TooMany,
}

impl EventAttachment<'_> {
    pub fn fingerprint(&self) -> u32 {
        fingerprint(self.name, self.content_type, self.data.len())
    }

    pub fn reference(&self) -> EventAttachmentRef {
        EventAttachmentRef {
            index: self.index,
            fingerprint: self.fingerprint(),
        }
    }
}

pub fn event_attachments(ical: &ICalendar) -> impl Iterator<Item = EventAttachment<'_>> {
    master(ical)
        .into_iter()
        .flat_map(|component| component.entries.iter().filter_map(attachment_of))
        .take(MAX_ATTACHMENTS)
        .enumerate()
        .filter_map(|(index, (name, content_type, data))| {
            Some(EventAttachment {
                index: u16::try_from(index).ok()?,
                name,
                content_type,
                data,
            })
        })
}

pub fn has_event_attachments(ical: &ICalendar) -> bool {
    master(ical).is_some_and(|component| {
        component
            .entries
            .iter()
            .any(|entry| attachment_of(entry).is_some())
    })
}

pub fn find_event_attachment(
    ical: &ICalendar,
    target: EventAttachmentRef,
) -> Option<EventAttachment<'_>> {
    let mut first = None;
    for attachment in event_attachments(ical) {
        if attachment.fingerprint() == target.fingerprint {
            if attachment.index == target.index {
                return Some(attachment);
            }
            first.get_or_insert(attachment);
        }
    }
    first
}

pub fn add_event_attachment(
    ical: &mut ICalendar,
    attachment: NewEventAttachment<'_>,
) -> Result<EventAttachmentRef, AttachError> {
    let mut references = add_event_attachments(ical, [attachment])?;
    references.pop().ok_or(AttachError::NoMaster)
}

pub fn add_event_attachments<'x>(
    ical: &mut ICalendar,
    attachments: impl IntoIterator<Item = NewEventAttachment<'x>>,
) -> Result<Vec<EventAttachmentRef>, AttachError> {
    let attachments = attachments.into_iter();
    let existing = event_attachments(ical).count();
    let component = master_mut(ical).ok_or(AttachError::NoMaster)?;
    let mut references = Vec::with_capacity(attachments.size_hint().0.min(MAX_EVENT_FILES));
    for (index, attachment) in (existing..).zip(attachments) {
        let index = u16::try_from(index)
            .ok()
            .filter(|index| usize::from(*index) < MAX_ATTACHMENTS)
            .ok_or(AttachError::TooMany)?;
        let (entry, fingerprint) = attachment_entry(attachment);
        component.entries.push(entry);
        references.push(EventAttachmentRef { index, fingerprint });
    }
    Ok(references)
}

pub fn replace_event_attachments<'x>(
    ical: &mut ICalendar,
    attachments: impl IntoIterator<Item = NewEventAttachment<'x>>,
) -> Result<(), AttachError> {
    let component = master_mut(ical).ok_or(AttachError::NoMaster)?;
    component
        .entries
        .retain(|entry| attachment_of(entry).is_none());
    for (index, attachment) in attachments.into_iter().enumerate() {
        if index >= MAX_ATTACHMENTS {
            return Err(AttachError::TooMany);
        }
        component.entries.push(attachment_entry(attachment).0);
    }
    Ok(())
}

fn attachment_entry(attachment: NewEventAttachment<'_>) -> (ICalendarEntry, u32) {
    let name = Some(printable(attachment.name)).filter(|name| !name.is_empty());
    let content_type = attachment.content_type.and_then(media_type);
    let fingerprint = fingerprint(name.as_deref(), content_type, attachment.data.len());
    let mut params = Vec::with_capacity(2);
    if let Some(content_type) = content_type {
        params.push(ICalendarParameter::fmttype(content_type.to_string()));
    }
    if let Some(name) = name {
        params.push(ICalendarParameter::filename(name.into_owned()));
    }
    (
        ICalendarEntry {
            name: ICalendarProperty::Attach,
            params,
            values: SmallVec::from([ICalendarValue::Binary(attachment.data)]),
        },
        fingerprint,
    )
}

pub fn media_type(value: &str) -> Option<&str> {
    Some(value.split_once(';').map_or(value, |(mime, _)| mime).trim())
        .filter(|mime| is_mime_type(mime))
}

pub fn is_mime_type(value: &str) -> bool {
    value
        .split_once('/')
        .is_some_and(|(kind, subtype)| is_token(kind) && is_token(subtype))
}

fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&byte))
}

fn printable(value: &str) -> Cow<'_, str> {
    if value.chars().any(char::is_control) {
        Cow::Owned(value.chars().filter(|ch| !ch.is_control()).collect())
    } else {
        Cow::Borrowed(value)
    }
}

pub fn remove_event_attachment(
    ical: &mut ICalendar,
    target: EventAttachmentRef,
) -> Result<(), AttachError> {
    let index = find_event_attachment(ical, target)
        .map(|attachment| usize::from(attachment.index))
        .ok_or(AttachError::NotFound)?;
    let component = master_mut(ical).ok_or(AttachError::NoMaster)?;
    let position = component
        .entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| attachment_of(entry).is_some())
        .nth(index)
        .map(|(position, _)| position)
        .ok_or(AttachError::NotFound)?;
    component.entries.remove(position);
    Ok(())
}

fn is_master(component: &ICalendarComponent) -> bool {
    matches!(
        component.component_type,
        ICalendarComponentType::VEvent | ICalendarComponentType::VTodo
    ) && !component.is_recurrence_override()
}

fn master(ical: &ICalendar) -> Option<&ICalendarComponent> {
    ical.components
        .iter()
        .find(|component| is_master(component))
}

fn master_mut(ical: &mut ICalendar) -> Option<&mut ICalendarComponent> {
    ical.components
        .iter_mut()
        .find(|component| is_master(component))
}

fn attachment_of(entry: &ICalendarEntry) -> Option<(Option<&str>, Option<&str>, &[u8])> {
    if entry.name != ICalendarProperty::Attach {
        return None;
    }
    let (data, uri_type) = match entry.values.first()? {
        ICalendarValue::Binary(data) => (data.as_slice(), None),
        ICalendarValue::Uri(Uri::Data(data)) => {
            (data.data.as_slice(), data.content_type.as_deref())
        }
        _ => return None,
    };
    let text = |name: ICalendarParameterName| {
        entry
            .params
            .iter()
            .find(|param| param.name == name)
            .and_then(|param| match &param.value {
                ICalendarParameterValue::Text(text) if !text.is_empty() => Some(text.as_str()),
                _ => None,
            })
    };
    Some((
        text(ICalendarParameterName::Filename),
        text(ICalendarParameterName::Fmttype).or(uri_type),
        data,
    ))
}

fn fingerprint(name: Option<&str>, content_type: Option<&str>, len: usize) -> u32 {
    let feed = |hash: u32, bytes: &[u8]| {
        bytes.iter().fold(hash, |hash, byte| {
            (hash ^ u32::from(*byte)).wrapping_mul(FNV_PRIME)
        })
    };
    let mut hash = feed(FNV_OFFSET, name.unwrap_or_default().as_bytes());
    hash = feed(hash, &[FIELD_SEPARATOR]);
    hash = content_type
        .unwrap_or_default()
        .bytes()
        .fold(hash, |hash, byte| {
            (hash ^ u32::from(byte.to_ascii_lowercase())).wrapping_mul(FNV_PRIME)
        });
    hash = feed(hash, &[FIELD_SEPARATOR]);
    feed(hash, &u64::try_from(len).unwrap_or(u64::MAX).to_le_bytes())
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/exchange-proto/src/convert/ical/attach/tests.rs"]
mod tests;
