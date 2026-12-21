/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use bytes::Bytes;
use calcard::icalendar::ICalendar;
use exchange_proto::{
    convert::{
        ical::{
            AttachError, EventAttachment, MAX_EVENT_FILES, NewEventAttachment, event_attachments,
            is_exception, media_type, replace_event_attachments,
        },
        model::{AttachData, Attachment, MessageContent, PropBag},
        tags::attach_method,
    },
    mapi::prop::{OwnedPropValue, PropKey, PropKeyRef, PropTag, tags},
};
use std::{
    collections::HashSet,
    hash::{Hash, Hasher},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileData {
    Included,
    Omitted,
}

#[derive(Debug, Clone, Copy)]
struct FileRow<'x> {
    name: Option<&'x str>,
    content_type: Option<&'x str>,
    data: &'x [u8],
}

impl<'x> From<EventAttachment<'x>> for FileRow<'x> {
    fn from(attachment: EventAttachment<'x>) -> Self {
        FileRow {
            name: attachment.name,
            content_type: attachment.content_type.and_then(media_type),
            data: attachment.data,
        }
    }
}

impl FileRow<'_> {
    fn printable_name(&self) -> impl Iterator<Item = char> + '_ {
        self.name
            .into_iter()
            .flat_map(str::chars)
            .filter(|ch| !ch.is_control())
    }
}

impl PartialEq for FileRow<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.content_type == other.content_type
            && self.data == other.data
            && self.printable_name().eq(other.printable_name())
    }
}

impl Eq for FileRow<'_> {}

impl Hash for FileRow<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.content_type.hash(state);
        self.data.hash(state);
        for ch in self.printable_name() {
            ch.hash(state);
        }
    }
}

impl<'x> FileRow<'x> {
    fn of(attachment: &'x Attachment) -> Option<Self> {
        let props = &attachment.props;
        if !matches!(
            props.get_any(PropKeyRef::Tag(tags::ATTACH_METHOD.id())),
            Some(OwnedPropValue::I32(attach_method::BY_VALUE))
        ) || matches!(
            props.get_any(PropKeyRef::Tag(tags::ATTACHMENT_HIDDEN.id())),
            Some(OwnedPropValue::Bool(true))
        ) || props.text(tags::ATTACH_CONTENT_ID.id()).is_some()
        {
            return None;
        }
        let data = file_data(attachment)?;
        let text = |tag: PropTag| props.text(tag.id()).filter(|text| !text.is_empty());
        Some(FileRow {
            name: text(tags::ATTACH_LONG_FILENAME)
                .or_else(|| text(tags::ATTACH_FILENAME))
                .or_else(|| text(tags::DISPLAY_NAME)),
            content_type: text(tags::ATTACH_MIME_TAG).and_then(media_type),
            data,
        })
    }

    fn attachment(self, data: FileData) -> Attachment {
        let mut props = PropBag::new();
        props.set(
            PropKey::tag(tags::ATTACH_METHOD.id()),
            OwnedPropValue::I32(attach_method::BY_VALUE),
        );
        if let Some(name) = self.name {
            let name: Box<str> = name.into();
            for tag in [tags::ATTACH_FILENAME, tags::DISPLAY_NAME] {
                props.set(
                    PropKey::tag(tag.id()),
                    OwnedPropValue::Unicode(name.clone()),
                );
            }
            if let Some((_, extension)) = name.rsplit_once('.').filter(|(stem, _)| !stem.is_empty())
            {
                props.set(
                    PropKey::tag(tags::ATTACH_EXTENSION.id()),
                    OwnedPropValue::Unicode(format!(".{extension}").into()),
                );
            }
            props.set(
                PropKey::tag(tags::ATTACH_LONG_FILENAME.id()),
                OwnedPropValue::Unicode(name),
            );
        }
        if let Some(content_type) = self.content_type {
            props.set(
                PropKey::tag(tags::ATTACH_MIME_TAG.id()),
                OwnedPropValue::Unicode(content_type.into()),
            );
        }
        props.set(
            PropKey::tag(tags::ATTACH_SIZE.id()),
            OwnedPropValue::I32(i32::try_from(self.data.len()).unwrap_or(i32::MAX)),
        );
        let data = match data {
            FileData::Included => AttachData::Bytes(Bytes::copy_from_slice(self.data)),
            FileData::Omitted => AttachData::None,
        };
        Attachment { props, data }
    }
}

pub(super) fn file_data(attachment: &Attachment) -> Option<&[u8]> {
    match (
        &attachment.data,
        attachment
            .props
            .get_any(PropKeyRef::Tag(tags::ATTACH_DATA_BINARY.id())),
    ) {
        (AttachData::Bytes(bytes), _) => Some(bytes),
        (AttachData::None, Some(OwnedPropValue::Binary(bytes))) => Some(bytes),
        (AttachData::None, _) => Some(&[]),
        (AttachData::Deferred(_) | AttachData::Embedded(_), _) => None,
    }
}

pub fn push_event_files(content: &mut MessageContent, ical: &ICalendar, data: FileData) {
    content.attachments.extend(
        event_attachments(ical).map(|attachment| FileRow::from(attachment).attachment(data)),
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesError {
    TooBig,
    OccurrenceFile,
}

pub struct StagedFiles<'x> {
    rows: Vec<FileRow<'x>>,
}

fn file_rows(content: &MessageContent) -> impl Iterator<Item = FileRow<'_>> {
    content.attachments.iter().filter_map(FileRow::of)
}

impl<'x> StagedFiles<'x> {
    pub fn of(staged: &'x MessageContent, max_bytes: usize) -> Result<Self, FilesError> {
        let mut rows = Vec::new();
        let mut total = 0usize;
        for row in file_rows(staged) {
            total = total.saturating_add(row.data.len());
            if rows.len() >= MAX_EVENT_FILES || total > max_bytes {
                return Err(FilesError::TooBig);
            }
            rows.push(row);
        }
        Ok(StagedFiles { rows })
    }

    pub fn check_occurrences(
        &self,
        staged: &MessageContent,
        stored: Option<&MessageContent>,
    ) -> Result<(), FilesError> {
        let mut exceptions = staged
            .attachments
            .iter()
            .filter(|attachment| is_exception(attachment))
            .filter_map(|attachment| match &attachment.data {
                AttachData::Embedded(exception) => Some(exception),
                _ => None,
            })
            .peekable();
        if exceptions.peek().is_none() {
            return Ok(());
        }
        let series: HashSet<FileRow<'_>> = self
            .rows
            .iter()
            .copied()
            .chain(stored.into_iter().flat_map(file_rows))
            .collect();
        for exception in exceptions {
            if file_rows(exception).any(|row| !series.contains(&row)) {
                return Err(FilesError::OccurrenceFile);
            }
        }
        Ok(())
    }

    pub fn changed_from(&self, stored: &MessageContent) -> bool {
        !self.rows.iter().copied().eq(file_rows(stored))
    }

    pub fn apply(&self, ical: &mut ICalendar) -> Result<(), AttachError> {
        if self
            .rows
            .iter()
            .copied()
            .eq(event_attachments(ical).map(FileRow::from))
        {
            return Ok(());
        }
        replace_event_attachments(
            ical,
            self.rows.iter().map(|row| NewEventAttachment {
                name: row.name.unwrap_or_default(),
                content_type: row.content_type,
                data: row.data.to_vec(),
            }),
        )
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../../stalwart-tests/unit/exchange/src/mapi/emsmdb/message/event_files/tests.rs"]
mod tests;
