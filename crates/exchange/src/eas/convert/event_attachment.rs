/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::email::DEFAULT_ATTACHMENT_NAME;
use calcard::icalendar::ICalendar;
use exchange_proto::{
    common::token::TokenBuf,
    convert::ical::{
        AttachError, EventAttachmentRef, MAX_EVENT_FILES, NewEventAttachment,
        add_event_attachments, event_attachments, find_event_attachment, replace_event_attachments,
    },
    eas::commands::appdata::{
        ApplicationData, Attachment, AttachmentAdd, AttachmentEntry, Attachments, Calendar,
    },
    ids::{
        ews::{AttachmentPath, EwsObjectId},
        token::ObjectKind,
    },
};
use smallvec::SmallVec;
use std::borrow::Cow;

const METHOD_NORMAL: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentEditError {
    Invalid,
    UnknownFile,
    TooLarge,
    Store(AttachError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventFileRef {
    pub container: u32,
    pub document_id: u32,
    pub attachment: EventAttachmentRef,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentReply {
    pub client_id: String,
    pub file_reference: TokenBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventItem {
    pub account: u32,
    pub container: u32,
    pub document_id: u32,
}

#[derive(Debug, Default)]
pub struct AttachmentEdits {
    pub added: Vec<(String, EventAttachmentRef)>,
    pub changed: bool,
}

impl EventFileRef {
    pub fn encode(&self, account: u32) -> TokenBuf {
        EwsObjectId::Attachment {
            account,
            kind: ObjectKind::Event,
            container: self.container,
            id: self.document_id,
            fingerprint: self.attachment.fingerprint,
            path: AttachmentPath::new(self.attachment.index),
        }
        .encode()
    }

    pub fn decode(text: &str, account: u32) -> Option<Self> {
        match EwsObjectId::decode(text)? {
            EwsObjectId::Attachment {
                account: owner,
                kind: ObjectKind::Event,
                container,
                id,
                fingerprint,
                path,
            } if owner == account => {
                let [index] = path.as_slice() else {
                    return None;
                };
                Some(EventFileRef {
                    container,
                    document_id: id,
                    attachment: EventAttachmentRef {
                        index: *index,
                        fingerprint,
                    },
                })
            }
            _ => None,
        }
    }
}

impl EventItem {
    pub fn file_reference(&self, attachment: EventAttachmentRef) -> TokenBuf {
        EventFileRef {
            container: self.container,
            document_id: self.document_id,
            attachment,
        }
        .encode(self.account)
    }

    pub fn attachments<'x>(&self, ical: &'x ICalendar) -> Option<Attachments<'x>> {
        let entries = event_attachments(ical)
            .map(|attachment| {
                AttachmentEntry::Attachment(Attachment {
                    display_name: Some(Cow::Borrowed(
                        attachment.name.unwrap_or(DEFAULT_ATTACHMENT_NAME),
                    )),
                    file_reference: Some(Cow::Owned(
                        self.file_reference(attachment.reference())
                            .as_str()
                            .to_string(),
                    )),
                    method: Some(METHOD_NORMAL),
                    estimated_data_size: Some(
                        u32::try_from(attachment.data.len()).unwrap_or(u32::MAX),
                    ),
                    ..Default::default()
                })
            })
            .collect::<Vec<_>>();
        (!entries.is_empty()).then_some(Attachments(entries))
    }

    pub fn replies(&self, added: Vec<(String, EventAttachmentRef)>) -> Vec<AttachmentReply> {
        added
            .into_iter()
            .map(|(client_id, attachment)| AttachmentReply {
                client_id,
                file_reference: self.file_reference(attachment),
            })
            .collect()
    }
}

impl AttachmentReply {
    pub fn response_data<'x>(
        uid: Option<&'x str>,
        replies: &'x [AttachmentReply],
    ) -> Option<ApplicationData<'x>> {
        if uid.is_none() && replies.is_empty() {
            return None;
        }
        let attachments = (!replies.is_empty()).then(|| {
            Attachments(
                replies
                    .iter()
                    .map(|reply| {
                        AttachmentEntry::Attachment(Attachment {
                            client_id: Some(Cow::Borrowed(reply.client_id.as_str())),
                            file_reference: Some(Cow::Borrowed(reply.file_reference.as_str())),
                            ..Default::default()
                        })
                    })
                    .collect(),
            )
        });
        Some(ApplicationData::Calendar(Box::new(Calendar {
            uid: uid.map(Cow::Borrowed),
            attachments,
            ..Default::default()
        })))
    }
}

impl AttachmentEdits {
    pub fn apply(
        ical: &mut ICalendar,
        attachments: Option<&Attachments<'_>>,
        item: Option<EventItem>,
        max_bytes: usize,
    ) -> Result<Self, AttachmentEditError> {
        let entries = attachments.map_or(&[][..], |attachments| attachments.0.as_slice());
        let mut edits = 0usize;
        let mut total = 0usize;
        let mut added = 0usize;
        let mut deleted = SmallVec::<[u16; 8]>::new();
        for entry in entries {
            match entry {
                AttachmentEntry::Add(add) => {
                    edits += 1;
                    if let Some((_, data)) = stored_add(add)? {
                        added += 1;
                        total = total.saturating_add(data.len());
                    }
                }
                AttachmentEntry::Delete(delete) => {
                    edits += 1;
                    let file = item
                        .zip(delete.file_reference.as_deref())
                        .and_then(|(item, text)| {
                            EventFileRef::decode(text, item.account)
                                .filter(|file| file.document_id == item.document_id)
                        })
                        .ok_or(AttachmentEditError::UnknownFile)?;
                    if let Some(found) = find_event_attachment(ical, file.attachment) {
                        deleted.push(found.index);
                    }
                }
                AttachmentEntry::Attachment(_) => {}
            }
            if edits > MAX_EVENT_FILES || total > max_bytes {
                return Err(AttachmentEditError::TooLarge);
            }
        }
        if added == 0 && deleted.is_empty() {
            return Ok(AttachmentEdits::default());
        }
        let references = if deleted.is_empty() {
            add_event_attachments(ical, stored_adds(entries).map(new_file))
                .map_err(AttachmentEditError::Store)?
        } else {
            deleted.sort_unstable();
            let mut kept = event_attachments(ical)
                .filter(|file| deleted.binary_search(&file.index).is_err())
                .map(|file| {
                    (
                        file.name.unwrap_or_default().to_string(),
                        file.content_type.map(str::to_string),
                        file.data.to_vec(),
                    )
                })
                .collect::<Vec<_>>();
            let first_added = kept.len();
            let files = kept
                .iter_mut()
                .map(|(name, content_type, data)| NewEventAttachment {
                    name,
                    content_type: content_type.as_deref(),
                    data: std::mem::take(data),
                })
                .chain(stored_adds(entries).map(new_file))
                .collect::<Vec<_>>();
            replace_event_attachments(ical, files).map_err(AttachmentEditError::Store)?;
            event_attachments(ical)
                .skip(first_added)
                .map(|file| file.reference())
                .collect()
        };
        Ok(AttachmentEdits {
            added: stored_adds(entries)
                .zip(references)
                .map(|((_, (client_id, _)), reference)| (client_id.to_string(), reference))
                .collect(),
            changed: true,
        })
    }

    pub fn is_requested(attachments: Option<&Attachments<'_>>) -> bool {
        attachments.is_some_and(|attachments| {
            attachments
                .0
                .iter()
                .any(|entry| !matches!(entry, AttachmentEntry::Attachment(_)))
        })
    }
}

fn stored_adds<'x, 'a>(
    entries: &'x [AttachmentEntry<'a>],
) -> impl Iterator<Item = (&'x AttachmentAdd<'a>, (&'x str, &'x [u8]))> {
    entries.iter().filter_map(|entry| match entry {
        AttachmentEntry::Add(add) => stored_add(add).ok().flatten().map(|file| (add, file)),
        _ => None,
    })
}

fn new_file<'x>(
    (add, (_, data)): (&'x AttachmentAdd<'_>, (&'x str, &'x [u8])),
) -> NewEventAttachment<'x> {
    NewEventAttachment {
        name: add.display_name.as_deref().unwrap_or_default(),
        content_type: add.content_type.as_deref(),
        data: data.to_vec(),
    }
}

fn stored_add<'x>(
    add: &'x AttachmentAdd<'_>,
) -> Result<Option<(&'x str, &'x [u8])>, AttachmentEditError> {
    let (Some(client_id), Some(content)) = (add.client_id.as_deref(), add.content.as_ref()) else {
        return Err(AttachmentEditError::Invalid);
    };
    let regular = add.method.is_none_or(|method| method == METHOD_NORMAL)
        && add.is_inline != Some(true)
        && add.content_id.as_deref().is_none_or(str::is_empty);
    Ok(regular.then_some((client_id, content.0.as_ref())))
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/exchange/src/eas/convert/event_attachment/tests.rs"]
mod tests;
