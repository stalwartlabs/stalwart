/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    GroupwareFields, GroupwareKind, ItemFile,
    items::{GroupwareItems, GroupwareRef, LoadedItem},
    write::{CalendarWriter, unreadable},
};
use crate::ews::{
    context::{EwsCaller, EwsContext},
    item::{
        ItemError,
        attachment::{DEFAULT_CONTENT_TYPE, DEFAULT_NAME},
        create::decoded,
    },
    reply::{RESPONSE_CAPACITY, ews_response},
};
use calcard::icalendar::ICalendar;
use common::Server;
use exchange_proto::{
    convert::ical::{
        AttachError, EventAttachmentRef, MAX_EVENT_FILES, NewEventAttachment,
        add_event_attachments, remove_event_attachment,
    },
    ews::{
        MessageResult, Operation, Status,
        requests::attachment::CreateAttachment,
        responses::attachment::AttachmentInfoMessage,
        types::{
            ids::{AttachmentId, EwsIdStr, ItemId},
            item::attachment::{Attachment, AttachmentFields, Attachments, FileAttachmentFields},
        },
    },
    ids::{
        ews::{AttachmentPath, EwsObjectId},
        token::ObjectKind,
    },
};
use groupware::calendar::event::writer::{AttendeeLimit, ItipMode};
use http_proto::HttpResponse;
use std::borrow::Cow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileRef {
    pub kind: GroupwareKind,
    pub account: u32,
    pub item: GroupwareRef,
    pub reference: EventAttachmentRef,
}

struct StagedFile<'x> {
    name: &'x str,
    content_type: Option<&'x str>,
    data: Cow<'x, [u8]>,
}

impl FileRef {
    pub fn decode(id: &AttachmentId<'_>) -> Option<Self> {
        match EwsObjectId::decode(id.id.as_str())? {
            EwsObjectId::Attachment {
                account,
                kind: kind @ (ObjectKind::Event | ObjectKind::Task),
                container,
                id,
                fingerprint,
                path,
            } => {
                let &[index] = path.as_slice() else {
                    return None;
                };
                Some(FileRef {
                    kind: GroupwareKind::of_object(kind)?,
                    account,
                    item: GroupwareRef {
                        container,
                        document_id: id,
                    },
                    reference: EventAttachmentRef { index, fingerprint },
                })
            }
            _ => None,
        }
    }
}

pub(crate) fn is_occurrence(id: &ItemId<'_>) -> bool {
    matches!(
        EwsObjectId::decode(id.id.as_str()),
        Some(EwsObjectId::Occurrence { .. })
    )
}

impl<F: GroupwareFields> GroupwareItems<F> {
    pub fn file_id(
        &self,
        item: GroupwareRef,
        reference: EventAttachmentRef,
    ) -> AttachmentId<'static> {
        AttachmentId {
            id: EwsIdStr::Minted(
                EwsObjectId::Attachment {
                    account: self.account_id,
                    kind: F::KIND.object_kind(),
                    container: item.container,
                    id: item.document_id,
                    fingerprint: reference.fingerprint,
                    path: AttachmentPath::new(reference.index),
                }
                .encode(),
            ),
            root_item_id: None,
            root_item_change_key: None,
        }
    }

    pub fn file_list<'c>(&self, loaded: &'c LoadedItem) -> Option<Attachments<'c>> {
        (!loaded.files.is_empty()).then(|| {
            Attachments(
                loaded
                    .files
                    .iter()
                    .map(|file| self.file_attachment(loaded.item, file))
                    .collect(),
            )
        })
    }

    fn file_attachment<'c>(&self, item: GroupwareRef, file: &'c ItemFile) -> Attachment<'c> {
        Attachment::File(
            AttachmentFields {
                attachment_id: Some(self.file_id(item, file.reference)),
                name: Some(Cow::Borrowed(file.name.as_deref().unwrap_or(DEFAULT_NAME))),
                content_type: Some(Cow::Borrowed(
                    file.content_type.as_deref().unwrap_or(DEFAULT_CONTENT_TYPE),
                )),
                size: Some(i32::try_from(file.size).unwrap_or(i32::MAX)),
                is_inline: Some(false),
                ..Default::default()
            },
            FileAttachmentFields {
                is_contact_photo: Some(false),
                ..Default::default()
            },
        )
    }

    pub async fn load_file_ical(
        &self,
        server: &Server,
        file: FileRef,
    ) -> trc::Result<Result<ICalendar, ItemError>> {
        let item = match self.check(file.account, file.item) {
            Ok(item) => item,
            Err(ItemError::NotFound) => return Ok(Err(ItemError::AttachmentNotFound)),
            Err(err) => return Ok(Err(err)),
        };
        Ok(match self.load_archive(server, item).await? {
            Ok((_, archive)) => match self.event_reader(item.document_id).read_ical(&archive) {
                Ok(ical) => ical.ok_or(ItemError::AttachmentNotFound),
                Err(err) => Err(unreadable(err)),
            },
            Err(ItemError::NotFound) => Err(ItemError::AttachmentNotFound),
            Err(err) => Err(err),
        })
    }

    pub async fn delete_file(
        &self,
        server: &Server,
        caller: EwsCaller<'_>,
        file: FileRef,
    ) -> trc::Result<Result<ItemId<'static>, ItemError>> {
        let item = match self.check(file.account, file.item) {
            Ok(item) => item,
            Err(ItemError::NotFound) => return Ok(Err(ItemError::AttachmentNotFound)),
            Err(err) => return Ok(Err(err)),
        };
        let writer = CalendarWriter::new(server, caller, self);
        Ok(
            match writer
                .commit_ical(
                    item,
                    None,
                    ItipMode::Suppress,
                    AttendeeLimit::Enforced,
                    |ical| remove_event_attachment(ical, file.reference).map_err(attach_error),
                )
                .await?
            {
                Ok(_) => Ok(self.item_id(item, writer.current_change(item).await?)),
                Err(ItemError::NotFound) => Err(ItemError::AttachmentNotFound),
                Err(err) => Err(err),
            },
        )
    }
}

pub(crate) async fn create_files<F: GroupwareFields>(
    server: &Server,
    ctx: &EwsContext,
    caller: EwsCaller<'_>,
    request: &CreateAttachment<'_>,
    account: u32,
    item: GroupwareRef,
) -> trc::Result<HttpResponse> {
    let max_size = server.core.groupware.max_ical_size;
    if request.attachments.len() > MAX_EVENT_FILES {
        return Ok(refuse_all(ctx, request, ItemError::AttachmentTooLarge));
    }
    let mut remaining = max_size;
    let mut staged = Vec::with_capacity(request.attachments.len());
    let mut outcomes = Vec::with_capacity(request.attachments.len());
    for attachment in &request.attachments {
        match staged_file(attachment, remaining) {
            Ok(file) => {
                remaining = remaining.saturating_sub(file.data.len());
                staged.push(file);
                outcomes.push(Ok(staged.len() - 1));
            }
            Err(ItemError::AttachmentTooLarge) => {
                return Ok(refuse_all(ctx, request, ItemError::AttachmentTooLarge));
            }
            Err(err) => outcomes.push(Err(err)),
        }
    }
    let items = GroupwareItems::<F>::load(server, ctx).await?;
    let created = match &items {
        Ok(items) => match items.check(account, item) {
            Ok(item) if staged.is_empty() => Ok((items, item, None)),
            Ok(item) => add_files(server, caller, items, item, &staged)
                .await?
                .map(|added| (items, item, Some(added))),
            Err(err) => Err(err),
        },
        Err(err) => Err(*err),
    };

    let mut out = Vec::with_capacity(RESPONSE_CAPACITY);
    let mut messages = ctx.envelope(&mut out).shape_a(Operation::CreateAttachment);
    for outcome in outcomes {
        let id = match (outcome, &created) {
            (_, Err(err)) => Err(*err),
            (Err(err), Ok(_)) => Err(err),
            (Ok(slot), Ok((items, item, Some((root, references))))) => references
                .get(slot)
                .map(|reference| {
                    let mut id = items.file_id(*item, *reference);
                    id.root_item_id = Some(root.id.clone());
                    id.root_item_change_key = root.change_key.clone();
                    id
                })
                .ok_or(ItemError::ItemSave),
            (Ok(_), Ok((_, _, None))) => Err(ItemError::ItemSave),
        };
        match id {
            Ok(id) => messages.message(&MessageResult {
                status: Status::SUCCESS,
                body: Some(AttachmentInfoMessage {
                    attachments: vec![Attachment::File(
                        AttachmentFields {
                            attachment_id: Some(id),
                            ..Default::default()
                        },
                        FileAttachmentFields::default(),
                    )],
                }),
            }),
            Err(err) => messages.message(&MessageResult::<AttachmentInfoMessage> {
                status: err.status(),
                body: None,
            }),
        }
    }
    messages.finish();
    Ok(ews_response(out))
}

pub(crate) fn refuse_all(
    ctx: &EwsContext,
    request: &CreateAttachment<'_>,
    err: ItemError,
) -> HttpResponse {
    let mut out = Vec::with_capacity(RESPONSE_CAPACITY);
    let mut messages = ctx.envelope(&mut out).shape_a(Operation::CreateAttachment);
    let status = err.status();
    for _ in &request.attachments {
        messages.message(&MessageResult::<AttachmentInfoMessage> {
            status: status.clone(),
            body: None,
        });
    }
    messages.finish();
    ews_response(out)
}

async fn add_files<F: GroupwareFields>(
    server: &Server,
    caller: EwsCaller<'_>,
    items: &GroupwareItems<F>,
    item: GroupwareRef,
    staged: &[StagedFile<'_>],
) -> trc::Result<Result<(ItemId<'static>, Vec<EventAttachmentRef>), ItemError>> {
    let writer = CalendarWriter::new(server, caller, items);
    let mut references = Vec::new();
    let committed = writer
        .commit_ical(
            item,
            None,
            ItipMode::Suppress,
            AttendeeLimit::Enforced,
            |ical| {
                references = add_event_attachments(
                    ical,
                    staged.iter().map(|file| NewEventAttachment {
                        name: file.name,
                        content_type: file.content_type,
                        data: file.data.to_vec(),
                    }),
                )
                .map_err(attach_error)?;
                Ok(())
            },
        )
        .await?;
    Ok(match committed {
        Ok(_) => Ok((
            items.item_id(item, writer.current_change(item).await?),
            references,
        )),
        Err(ItemError::ItemSave) => Err(ItemError::AttachmentTooLarge),
        Err(err) => Err(err),
    })
}

fn staged_file<'x>(
    attachment: &'x Attachment<'_>,
    max_size: usize,
) -> Result<StagedFile<'x>, ItemError> {
    match attachment {
        Attachment::File(fields, _) if fields.is_inline == Some(true) => {
            Err(ItemError::AttachmentType)
        }
        Attachment::File(fields, file) => Ok(StagedFile {
            name: fields.name.as_deref().unwrap_or_default(),
            content_type: fields.content_type.as_deref(),
            data: match &file.content {
                Some(content) => decoded(content, max_size, ItemError::ContentInvalid).map_err(
                    |err| match err {
                        ItemError::TooLarge => ItemError::AttachmentTooLarge,
                        err => err,
                    },
                )?,
                None => Cow::Borrowed(&[]),
            },
        }),
        Attachment::Item(..) | Attachment::Reference(..) => Err(ItemError::AttachmentType),
    }
}

fn attach_error(err: AttachError) -> ItemError {
    match err {
        AttachError::NoMaster => ItemError::OccurrenceAttachment,
        AttachError::NotFound => ItemError::AttachmentNotFound,
        AttachError::TooMany => ItemError::AttachmentTooLarge,
    }
}
