/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{Contacts, write::ContactWriter};
use crate::ews::{
    context::{EwsCaller, EwsContext},
    groupware::items::{GroupwareRef, LoadedItem},
    item::{ItemError, create::decoded},
    reply::{RESPONSE_CAPACITY, ews_response},
};
use common::Server;
use exchange_proto::{
    convert::vcard::ContactPhoto,
    ews::{
        MessageResult, Operation, Status,
        contact::ContactFieldSet,
        requests::attachment::CreateAttachment,
        responses::attachment::AttachmentInfoMessage,
        types::{
            ids::{AttachmentId, EwsIdStr, ItemId},
            item::attachment::{Attachment, AttachmentFields, Attachments, FileAttachmentFields},
            value::XBinary,
        },
    },
    ids::{
        ews::{AttachmentPath, EwsObjectId},
        token::ObjectKind,
    },
};
use http_proto::HttpResponse;
use std::borrow::Cow;

const PHOTO_INDEX: u16 = 0;
const MAX_PHOTO_SIZE: usize = 512 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PhotoRef {
    pub account: u32,
    pub contact: GroupwareRef,
    fingerprint: u32,
}

impl PhotoRef {
    pub fn decode(id: &AttachmentId<'_>) -> Option<Self> {
        match EwsObjectId::decode(id.id.as_str())? {
            EwsObjectId::Attachment {
                account,
                kind: ObjectKind::Contact,
                container,
                id,
                fingerprint,
                path,
            } if path.as_slice() == [PHOTO_INDEX] => Some(PhotoRef {
                account,
                contact: GroupwareRef {
                    container,
                    document_id: id,
                },
                fingerprint,
            }),
            _ => None,
        }
    }
}

pub(crate) enum PhotoContent {
    Metadata,
    Bytes,
}

impl Contacts {
    pub fn photo_id(&self, contact: GroupwareRef, size: usize) -> AttachmentId<'static> {
        AttachmentId {
            id: EwsIdStr::Minted(
                EwsObjectId::Attachment {
                    account: self.account_id,
                    kind: ObjectKind::Contact,
                    container: contact.container,
                    id: contact.document_id,
                    fingerprint: photo_fingerprint(size),
                    path: AttachmentPath::new(PHOTO_INDEX),
                }
                .encode(),
            ),
            root_item_id: None,
            root_item_change_key: None,
        }
    }

    pub fn created_photo_id(
        &self,
        contact: GroupwareRef,
        root: ItemId<'static>,
        size: usize,
    ) -> AttachmentId<'static> {
        let mut id = self.photo_id(contact, size);
        id.root_item_id = Some(root.id);
        id.root_item_change_key = root.change_key;
        id
    }

    pub fn photo_attachments<'c>(&self, loaded: &'c LoadedItem) -> Option<Attachments<'c>> {
        let photo = ContactPhoto::of(loaded.content.as_ref()?)?;
        Some(Attachments(vec![self.photo_attachment(
            loaded.item,
            photo,
            PhotoContent::Metadata,
        )]))
    }

    pub fn photo_attachment<'c>(
        &self,
        contact: GroupwareRef,
        photo: ContactPhoto<'c>,
        content: PhotoContent,
    ) -> Attachment<'c> {
        let size = photo.data.len();
        let mut fields = AttachmentFields {
            attachment_id: Some(self.photo_id(contact, size)),
            name: Some(Cow::Borrowed(photo.name)),
            content_type: Some(Cow::Borrowed(photo.content_type)),
            ..Default::default()
        };
        let file = match content {
            PhotoContent::Metadata => {
                fields.size = Some(i32::try_from(size).unwrap_or(i32::MAX));
                fields.is_inline = Some(false);
                FileAttachmentFields {
                    is_contact_photo: Some(true),
                    ..Default::default()
                }
            }
            PhotoContent::Bytes => FileAttachmentFields {
                content: Some(XBinary::Borrowed(photo.data)),
                ..Default::default()
            },
        };
        Attachment::File(fields, file)
    }

    pub async fn load_photo(
        &self,
        server: &Server,
        photo: PhotoRef,
    ) -> trc::Result<Result<LoadedItem, ItemError>> {
        let contact = match self.check(photo.account, photo.contact) {
            Ok(contact) => contact,
            Err(ItemError::NotFound) => return Ok(Err(ItemError::AttachmentNotFound)),
            Err(err) => return Ok(Err(err)),
        };
        Ok(
            match self
                .load_item(server, contact, ContactFieldSet::all())
                .await?
            {
                Ok(loaded)
                    if loaded
                        .content
                        .as_ref()
                        .and_then(ContactPhoto::of)
                        .is_some_and(|current| {
                            photo_fingerprint(current.data.len()) == photo.fingerprint
                        }) =>
                {
                    Ok(loaded)
                }
                Ok(_) | Err(ItemError::NotFound) => Err(ItemError::AttachmentNotFound),
                Err(err) => Err(err),
            },
        )
    }
}

fn photo_fingerprint(size: usize) -> u32 {
    u32::try_from(size).unwrap_or(u32::MAX)
}

pub(crate) async fn create_photo(
    server: &Server,
    ctx: &EwsContext,
    caller: EwsCaller<'_>,
    request: &CreateAttachment<'_>,
    account: u32,
    contact: GroupwareRef,
) -> trc::Result<HttpResponse> {
    let max_size = server.core.groupware.max_vcard_size.min(MAX_PHOTO_SIZE);
    let contacts = Contacts::load(server, ctx).await?;
    let target = match &contacts {
        Ok(contacts) => contacts
            .check(account, contact)
            .map(|contact| (contacts, contact)),
        Err(err) => Err(*err),
    };
    let mut out = Vec::with_capacity(RESPONSE_CAPACITY);
    let mut messages = ctx.envelope(&mut out).shape_a(Operation::CreateAttachment);
    for attachment in &request.attachments {
        let created = match (attachment, target) {
            (Attachment::File(_, file), Ok((contacts, contact)))
                if file.is_contact_photo == Some(true) =>
            {
                match file
                    .content
                    .as_ref()
                    .ok_or(ItemError::ContentInvalid)
                    .and_then(|content| decoded(content, max_size, ItemError::ContentInvalid))
                {
                    Ok(data) => ContactWriter::new(server, caller, contacts)
                        .set_photo(contact, Some(&data))
                        .await?
                        .map(|root| contacts.created_photo_id(contact, root, data.len())),
                    Err(err) => Err(err),
                }
            }
            (Attachment::File(_, file), Err(err)) if file.is_contact_photo == Some(true) => {
                Err(err)
            }
            _ => Err(ItemError::Unsupported),
        };
        match created {
            Ok(id) => messages.message(&MessageResult {
                status: Status::SUCCESS,
                body: Some(AttachmentInfoMessage {
                    attachments: vec![Attachment::File(
                        AttachmentFields {
                            attachment_id: Some(id),
                            is_inline: Some(false),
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

pub(crate) async fn delete_photo(
    server: &Server,
    caller: EwsCaller<'_>,
    contacts: &Contacts,
    photo: PhotoRef,
) -> trc::Result<Result<ItemId<'static>, ItemError>> {
    match contacts.load_photo(server, photo).await? {
        Ok(loaded) => {
            ContactWriter::new(server, caller, contacts)
                .set_photo(loaded.item, None)
                .await
        }
        Err(err) => Ok(Err(err)),
    }
}
