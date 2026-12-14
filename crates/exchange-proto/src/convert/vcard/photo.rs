/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use bytes::Bytes;

use super::{
    patch::image_type,
    props::{ATTACH_LONG_FILENAME, ATTACHMENT_CONTACT_PHOTO},
};
use crate::{
    convert::model::{AttachData, MessageContent},
    mapi::prop::{OwnedPropValue, PropKeyRef, PropType},
};

const UNKNOWN_IMAGE_TYPE: &str = "application/octet-stream";

#[derive(Debug, Clone, Copy)]
pub struct ContactPhoto<'x> {
    pub name: &'x str,
    pub content_type: &'static str,
    pub data: &'x Bytes,
}

impl<'x> ContactPhoto<'x> {
    pub fn of(content: &'x MessageContent) -> Option<Self> {
        content.attachments.iter().find_map(|attachment| {
            let AttachData::Bytes(data) = &attachment.data else {
                return None;
            };
            let Some(OwnedPropValue::Bool(true)) = attachment
                .props
                .get(PropKeyRef::Tag(ATTACHMENT_CONTACT_PHOTO), PropType::Bool)
            else {
                return None;
            };
            let Some(OwnedPropValue::Unicode(name)) = attachment
                .props
                .get(PropKeyRef::Tag(ATTACH_LONG_FILENAME), PropType::Unicode)
            else {
                return None;
            };
            Some(ContactPhoto {
                name,
                content_type: image_type(data).unwrap_or(UNKNOWN_IMAGE_TYPE),
                data,
            })
        })
    }
}
