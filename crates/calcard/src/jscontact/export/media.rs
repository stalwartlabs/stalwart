/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{Data, export::ExportError},
    jscontact::{
        JSContactId, JSContactKind, JSContactProperty, JSContactValue,
        export::{
            ExportContext, State,
            objects::{ObjectEntry, ObjectPath},
        },
    },
    vcard::{VCardParameter, VCardProperty, VCardValue},
};
use jmap_tools::{Key, Value};
use smallvec::SmallVec;

enum MediaData {
    Embedded(Vec<u8>),
    Uri,
    Unconvertible,
    Failed,
}

impl<B: JSContactId> ExportContext<'_, B> {
    fn media_data<I: JSContactId>(
        &mut self,
        media: &Value<'_, JSContactProperty<I>, JSContactValue<I, B>>,
    ) -> MediaData {
        let resolved = match (
            media.as_object_and_get(&Key::Property(JSContactProperty::BlobId)),
            &mut self.blobs,
        ) {
            (Some(Value::Element(JSContactValue::BlobId(blob_id))), Some(blobs)) => {
                blobs.resolve(blob_id).ok_or_else(|| blob_id.to_string())
            }
            (Some(Value::Str(text)), Some(_)) => Err(text.to_string()),
            (Some(Value::Element(JSContactValue::BlobId(_)) | Value::Str(_)), None) => {
                return MediaData::Unconvertible;
            }
            _ if matches!(
                media.as_object_and_get(&Key::Property(JSContactProperty::Uri)),
                Some(Value::Str(_))
            ) =>
            {
                return MediaData::Uri;
            }
            _ => return MediaData::Unconvertible,
        };
        match resolved {
            Ok(data) if self.embed(&data) => MediaData::Embedded(data),
            Ok(_) => MediaData::Failed,
            Err(blob_id) => {
                self.fail(ExportError::UnresolvedBlob { blob_id });
                MediaData::Failed
            }
        }
    }
}

impl<'x, I: JSContactId, B: JSContactId> State<'x, I, B> {
    pub(super) fn export_media(
        &mut self,
        media: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
        context: &mut ExportContext<'_, B>,
    ) {
        let property = &JSContactProperty::Media;
        let mut unconverted = Vec::new();
        let mut has_converted = false;

        for (id, object) in media.into_expanded_object() {
            let kind = self.object_kind(property, &id, &object);
            let Some(vcard_property) = kind.and_then(|kind| {
                kind.select([
                    (JSContactKind::Photo, VCardProperty::Photo),
                    (JSContactKind::Logo, VCardProperty::Logo),
                    (JSContactKind::Sound, VCardProperty::Sound),
                ])
            }) else {
                unconverted.push((id, object));
                continue;
            };
            let data = match context.media_data(&object) {
                MediaData::Embedded(data) => Some(data),
                MediaData::Uri => None,
                MediaData::Unconvertible => {
                    unconverted.push((id, object));
                    continue;
                }
                MediaData::Failed => continue,
            };
            self.track_kind(property, &id, kind);
            let path = ObjectPath { property, id: &id };
            let mut media = ObjectEntry::new(vcard_property);
            let mut blob_media_type = None;

            for (member, value) in object.into_expanded_object() {
                match (member, &data) {
                    (Key::Property(JSContactProperty::BlobId), Some(_)) => {}
                    (Key::Property(JSContactProperty::BlobId | JSContactProperty::Uri), _)
                        if value.is_null() => {}
                    (Key::Property(JSContactProperty::MediaType), Some(_)) => {
                        blob_media_type = value.into_owned_string();
                    }
                    (Key::Property(JSContactProperty::Uri), Some(_))
                        if value.as_str().is_some_and(|uri| {
                            uri.as_bytes()
                                .get(..5)
                                .is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"data:"))
                        }) => {}
                    (Key::Property(JSContactProperty::Uri), None) => {
                        if let Some(uri) = value.into_string() {
                            media.entry.values = match Data::try_parse(uri.as_bytes()) {
                                Some(data) if context.embed(&data.data) => {
                                    SmallVec::from([VCardValue::Binary(Box::new(data))])
                                }
                                Some(_) => continue,
                                None => SmallVec::from([VCardValue::Text(uri.into_owned())]),
                            };
                        }
                    }
                    (member, _) => {
                        self.import_member(&path, &mut media, member, value, context);
                    }
                }
            }

            let mut entry = media.entry;
            if let Some(data) = data {
                entry.values = SmallVec::from([VCardValue::Binary(Box::new(Data {
                    content_type: blob_media_type,
                    data,
                }))]);
            }

            self.insert_vcard(
                &[JSContactProperty::Media],
                entry.with_param(VCardParameter::prop_id(id.into_string())),
            );
            has_converted = true;
        }

        self.insert_unconverted(property, unconverted, has_converted);
    }
}
