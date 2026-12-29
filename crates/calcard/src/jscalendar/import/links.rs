/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        Data, LinkRelation,
        blob::{BlobIds, GeneratedBlobId},
    },
    icalendar::{
        ICalendar, ICalendarEntry, ICalendarParameter, ICalendarParameterName,
        ICalendarParameterValue, ICalendarProperty, ICalendarValue, ICalendarValueType, Uri,
    },
    jscalendar::{
        JSCalendarId, JSCalendarProperty, JSCalendarType, JSCalendarValue,
        import::{
            EntryState, ImportedMap, ImportedMember, ImportedValue, LinkId, LinkIds,
            RemainingValues, State,
        },
        uuid5,
    },
};
use jmap_tools::{Key, Value};

struct ICalendarBinary {
    data: Vec<u8>,
    content_type: Option<String>,
    is_data_uri: bool,
}

struct AttachmentKind {
    rel: LinkRelation,
    params: &'static [ICalendarParameterName],
}

impl AttachmentKind {
    fn new(name: &ICalendarProperty, is_binary: bool) -> Self {
        match (name, is_binary) {
            (ICalendarProperty::Image, true) => Self {
                rel: LinkRelation::Icon,
                params: &[
                    ICalendarParameterName::Display,
                    ICalendarParameterName::Fmttype,
                    ICalendarParameterName::Filename,
                    ICalendarParameterName::Size,
                    ICalendarParameterName::Linkrel,
                    ICalendarParameterName::Jsid,
                ],
            },
            (ICalendarProperty::Image, false) => Self {
                rel: LinkRelation::Icon,
                params: &[
                    ICalendarParameterName::Display,
                    ICalendarParameterName::Fmttype,
                    ICalendarParameterName::Filename,
                    ICalendarParameterName::Size,
                    ICalendarParameterName::Jsid,
                ],
            },
            (_, true) => Self {
                rel: LinkRelation::Enclosure,
                params: &[
                    ICalendarParameterName::Fmttype,
                    ICalendarParameterName::Filename,
                    ICalendarParameterName::Size,
                    ICalendarParameterName::Linkrel,
                    ICalendarParameterName::Jsid,
                ],
            },
            (_, false) => Self {
                rel: LinkRelation::Enclosure,
                params: &[
                    ICalendarParameterName::Fmttype,
                    ICalendarParameterName::Filename,
                    ICalendarParameterName::Size,
                    ICalendarParameterName::Jsid,
                ],
            },
        }
    }
}

impl<I: JSCalendarId, B: JSCalendarId> State<I, B> {
    pub(super) fn import_attachment(
        &mut self,
        entry: &mut EntryState,
        first: Option<ICalendarValue>,
        rest: RemainingValues,
        blob_ids: Option<&mut BlobIds<'_, B>>,
    ) {
        let kind = AttachmentKind::new(
            &entry.entry.name,
            matches!(first, Some(ICalendarValue::Binary(_))),
        );
        let default_id = first
            .as_ref()
            .filter(|_| entry.entry.member_id(self.max_id_length).is_none())
            .and_then(ICalendarValue::binary_bytes)
            .map(uuid5);
        let first = match (first, blob_ids) {
            (Some(first), Some(blob_ids)) => match first.into_binary() {
                Ok(binary) => {
                    let content_type = entry.content_type().or(binary.content_type.as_deref());
                    match blob_ids.blob_id(binary.data, content_type) {
                        Ok(blob) => {
                            self.map_blob_link(entry, blob, binary.content_type, kind, default_id);
                            return;
                        }
                        Err(data) => Some(ICalendarBinary { data, ..binary }.into_value()),
                    }
                }
                Err(first) => Some(first),
            },
            (first, _) => first,
        };

        let uri = match first {
            Some(ICalendarValue::Binary(data)) => {
                if !entry.entry.has_parameter(&ICalendarParameterName::Value) {
                    entry
                        .entry
                        .add_param(ICalendarParameter::value(ICalendarValueType::Binary));
                }
                Uri::Data(Box::new(Data {
                    content_type: entry.content_type().map(str::to_string),
                    data,
                }))
                .into_unwrapped_string()
            }
            Some(ICalendarValue::Uri(uri)) => uri.into_unwrapped_string(),
            Some(ICalendarValue::Text(uri)) => uri,
            value => {
                entry.keep_values(value, rest);
                return;
            }
        };
        self.map_link(entry, kind.params, uri, Some(kind.rel), default_id);
    }

    pub(super) fn map_link(
        &mut self,
        entry: &mut EntryState,
        extract: &[ICalendarParameterName],
        uri: String,
        rel: Option<LinkRelation>,
        default_id: Option<String>,
    ) {
        entry.set_map_name();
        self.map_named_entry(
            entry,
            extract,
            JSCalendarProperty::Links,
            (JSCalendarProperty::Href, Value::Str(uri.into())),
            [Some(Self::link_type()), rel.map(Self::link_relation)]
                .into_iter()
                .flatten(),
            default_id,
        );
    }

    fn map_blob_link(
        &mut self,
        entry: &mut EntryState,
        blob: GeneratedBlobId<B>,
        content_type: Option<String>,
        kind: AttachmentKind,
        default_id: Option<String>,
    ) {
        entry.entry.params.retain(|param| {
            !matches!(
                param.name,
                ICalendarParameterName::Value | ICalendarParameterName::Size
            )
        });
        entry.set_map_name();

        self.map_named_entry(
            entry,
            kind.params,
            JSCalendarProperty::Links,
            (
                JSCalendarProperty::BlobId,
                Value::Element(JSCalendarValue::BlobId(blob.blob_id)),
            ),
            [
                Some(Self::link_type()),
                Some(Self::link_relation(kind.rel)),
                Some((
                    Key::Property(JSCalendarProperty::Size),
                    Value::Number((blob.size as u64).into()),
                )),
                content_type.map(|content_type| {
                    (
                        Key::Property(JSCalendarProperty::ContentType),
                        Value::Str(content_type.into()),
                    )
                }),
            ]
            .into_iter()
            .flatten(),
            default_id,
        );
    }

    fn link_type() -> ImportedMember<I, B> {
        (
            Key::Property(JSCalendarProperty::Type),
            Value::Element(JSCalendarValue::Type(JSCalendarType::Link)),
        )
    }

    fn link_relation(rel: LinkRelation) -> ImportedMember<I, B> {
        (
            Key::Property(JSCalendarProperty::Rel),
            Value::Element(JSCalendarValue::LinkRelation(rel)),
        )
    }
}

impl ICalendarEntry {
    pub(super) fn is_unsupported_link(&self) -> bool {
        self.name == ICalendarProperty::Link
            && self
                .parameter(&ICalendarParameterName::Value)
                .is_some_and(|value_type| {
                    !matches!(
                        value_type,
                        ICalendarParameterValue::Value(ICalendarValueType::Uri)
                    )
                })
    }
}

impl EntryState {
    fn content_type(&self) -> Option<&str> {
        self.entry
            .parameter(&ICalendarParameterName::Fmttype)
            .and_then(ICalendarParameterValue::as_text)
    }
}

impl LinkIds {
    pub(super) fn reserve(&mut self, id: String) {
        self.0.insert_if_absent(id, LinkId::default());
    }

    pub(super) fn unique(&mut self, base: String) -> String {
        let Some(mut suffix) = self.0.get_mut(&base).map(|link| link.next_suffix) else {
            return base;
        };
        let unique = loop {
            let candidate = format!("{base}-{suffix}");
            suffix = suffix.saturating_add(1);
            if !self.0.contains_key(&candidate) {
                break candidate;
            }
        };
        if let Some(link) = self.0.get_mut(&base) {
            link.next_suffix = suffix;
        }
        unique
    }

    pub(super) fn position<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        links: &mut ImportedMap<I, B>,
        key: String,
        value: impl FnOnce() -> ImportedValue<I, B>,
    ) -> usize {
        let new_position = links.len();
        let mut position = new_position;
        self.0.upsert(key.clone(), LinkId::default, |link| {
            position = *link.position.get_or_insert(new_position);
        });
        if position == new_position {
            links.insert_unchecked(Key::Owned(key), value());
        }
        position
    }
}

impl ICalendar {
    pub(super) fn binary_link_sizes(&self) -> impl Iterator<Item = usize> + '_ {
        self.blob_binaries().map(<[u8]>::len)
    }
}

impl ICalendarBinary {
    fn into_value(self) -> ICalendarValue {
        if self.is_data_uri {
            ICalendarValue::Uri(Uri::Data(Box::new(Data {
                content_type: self.content_type,
                data: self.data,
            })))
        } else {
            ICalendarValue::Binary(self.data)
        }
    }
}

impl ICalendarValue {
    fn into_binary(self) -> Result<ICalendarBinary, Self> {
        match self {
            ICalendarValue::Binary(data) => Ok(ICalendarBinary {
                data,
                content_type: None,
                is_data_uri: false,
            }),
            ICalendarValue::Uri(Uri::Data(data)) => Ok(ICalendarBinary {
                data: data.data,
                content_type: data.content_type,
                is_data_uri: true,
            }),
            other => Err(other),
        }
    }
}
