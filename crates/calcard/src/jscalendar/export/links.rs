/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{LinkRelation, export::ExportError},
    icalendar::{
        ICalendarComponent, ICalendarEntry, ICalendarParameter, ICalendarParameterName,
        ICalendarParameterValue, ICalendarProperty, ICalendarValue, ICalendarValueType, Uri,
    },
    jscalendar::{
        JSCalendarId, JSCalendarProperty, JSCalendarValue,
        export::{ConvertedComponent, ExportContext, jsprop::JSPropSet, values::ParameterText},
        ext::{JSCalendarKeyExt, JSCalendarObjectExt},
    },
};
use jmap_tools::{Key, Map, Value};
use smallvec::SmallVec;
use std::borrow::Cow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkRel {
    Missing,
    Supported,
    Unsupported,
}

struct LinkExport<'x, I: JSCalendarId> {
    id: Key<'x, JSCalendarProperty<I>>,
    entry: ICalendarEntry,
    rel: LinkRel,
    has_blob: bool,
    has_display: bool,
    references_key: bool,
    relation: Option<LinkRelation>,
    relation_text: Option<String>,
    title: Option<String>,
    blob: Option<Result<Vec<u8>, String>>,
}

trait LinkObject {
    fn has_blob(&self) -> bool;
    fn rel(&self, has_blob: bool) -> LinkRel;
    fn take_uri(&mut self) -> Option<Uri>;
}

impl<I: JSCalendarId, B: JSCalendarId> LinkObject
    for Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>
{
    fn has_blob(&self) -> bool {
        matches!(
            self.lookup(&Key::Property(JSCalendarProperty::BlobId)),
            Some(Value::Element(JSCalendarValue::BlobId(_)) | Value::Str(_))
        )
    }

    fn rel(&self, has_blob: bool) -> LinkRel {
        match self.lookup(&Key::Property(JSCalendarProperty::Rel)) {
            None => LinkRel::Missing,
            Some(Value::Element(JSCalendarValue::LinkRelation(_))) => LinkRel::Supported,
            Some(Value::Str(rel)) if rel.is_link_relation_type() => LinkRel::Supported,
            Some(_)
                if has_blob
                    || matches!(
                        self.lookup(&Key::Property(JSCalendarProperty::Display)),
                        Some(Value::Object(_))
                    ) =>
            {
                LinkRel::Supported
            }
            Some(_) => LinkRel::Unsupported,
        }
    }

    fn take_uri(&mut self) -> Option<Uri> {
        let href = self
            .as_mut_vec()
            .iter_mut()
            .find_map(|(key, value)| match (key, value) {
                (Key::Property(JSCalendarProperty::Href), Value::Str(href)) => Some(href),
                _ => None,
            })?;
        match Uri::parse(std::mem::take(href).into_owned()) {
            Uri::Location(text) if text.is_data_uri() => {
                *href = Cow::Owned(text);
                None
            }
            uri => Some(uri),
        }
    }
}

impl ICalendarComponent {
    pub(super) fn import_links<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        links: Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        options: &mut ExportContext<'_, B>,
    ) {
        let mut has_url = self.has_property(&ICalendarProperty::Url);
        let mut has_links = false;
        let mut unsupported = Vec::new();

        for (id, value) in links.into_vec() {
            let Value::Object(mut link) = value else {
                unsupported.push((id.into_owned(), value.into_owned()));
                continue;
            };
            let has_blob = link.has_blob();
            let rel = link.rel(has_blob);
            let uri = (!has_blob && rel != LinkRel::Unsupported)
                .then(|| link.take_uri())
                .flatten();
            let has_target = if has_blob {
                options.blobs.is_some()
            } else {
                uri.is_some()
            };
            if rel == LinkRel::Unsupported || !has_target {
                unsupported.push((id.into_owned(), Value::Object(link).into_owned()));
                continue;
            }

            let mut export = LinkExport::new(id, rel, has_blob);
            for (property, value) in link.into_vec() {
                export.import_member(property, value, self, options);
            }
            has_links |= export.write_to(uri, &mut has_url, self, conversions, options);
        }

        let links = JSCalendarProperty::Links::<I>.to_string();
        if has_links {
            for (id, value) in unsupported {
                self.insert_jsprop(
                    &mut options.output,
                    &[links.as_ref(), id.to_string().as_ref()],
                    value,
                );
            }
        } else if !unsupported.is_empty() {
            self.insert_jsprop(
                &mut options.output,
                &[links.as_ref()],
                Value::Object(Map::from(unsupported)),
            );
        }
    }
}

impl<'x, I: JSCalendarId> LinkExport<'x, I> {
    fn new(id: Key<'x, JSCalendarProperty<I>>, rel: LinkRel, has_blob: bool) -> Self {
        LinkExport {
            id,
            entry: ICalendarEntry::new(ICalendarProperty::Link),
            rel,
            has_blob,
            has_display: false,
            references_key: false,
            relation: None,
            relation_text: None,
            title: None,
            blob: None,
        }
    }

    fn import_member<B: JSCalendarId>(
        &mut self,
        property: Key<'_, JSCalendarProperty<I>>,
        value: Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        parent: &mut ICalendarComponent,
        options: &mut ExportContext<'_, B>,
    ) {
        let has_blob = self.has_blob;
        match (property, value) {
            (Key::Property(JSCalendarProperty::Type | JSCalendarProperty::ICalendar), _) => {}
            (
                Key::Property(JSCalendarProperty::BlobId),
                Value::Element(JSCalendarValue::BlobId(blob_id)),
            ) if has_blob => {
                self.blob = Some(
                    options
                        .blobs
                        .as_mut()
                        .and_then(|blobs| blobs.resolve(&blob_id))
                        .ok_or_else(|| blob_id.to_string()),
                );
            }
            (Key::Property(JSCalendarProperty::BlobId), Value::Str(text)) if has_blob => {
                self.blob = Some(Err(text.into_owned()));
            }
            (Key::Property(JSCalendarProperty::Href | JSCalendarProperty::Size), _) if has_blob => {
            }
            (Key::Property(JSCalendarProperty::Href), Value::Str(_)) => {}
            (Key::Property(JSCalendarProperty::ContentType), Value::Str(text)) => {
                self.entry
                    .params
                    .push(ICalendarParameter::fmttype(text.into_owned()));
            }
            (Key::Property(JSCalendarProperty::Size), Value::Number(number)) => {
                match number.as_u64() {
                    Some(size) => self.entry.params.push(ICalendarParameter::size(size)),
                    None => self.insert_jsprop::<B>(
                        Key::Property(JSCalendarProperty::Size),
                        Value::Number(number),
                        parent,
                        options,
                    ),
                }
            }
            (
                Key::Property(JSCalendarProperty::Rel),
                Value::Element(JSCalendarValue::LinkRelation(relation)),
            ) => {
                self.entry
                    .params
                    .push(ICalendarParameter::linkrel(ICalendarParameterValue::Null));
                self.relation = Some(relation);
            }
            (Key::Property(JSCalendarProperty::Rel), Value::Str(text)) => {
                self.entry
                    .params
                    .push(ICalendarParameter::linkrel(ICalendarParameterValue::Null));
                self.relation_text = Some(text.into_owned());
            }
            (Key::Property(JSCalendarProperty::Display), Value::Object(displays)) => {
                self.has_display = true;
                let vendor_displays = self.entry.add_set_params(
                    ICalendarParameterName::Display,
                    displays,
                    |property| match property {
                        JSCalendarProperty::LinkDisplay(display) => {
                            Some(ICalendarParameterValue::Display((*display).into()))
                        }
                        _ => None,
                    },
                );
                if !vendor_displays.is_empty() {
                    self.references_key = true;
                    parent.insert_set_jsprop::<I, B>(
                        &mut options.output,
                        &[
                            JSCalendarProperty::Links::<I>.to_string().as_ref(),
                            self.id.to_string().as_ref(),
                            JSCalendarProperty::Display::<I>.to_string().as_ref(),
                        ],
                        vendor_displays,
                        JSPropSet::of(self.entry.has_parameter(&ICalendarParameterName::Display)),
                    );
                }
            }
            (Key::Property(JSCalendarProperty::Title), Value::Str(text)) => {
                self.entry
                    .params
                    .push(ICalendarParameter::filename(ICalendarParameterValue::Null));
                self.title = Some(text.into_owned());
            }
            (property, value) => {
                self.insert_jsprop(property, value, parent, options);
            }
        }
    }

    fn insert_jsprop<B: JSCalendarId>(
        &mut self,
        property: Key<'_, JSCalendarProperty<I>>,
        value: Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        parent: &mut ICalendarComponent,
        options: &mut ExportContext<'_, B>,
    ) {
        self.references_key |= parent.insert_jsprop(
            &mut options.output,
            &[
                JSCalendarProperty::Links::<I>.to_string().as_ref(),
                self.id.to_string().as_ref(),
                property.to_string().as_ref(),
            ],
            value,
        );
    }

    fn property(&self) -> ICalendarProperty {
        match self.relation {
            Some(LinkRelation::Enclosure) => ICalendarProperty::Attach,
            Some(LinkRelation::Icon) => ICalendarProperty::Image,
            Some(LinkRelation::Describedby) => ICalendarProperty::Url,
            None if self.has_display => ICalendarProperty::Image,
            None if self.rel == LinkRel::Missing => ICalendarProperty::Attach,
            _ => ICalendarProperty::Link,
        }
    }

    fn write_to<B: JSCalendarId>(
        mut self,
        uri: Option<Uri>,
        has_url: &mut bool,
        parent: &mut ICalendarComponent,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        options: &mut ExportContext<'_, B>,
    ) -> bool {
        self.entry.name = self.property();

        let is_uuid5_key = match (self.blob.take(), uri) {
            (Some(Ok(bytes)), _) => {
                if !options.embed(&bytes) {
                    return false;
                }
                if self.entry.name != ICalendarProperty::Image {
                    self.entry.name = ICalendarProperty::Attach;
                }
                let is_uuid5_key = self.id.is_uuid5_of(&bytes);
                self.entry.values = SmallVec::from([ICalendarValue::Binary(bytes)]);
                is_uuid5_key
            }
            (Some(Err(blob_id)), _) => {
                options.fail(ExportError::UnresolvedBlob { blob_id });
                return false;
            }
            (None, Some(Uri::Data(data))) => {
                if !options.embed(&data.data) {
                    return false;
                }
                let is_uuid5_key = self.id.is_uuid5_of(&data.data);
                self.entry.values = SmallVec::from([ICalendarValue::Uri(Uri::Data(data))]);
                is_uuid5_key
            }
            (None, Some(Uri::Location(href))) => {
                let is_uuid5_key = self.id.is_uuid5_of(href.as_bytes());
                self.entry.values = SmallVec::from([ICalendarValue::Uri(Uri::Location(href))]);
                is_uuid5_key
            }
            (None, None) => false,
        };

        let link_id = self.id.into_string();
        let mut entry = self.entry.import_converted_with_id(
            &[JSCalendarProperty::Links],
            conversions,
            Some(link_id.as_str()),
            &mut options.output,
        );

        if entry.name == ICalendarProperty::Url && std::mem::replace(has_url, true) {
            entry.name = ICalendarProperty::Link;
        }

        let is_binary = matches!(entry.values.first(), Some(ICalendarValue::Binary(_)));
        let has_linkrel = match entry.name {
            ICalendarProperty::Link => true,
            ICalendarProperty::Attach | ICalendarProperty::Image => {
                is_binary
                    && !matches!(
                        self.relation,
                        Some(LinkRelation::Enclosure | LinkRelation::Icon)
                    )
            }
            _ => false,
        };
        let mut linkrel = match (self.relation, self.relation_text) {
            (Some(relation), _) if has_linkrel => Some(ICalendarParameterValue::Linkrel(relation)),
            (None, Some(text)) if has_linkrel && text.is_link_relation_type() => {
                Some(ICalendarParameterValue::Text(text))
            }
            (None, Some(text)) => {
                self.references_key |= parent.insert_jsprop::<I, B>(
                    &mut options.output,
                    &[
                        JSCalendarProperty::Links::<I>.to_string().as_ref(),
                        link_id.as_str(),
                        JSCalendarProperty::Rel::<I>.to_string().as_ref(),
                    ],
                    Value::Str(text.into()),
                );
                None
            }
            _ => None,
        };

        if !is_uuid5_key || self.references_key {
            entry.add_param(ICalendarParameter::jsid(link_id));
        }

        let title_name = if matches!(
            entry.name,
            ICalendarProperty::Attach | ICalendarProperty::Image
        ) {
            ICalendarParameterName::Filename
        } else {
            ICalendarParameterName::Label
        };
        entry
            .params
            .retain_mut(|param| match (&param.name, &param.value) {
                (ICalendarParameterName::Linkrel, ICalendarParameterValue::Null) => {
                    linkrel.take().is_some_and(|linkrel| {
                        param.value = linkrel;
                        true
                    })
                }
                (ICalendarParameterName::Filename, ICalendarParameterValue::Null) => {
                    self.title.take().is_some_and(|title| {
                        param.name = title_name.clone();
                        param.value = ICalendarParameterValue::Text(title);
                        true
                    })
                }
                _ => true,
            });

        if entry.name == ICalendarProperty::Link
            && !entry.has_parameter(&ICalendarParameterName::Linkrel)
        {
            entry.add_param(ICalendarParameter::linkrel(LinkRelation::Enclosure));
        }

        parent.entries.push(if is_binary {
            entry.with_value_type(ICalendarValueType::Binary)
        } else {
            entry.with_uri_value_type()
        });
        true
    }
}
