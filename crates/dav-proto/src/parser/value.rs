/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    Error, RawElement, Result, Token,
    tokenizer::{Tokenizer, append_text, predefined_entity},
};
use crate::schema::Namespace;
use quick_xml::{
    XmlVersion,
    escape::EscapeError,
    events::{
        BytesRef, BytesStart, Event,
        attributes::{Attribute, Attributes},
    },
    name::{NamespaceError, QName, ResolveResult},
};
use std::{borrow::Cow, mem};
use types::metadata::{XmlAttribute, XmlElement, XmlError, XmlName, XmlNode, XmlValue};

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/dav-proto/src/parser/value/tests.rs"]
mod tests;

const XML_LANG: &str = "xml:lang";
const XMLNS: &str = "xmlns";

enum LangScope<'s> {
    Property(&'s mut Option<String>),
    Element,
}

struct ValueBuilder<'v> {
    value: &'v mut XmlValue<'static>,
    open: Vec<XmlElement<'static>>,
    text: String,
}

impl<'x> Tokenizer<'x> {
    pub fn collect_xml_value(
        &mut self,
        property: &RawElement<'x>,
        lang: Option<&str>,
    ) -> Result<XmlValue<'static>> {
        let mut own_lang = None;
        let attributes =
            self.value_attributes(&property.element, LangScope::Property(&mut own_lang))?;
        let lang = match own_lang {
            Some(lang) => Some(lang),
            None => {
                self.inherited.consume(lang.map_or(0, str::len))?;
                lang.map(str::to_string)
            }
        };
        let mut value = XmlValue {
            lang: lang.filter(|lang| !lang.is_empty()).map(Cow::Owned),
            attributes,
            children: Vec::new(),
        };

        if !mem::take(&mut self.last_is_end) {
            self.collect_xml_children(&mut value)?;
        }

        value.validate().map_err(Error::Value)?;
        Ok(value)
    }

    fn collect_xml_children(&mut self, value: &mut XmlValue<'static>) -> Result<()> {
        self.with_content(|tokenizer| {
            let mut builder = ValueBuilder::new(value);
            loop {
                let raw = match tokenizer.token()? {
                    Token::ElementStart { raw, .. } | Token::UnknownElement(raw) => raw,
                    Token::ElementEnd => {
                        if builder.close() {
                            continue;
                        }
                        return Ok(());
                    }
                    Token::Content(Event::Text(content)) => {
                        builder.push_text(content.xml_content(XmlVersion::Implicit1_0));
                        continue;
                    }
                    Token::Content(Event::CData(content)) => {
                        builder.push_text(content.xml_content(XmlVersion::Implicit1_0));
                        continue;
                    }
                    Token::Content(Event::GeneralRef(reference)) => {
                        builder.push_reference(&reference)?;
                        continue;
                    }
                    Token::Eof => return Err(Token::Eof.into_unexpected()),
                    Token::Content(_) | Token::Text(_) | Token::Bytes(_) => continue,
                };

                if builder.open.len() >= XmlValue::MAX_DEPTH {
                    return Err(Error::Value(XmlError::NestingTooDeep));
                }
                let (local_name, prefix) = raw.element.name().decompose();
                builder.open(XmlElement {
                    name: XmlName {
                        namespace: raw.namespace_uri()?,
                        name: Cow::Owned(local_name.into_inner().to_string()),
                    },
                    prefix: prefix.map(|prefix| Cow::Owned(prefix.into_inner().to_string())),
                    attributes: tokenizer.value_attributes(&raw.element, LangScope::Element)?,
                    children: Vec::new(),
                });
            }
        })
    }

    fn value_attributes(
        &mut self,
        tag: &BytesStart<'_>,
        mut scope: LangScope<'_>,
    ) -> Result<Vec<XmlAttribute<'static>>> {
        let mut attributes = Vec::new();
        for attribute in unchecked_attributes(tag) {
            let attribute = attribute?;
            if attribute.key.as_namespace_binding().is_some() {
                continue;
            }
            let value = attribute
                .normalized_value(XmlVersion::Implicit1_0)?
                .into_owned();
            if let LangScope::Property(lang) = &mut scope
                && attribute.key.into_inner() == XML_LANG
            {
                if lang.replace(value).is_some() {
                    return Err(Error::Value(XmlError::DuplicateAttribute));
                }
                continue;
            }
            let (resolved, local_name) = self.xml.resolver().resolve_attribute(attribute.key);
            let namespace = match resolved {
                ResolveResult::Bound(namespace) => {
                    self.inherited.consume(namespace.0.len())?;
                    Some(Namespace::normalized_uri(namespace.0)?)
                }
                ResolveResult::Unbound => None,
                ResolveResult::Unknown(prefix) => {
                    return Err(
                        quick_xml::Error::from(NamespaceError::UnknownPrefix(prefix)).into(),
                    );
                }
            };
            attributes.push(XmlAttribute {
                name: XmlName {
                    namespace,
                    name: Cow::Owned(local_name.into_inner().to_string()),
                },
                value: Cow::Owned(value),
            });
        }
        Ok(attributes)
    }
}

pub(crate) struct RequestLang<'x> {
    request: RawElement<'x>,
    resolved: Option<Option<String>>,
}

impl<'x> RequestLang<'x> {
    pub fn new(request: RawElement<'x>) -> Self {
        RequestLang {
            request,
            resolved: None,
        }
    }

    fn get(&mut self) -> Result<Option<&str>> {
        if self.resolved.is_none() {
            self.resolved = Some(self.request.xml_lang()?);
        }
        Ok(self.resolved.as_ref().and_then(Option::as_deref))
    }
}

pub(crate) struct InheritedLang<'a, 'x> {
    prop: &'a RawElement<'x>,
    set: &'a RawElement<'x>,
    request: &'a mut RequestLang<'x>,
    resolved: Option<Option<String>>,
}

impl<'a, 'x> InheritedLang<'a, 'x> {
    pub fn new(
        prop: &'a RawElement<'x>,
        set: &'a RawElement<'x>,
        request: &'a mut RequestLang<'x>,
    ) -> Self {
        InheritedLang {
            prop,
            set,
            request,
            resolved: None,
        }
    }

    pub fn get(&mut self) -> Result<Option<&str>> {
        if self.resolved.is_none() {
            let prop_lang = self.prop.xml_lang()?;
            let set_lang = self.set.xml_lang()?;
            self.resolved = Some(prop_lang.or(set_lang));
        }
        let request_lang = self.request.get()?;
        Ok(self
            .resolved
            .as_ref()
            .and_then(Option::as_deref)
            .or(request_lang))
    }
}

impl RawElement<'_> {
    pub fn dead_name(&self) -> Result<XmlName<'static>> {
        let name = XmlName {
            namespace: self.namespace_uri()?,
            name: Cow::Owned(self.element.local_name().into_inner().to_string()),
        };
        name.validate_property().map_err(Error::Value)?;
        Ok(name)
    }

    fn namespace_uri(&self) -> Result<Option<Cow<'static, str>>> {
        self.namespace
            .as_deref()
            .map(Namespace::normalized_uri)
            .transpose()
    }

    pub fn xml_lang(&self) -> Result<Option<String>> {
        if self.element.attributes_raw().trim_ascii_start().is_empty() {
            return Ok(None);
        }
        for attribute in unchecked_attributes(&self.element) {
            let attribute = attribute?;
            if attribute.key.into_inner() == XML_LANG {
                return Ok(Some(
                    attribute
                        .normalized_value(XmlVersion::Implicit1_0)?
                        .into_owned(),
                ));
            }
        }
        Ok(None)
    }
}

fn unchecked_attributes<'t>(tag: &'t BytesStart<'_>) -> Attributes<'t> {
    let mut attributes = tag.attributes();
    attributes.with_checks(false);
    attributes
}

impl<'v> ValueBuilder<'v> {
    fn new(value: &'v mut XmlValue<'static>) -> Self {
        ValueBuilder {
            value,
            open: Vec::new(),
            text: String::new(),
        }
    }

    fn push_text(&mut self, piece: Cow<'_, str>) {
        append_text(&mut self.text, piece);
    }

    fn push_reference(&mut self, reference: &BytesRef<'_>) -> Result<()> {
        if let Some(ch) = reference.resolve_char_ref()? {
            self.text.push(ch);
            return Ok(());
        }
        let name: &str = reference;
        match predefined_entity(name) {
            Some(replacement) => {
                self.text.push_str(replacement);
                Ok(())
            }
            None => Err(quick_xml::Error::from(EscapeError::UnrecognizedEntity(
                0..name.len(),
                name.to_string(),
            ))
            .into()),
        }
    }

    fn open(&mut self, element: XmlElement<'static>) {
        self.flush_text();
        self.open.push(element);
    }

    fn close(&mut self) -> bool {
        self.flush_text();
        match self.open.pop() {
            Some(element) => {
                self.children().push(XmlNode::Element(element));
                true
            }
            None => false,
        }
    }

    fn flush_text(&mut self) {
        if !self.text.is_empty() {
            let text = mem::take(&mut self.text);
            self.children().push(XmlNode::Text(Cow::Owned(text)));
        }
    }

    fn children(&mut self) -> &mut Vec<XmlNode<'static>> {
        match self.open.last_mut() {
            Some(element) => &mut element.children,
            None => &mut self.value.children,
        }
    }
}

impl Namespace {
    pub(super) fn try_parse_escaped_uri(raw: &str) -> Option<&'static (Namespace, &'static str)> {
        raw.contains('&')
            .then(|| Namespace::unescaped_uri(raw).ok())
            .flatten()
            .and_then(|uri| Namespace::try_parse_uri(uri.as_bytes()))
    }

    pub(super) fn extension_uri(raw: &str) -> Option<&'static str> {
        hashify::map!(raw.as_bytes(), &'static str,
            "http://me.com/_namespace/" => "http://me.com/_namespace/",
            "urn:mobileme:davservices" => "urn:mobileme:davservices",
            "http://owncloud.org/ns" => "http://owncloud.org/ns",
            "http://nextcloud.org/ns" => "http://nextcloud.org/ns",
            "http://sabredav.org/ns" => "http://sabredav.org/ns"
        )
        .copied()
    }

    fn normalized_uri(raw: &str) -> Result<Cow<'static, str>> {
        if let Some((_, uri)) = Namespace::try_parse_uri(raw.as_bytes()) {
            Ok(Cow::Borrowed(uri))
        } else if let Some(uri) = Namespace::extension_uri(raw) {
            Ok(Cow::Borrowed(uri))
        } else if raw
            .bytes()
            .any(|byte| matches!(byte, b'&' | b'\t' | b'\n' | b'\r'))
        {
            Ok(Cow::Owned(Namespace::unescaped_uri(raw)?.into_owned()))
        } else {
            Ok(Cow::Owned(raw.to_string()))
        }
    }

    fn unescaped_uri(raw: &str) -> quick_xml::Result<Cow<'_, str>> {
        Attribute {
            key: QName(XMLNS),
            value: Cow::Borrowed(raw),
        }
        .normalized_value(XmlVersion::Implicit1_0)
    }
}
