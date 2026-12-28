/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    responses::{BorrowedHref, Constant, DOCUMENT_CAPACITY, WriteXml, XML_DECLARATION, XmlEscape},
    schema::{
        Namespace, Namespaces,
        property::{DavProperty, DavValue},
        response::{
            Condition, Href, List, Location, MultiStatus, PropStat, RenderedResponse, Response,
            ResponseDescription, ResponseType, ResponseWriter, Status, SyncToken,
        },
    },
};
use hyper::StatusCode;
use std::ops::Range;

impl WriteXml for Response {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:response>");
        self.href.write_xml(out);
        self.typ.write_xml(out);
        if let Some(error) = &self.error {
            error.write_xml(out);
        }
        if let Some(response_description) = &self.response_description {
            response_description.write_xml(out);
        }
        if let Some(location) = &self.location {
            location.write_xml(out);
        }
        out.push_str("</D:response>");
    }
}

impl WriteXml for ResponseType {
    fn write_xml(&self, out: &mut String) {
        match self {
            ResponseType::PropStat(list) => list.write_xml(out),
            ResponseType::Status(status) => status.write_xml(out),
        }
    }
}

impl WriteXml for RenderedResponse {
    fn write_xml(&self, out: &mut String) {
        out.push_str(&self.0);
    }
}

impl MultiStatus {
    pub fn new(responses: impl IntoIterator<Item = Response>) -> Self {
        let mut status = MultiStatus::default();
        for response in responses {
            status.add_response(response);
        }
        status
    }

    pub fn not_found(href: impl Into<String>) -> Self {
        MultiStatus::new([Response::new_status(href, StatusCode::NOT_FOUND)
            .with_response_description("No resources found")])
    }

    pub fn add_response(&mut self, response: Response) {
        response.write_xml(self.body());
    }

    pub fn start_response(&mut self, href: &str) -> ResponseWriter<'_> {
        let out = self.body();
        let start = out.len();
        out.push_str("<D:response>");
        BorrowedHref(href).write_xml(out);
        ResponseWriter {
            out,
            start,
            has_propstat: false,
            has_values: false,
        }
    }

    pub fn with_response_description(mut self, response_description: impl Into<String>) -> Self {
        self.response_description = Some(ResponseDescription(response_description.into()));
        self
    }

    pub fn with_namespaces(mut self, namespaces: Namespaces) -> Self {
        self.namespaces.merge(namespaces);
        self
    }

    pub fn with_namespace(mut self, namespace: Namespace) -> Self {
        self.namespaces.set(namespace);
        self
    }

    pub fn set_namespace(&mut self, namespace: Namespace) {
        self.namespaces.set(namespace);
    }

    pub fn with_sync_token(mut self, sync_token: impl Into<String>) -> Self {
        self.sync_token = Some(SyncToken(sync_token.into()));
        self
    }

    pub fn set_sync_token(&mut self, sync_token: impl Into<String>) {
        self.sync_token = Some(SyncToken(sync_token.into()));
    }

    pub fn is_empty(&self) -> bool {
        self.body.len() == self.head_len
    }

    pub fn into_xml(mut self) -> String {
        if self.body.is_empty() {
            self.body();
        } else if self.namespaces != self.head_namespaces {
            let mut head = String::with_capacity(DOCUMENT_CAPACITY);
            self.namespaces.write_multistatus_head(&mut head);
            self.body.replace_range(..self.head_len, &head);
        }
        let mut out = self.body;
        if let Some(response_description) = &self.response_description {
            response_description.write_xml(&mut out);
        }
        if let Some(sync_token) = &self.sync_token {
            sync_token.write_xml(&mut out);
        }
        out.push_str("</D:multistatus>");
        out
    }

    pub fn into_rendered(mut self) -> Option<RenderedResponse> {
        (!self.is_empty()).then(|| RenderedResponse(self.body.split_off(self.head_len)))
    }

    fn body(&mut self) -> &mut String {
        if self.body.is_empty() {
            self.body.reserve(DOCUMENT_CAPACITY);
            self.namespaces.write_multistatus_head(&mut self.body);
            self.head_namespaces = self.namespaces;
            self.head_len = self.body.len();
        }
        &mut self.body
    }
}

impl ResponseWriter<'_> {
    pub fn value(&mut self, property: &DavProperty, value: &DavValue) {
        self.open_values();
        property.write_value(value, self.out);
    }

    pub fn text(&mut self, property: &DavProperty, text: &str) {
        self.open_values();
        property.write_live(self.out, |out| text.write_escaped_to(out));
    }

    pub fn constant(&mut self, property: &DavProperty, value: Constant) {
        self.open_values();
        property.write_live(self.out, |out| out.push_str(value.0));
    }

    pub fn cdata(
        &mut self,
        property: &DavProperty,
        size_hint: usize,
        write: impl FnOnce(&mut String) -> bool,
    ) -> bool {
        if size_hint > 0 {
            self.out
                .reserve(size_hint.saturating_add(DOCUMENT_CAPACITY));
        }
        let (start, has_values, has_propstat) =
            (self.out.len(), self.has_values, self.has_propstat);
        self.open_values();
        let is_written = property.write_cdata(self.out, write);
        if !is_written {
            self.out.truncate(start);
            self.has_values = has_values;
            self.has_propstat = has_propstat;
        }
        is_written
    }

    pub fn names<'x>(
        &mut self,
        properties: impl IntoIterator<Item = &'x DavProperty>,
        status: StatusCode,
    ) -> Range<usize> {
        self.close_values();
        let start = self.out.len();
        self.propstat(properties, status, None);
        start..self.out.len()
    }

    pub fn repeat_names(&mut self, written: Range<usize>) -> bool {
        self.close_values();
        let is_written = self.out.get(written.clone()).is_some();
        if is_written {
            self.has_propstat = true;
            self.out.extend_from_within(written);
        }
        is_written
    }

    pub fn names_with_error<'x>(
        &mut self,
        properties: impl IntoIterator<Item = &'x DavProperty>,
        status: StatusCode,
        error: impl Into<Condition>,
    ) {
        self.propstat(properties, status, Some(error.into()));
    }

    pub fn finish(mut self) {
        self.close_values();
        if !self.has_propstat {
            self.names([], StatusCode::OK);
        }
        self.out.push_str("</D:response>");
    }

    pub fn cancel(self) {
        self.out.truncate(self.start);
    }

    fn propstat<'x>(
        &mut self,
        properties: impl IntoIterator<Item = &'x DavProperty>,
        status: StatusCode,
        error: Option<Condition>,
    ) {
        self.close_values();
        self.has_propstat = true;
        self.out.push_str("<D:propstat><D:prop>");
        for property in properties {
            property.write_value(&DavValue::Null, self.out);
        }
        self.out.push_str("</D:prop>");
        Status(status).write_xml(self.out);
        if let Some(error) = error {
            error.write_xml(self.out);
        }
        self.out.push_str("</D:propstat>");
    }

    fn open_values(&mut self) {
        if !self.has_values {
            self.has_values = true;
            self.has_propstat = true;
            self.out.push_str("<D:propstat><D:prop>");
        }
    }

    fn close_values(&mut self) {
        if self.has_values {
            self.has_values = false;
            self.out.push_str("</D:prop>");
            Status(StatusCode::OK).write_xml(self.out);
            self.out.push_str("</D:propstat>");
        }
    }
}

impl Namespaces {
    fn write_multistatus_head(self, out: &mut String) {
        out.push_str(XML_DECLARATION);
        out.push_str("<D:multistatus ");
        self.write_xml(out);
        out.push('>');
    }
}

impl Response {
    pub fn new_propstat(href: impl Into<Href>, propstat: Vec<PropStat>) -> Self {
        Response {
            href: href.into(),
            typ: ResponseType::PropStat(List(propstat)),
            error: None,
            response_description: None,
            location: None,
        }
    }

    pub fn new_status(href: impl Into<String>, status: StatusCode) -> Self {
        Response {
            href: Href(href.into()),
            typ: ResponseType::Status(Status(status)),
            error: None,
            response_description: None,
            location: None,
        }
    }

    pub fn with_error(mut self, error: impl Into<Condition>) -> Self {
        self.error = Some(error.into());
        self
    }

    pub fn with_response_description(mut self, response_description: impl Into<String>) -> Self {
        self.response_description = Some(ResponseDescription(response_description.into()));
        self
    }

    pub fn with_location(mut self, location: impl Into<String>) -> Self {
        self.location = Some(Location(Href(location.into())));
        self
    }
}
