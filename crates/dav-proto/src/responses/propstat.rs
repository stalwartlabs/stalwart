/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    responses::WriteXml,
    schema::{
        request::DavPropertyValue,
        response::{Condition, List, Prop, PropStat, ResponseDescription, Status},
    },
};
use hyper::StatusCode;

impl WriteXml for PropStat {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:propstat>");
        self.prop.write_xml(out);
        self.status.write_xml(out);
        if let Some(error) = &self.error {
            error.write_xml(out);
        }
        if let Some(response_description) = &self.response_description {
            response_description.write_xml(out);
        }
        out.push_str("</D:propstat>");
    }
}

impl WriteXml for Prop {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:prop>");
        self.0.write_xml(out);
        out.push_str("</D:prop>");
    }
}

impl PropStat {
    #[cfg(all(test, stalwart_tests))]
    pub(crate) fn new(prop: impl Into<DavPropertyValue>) -> Self {
        PropStat {
            prop: Prop(List(vec![prop.into()])),
            status: Status(StatusCode::OK),
            error: None,
            response_description: None,
        }
    }

    pub fn new_list(props: Vec<DavPropertyValue>) -> Self {
        PropStat {
            prop: Prop(List(props)),
            status: Status(StatusCode::OK),
            error: None,
            response_description: None,
        }
    }

    pub fn with_prop(mut self, prop: impl Into<DavPropertyValue>) -> Self {
        self.prop.0.0.push(prop.into());
        self
    }

    pub fn with_status(mut self, status: StatusCode) -> Self {
        self.status = Status(status);
        self
    }

    pub fn with_error(mut self, error: impl Into<Condition>) -> Self {
        self.error = Some(error.into());
        self
    }

    pub fn with_response_description(mut self, response_description: impl Into<String>) -> Self {
        self.response_description = Some(ResponseDescription(response_description.into()));
        self
    }
}
