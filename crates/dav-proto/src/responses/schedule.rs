/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    responses::{WriteXml, XmlCdataEscape, XmlEscape},
    schema::{
        Namespaces,
        response::{ScheduleResponse, ScheduleResponseItem},
    },
};

const NAMESPACE: Namespaces = Namespaces {
    cal: true,
    card: false,
    cs: false,
    ical: false,
};

impl ScheduleResponse {
    pub fn to_xml(&self) -> String {
        self.to_document()
    }
}

impl WriteXml for ScheduleResponse {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<A:schedule-response ");
        NAMESPACE.write_xml(out);
        out.push('>');
        self.items.write_xml(out);
        out.push_str("</A:schedule-response>");
    }
}

impl WriteXml for ScheduleResponseItem {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<A:response><A:recipient>");
        self.recipient.write_xml(out);
        out.push_str("</A:recipient><A:request-status>");
        self.request_status.write_escaped_to(out);
        out.push_str("</A:request-status>");

        if let Some(calendar_data) = &self.calendar_data {
            out.push_str("<A:calendar-data>");
            calendar_data.write_cdata_escaped_to(out);
            out.push_str("</A:calendar-data>");
        }
        out.push_str("</A:response>");
    }
}
