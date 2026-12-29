/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    responses::WriteXml,
    schema::{
        Namespace, Namespaces,
        response::{List, MkColResponse, PropStat},
    },
};

impl WriteXml for MkColResponse {
    fn write_xml(&self, out: &mut String) {
        if !self.mkcalendar {
            out.push_str("<D:mkcol-response ");
            self.namespaces.write_xml(out);
            out.push('>');
            self.propstat.write_xml(out);
            out.push_str("</D:mkcol-response>");
        } else {
            out.push_str("<A:mkcalendar-response ");
            self.namespaces.write_xml(out);
            out.push('>');
            self.propstat.write_xml(out);
            out.push_str("</A:mkcalendar-response>");
        }
    }
}

impl MkColResponse {
    pub fn to_xml(&self) -> String {
        self.to_document()
    }

    pub fn new(propstat: Vec<PropStat>) -> Self {
        Self {
            namespaces: Namespaces::default(),
            propstat: List(propstat),
            mkcalendar: false,
        }
    }

    pub fn with_mkcalendar(mut self, mkcalendar: bool) -> Self {
        self.mkcalendar = mkcalendar;
        if mkcalendar {
            self.namespaces.set(Namespace::CalDav);
        }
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
}
