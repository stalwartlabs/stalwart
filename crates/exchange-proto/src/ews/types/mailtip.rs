/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::value::{EwsValue, T, enum_set};
use crate::{
    ews::{
        parser::{ParseErrorKind, Parser, Result},
        schema::{MailTipType, ServiceConfigurationName},
    },
    xml::{Attrs, XmlWriter},
};
use std::borrow::Cow;

enum_set!(pub struct MailTipSet(MailTipType) list known);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestedConfiguration<'a> {
    Known(ServiceConfigurationName),
    Unknown(Cow<'a, str>),
}

impl<'a> EwsValue<'a> for RequestedConfiguration<'a> {
    fn parse(p: &mut Parser<'a>, _: &Attrs<'a>) -> Result<Self> {
        let text = p.text()?;
        let name = text.trim_ascii();
        if name.is_empty() {
            return Err(p.error(ParseErrorKind::InvalidValue("ServiceConfigurationName")));
        }
        Ok(match ServiceConfigurationName::parse(name.as_bytes()) {
            Some(name) => RequestedConfiguration::Known(name),
            None => RequestedConfiguration::Unknown(text),
        })
    }

    fn write(&self, w: &mut XmlWriter<'_>, local: &str) {
        match self {
            RequestedConfiguration::Known(name) => name.write(w, local),
            RequestedConfiguration::Unknown(name) => w.leaf(T, local, name),
        }
    }
}
