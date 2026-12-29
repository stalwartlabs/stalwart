/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::api::set::{PatchObject, PatchTarget};
use email::identity::{EmailAddress, Identity};
use jmap_proto::{
    error::set::SetError,
    object::identity::{self, IdentityProperty, IdentityValue},
};
use jmap_tools::{Key, Value};
use utils::sanitize_email;

const MAX_LEN: usize = 255;

trait ParseAddress: Sized {
    fn parse(value: Value<'_, IdentityProperty, IdentityValue>) -> Option<Self>;

    fn parse_list(
        property: IdentityProperty,
        values: Vec<Value<'_, IdentityProperty, IdentityValue>>,
    ) -> Result<Vec<Self>, SetError<IdentityProperty>>;
}

impl PatchObject<identity::Identity> for Identity {
    type Context<'x> = usize;

    fn apply_property(
        &mut self,
        target: PatchTarget,
        property: IdentityProperty,
        value: Value<'_, IdentityProperty, IdentityValue>,
        max_signature_size: usize,
    ) -> Result<(), SetError<IdentityProperty>> {
        match (property, value) {
            (IdentityProperty::Name, Value::Str(value)) if value.len() < MAX_LEN => {
                self.name = value.into_owned();
            }
            (IdentityProperty::Email, Value::Str(value))
                if target.is_create() && value.len() < MAX_LEN =>
            {
                self.email = sanitize_email(&value).ok_or_else(|| {
                    SetError::invalid_property(IdentityProperty::Email, "Invalid e-mail address.")
                })?;
            }
            (IdentityProperty::TextSignature, Value::Str(value))
                if value.len() <= max_signature_size =>
            {
                self.text_signature = value.into_owned();
            }
            (IdentityProperty::HtmlSignature, Value::Str(value))
                if value.len() <= max_signature_size =>
            {
                self.html_signature = value.into_owned();
            }
            (IdentityProperty::ReplyTo, Value::Array(values)) => {
                self.reply_to = Some(EmailAddress::parse_list(IdentityProperty::ReplyTo, values)?);
            }
            (IdentityProperty::Bcc, Value::Array(values)) => {
                self.bcc = Some(EmailAddress::parse_list(IdentityProperty::Bcc, values)?);
            }
            (IdentityProperty::Name, Value::Null) => self.name.clear(),
            (IdentityProperty::TextSignature, Value::Null) => self.text_signature.clear(),
            (IdentityProperty::HtmlSignature, Value::Null) => self.html_signature.clear(),
            (IdentityProperty::ReplyTo, Value::Null) => self.reply_to = None,
            (IdentityProperty::Bcc, Value::Null) => self.bcc = None,
            (IdentityProperty::Id, value) => {
                target.check_id(IdentityProperty::Id, &value)?;
            }
            (property, _) => {
                return Err(SetError::invalid_property(
                    property,
                    "Field could not be set.",
                ));
            }
        }

        Ok(())
    }
}

impl ParseAddress for EmailAddress {
    fn parse(value: Value<'_, IdentityProperty, IdentityValue>) -> Option<Self> {
        let mut address = EmailAddress {
            name: None,
            email: String::new(),
        };
        for (key, value) in value.into_object()?.into_vec() {
            match (key, value) {
                (Key::Property(IdentityProperty::Email), Value::Str(value))
                    if value.len() < MAX_LEN =>
                {
                    address.email = value.into_owned();
                }
                (Key::Property(IdentityProperty::Name), Value::Str(value))
                    if value.len() < MAX_LEN =>
                {
                    address.name = Some(value.into_owned());
                }
                (Key::Property(IdentityProperty::Name), Value::Null) => {}
                _ => return None,
            }
        }

        (!address.email.is_empty()).then_some(address)
    }

    fn parse_list(
        property: IdentityProperty,
        values: Vec<Value<'_, IdentityProperty, IdentityValue>>,
    ) -> Result<Vec<Self>, SetError<IdentityProperty>> {
        values
            .into_iter()
            .map(EmailAddress::parse)
            .collect::<Option<_>>()
            .ok_or_else(|| SetError::invalid_property(property, "Invalid e-mail address object."))
    }
}
