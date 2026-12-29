/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::SubmissionError;
use email::{
    message::metadata::{ArchivedMessageMetadata, HeaderId},
    submission::{Address, Envelope},
};
use jmap_proto::{
    error::set::{SetError, SetErrorType},
    object::email_submission::{EmailSubmissionProperty, EmailSubmissionValue},
};
use jmap_tools::{Key, Map, Value};
use mail_parser::HeaderForm;
use smtp_proto::{
    MailFrom, Mtrk, RcptTo,
    address::EnvelopeAddress,
    request::parser::Rfc5321Parser,
    xtext::{Utf8AddrXText, XText},
};
use std::{borrow::Cow, fmt::Write};
use store::ahash::AHashSet;
use utils::{map::vec_map::VecMap, sanitize_envelope_address};

#[derive(Default)]
pub(super) struct SubmissionEnvelope {
    pub mail_from: Option<MailFrom<Cow<'static, str>>>,
    pub rcpt_to: Vec<RcptTo<Cow<'static, str>>>,
    pub stored: Envelope,
    addresses: AHashSet<String>,
}

struct AddressObject {
    email: String,
    parameters: Option<VecMap<String, Option<String>>>,
    smtp_parameters: Cow<'static, str>,
}

trait IntoStatic {
    type Static;

    fn into_static(self) -> Self::Static;
}

impl SubmissionEnvelope {
    pub fn parse(
        object: Map<'_, EmailSubmissionProperty, EmailSubmissionValue>,
    ) -> Result<Self, SubmissionError> {
        let mut envelope = SubmissionEnvelope::default();
        for (property, value) in object.into_vec() {
            match (property, value) {
                (Key::Property(EmailSubmissionProperty::MailFrom), value) => {
                    let (mail_from, stored) = AddressObject::parse(value)?.into_mail_from()?;
                    envelope.mail_from = Some(mail_from);
                    envelope.stored.mail_from = stored;
                }
                (Key::Property(EmailSubmissionProperty::RcptTo), Value::Array(recipients)) => {
                    for recipient in recipients {
                        let (rcpt_to, stored) = AddressObject::parse(recipient)?.into_rcpt_to()?;
                        envelope.add_recipient(rcpt_to, stored);
                    }
                }
                _ => {
                    return Err(SetError::invalid_property(
                        EmailSubmissionProperty::Envelope,
                        "Invalid object property.",
                    ));
                }
            }
        }
        Ok(envelope)
    }

    pub fn sender(
        &mut self,
        identity: &str,
    ) -> Result<MailFrom<Cow<'static, str>>, SubmissionError> {
        match self.mail_from.take() {
            Some(mail_from) if mail_from.address.eq_ignore_ascii_case(identity) => Ok(mail_from),
            Some(_) => Err(SetError::new(SetErrorType::ForbiddenFrom)
                .with_description("Envelope mailFrom does not match identity email address.")),
            None => {
                self.stored.mail_from = Address {
                    email: identity.to_string(),
                    parameters: None,
                };
                Ok(MailFrom {
                    address: Cow::Owned(identity.to_string()),
                    ..Default::default()
                })
            }
        }
    }

    pub fn add_header_recipients(
        &mut self,
        metadata: &ArchivedMessageMetadata,
        raw_headers: &[u8],
    ) {
        for header in metadata.root().root_part().headers().iter() {
            if !matches!(header.id(), HeaderId::TO | HeaderId::CC | HeaderId::BCC) {
                continue;
            }
            let Some(raw) = header.raw_value(raw_headers) else {
                continue;
            };
            let parsed = HeaderForm::Addresses.parse(raw);
            let Some(list) = parsed.value().as_address() else {
                continue;
            };
            for address in list
                .mailboxes()
                .filter_map(|mailbox| mailbox.address().and_then(sanitize_envelope_address))
            {
                self.add_recipient(
                    RcptTo {
                        address: Cow::Owned(address.clone()),
                        ..Default::default()
                    },
                    Address {
                        email: address,
                        parameters: None,
                    },
                );
            }
        }
    }

    pub fn has_valid_recipients(&self) -> bool {
        self.rcpt_to
            .iter()
            .all(|rcpt| EnvelopeAddress::parse(&rcpt.address).is_some())
    }

    fn add_recipient(&mut self, rcpt_to: RcptTo<Cow<'static, str>>, stored: Address) {
        if self.addresses.insert(stored.email.clone()) {
            self.rcpt_to.push(rcpt_to);
            self.stored.rcpt_to.push(stored);
        }
    }
}

impl AddressObject {
    fn parse(
        value: Value<'_, EmailSubmissionProperty, EmailSubmissionValue>,
    ) -> Result<Self, SubmissionError> {
        let Value::Object(mut object) = value else {
            return Err(SetError::invalid_property(
                EmailSubmissionProperty::Envelope,
                "Invalid envelope object.",
            ));
        };
        let Some(Value::Str(address)) =
            object.remove(&Key::Property(EmailSubmissionProperty::Email))
        else {
            return Err(SetError::invalid_property(
                EmailSubmissionProperty::Envelope,
                "Missing e-mail address field.",
            ));
        };
        let email = sanitize_envelope_address(&address).ok_or_else(|| {
            SetError::invalid_property(
                EmailSubmissionProperty::Envelope,
                format!("Invalid e-mail address {address:?}."),
            )
        })?;
        let Some(Value::Object(object)) =
            object.remove(&Key::Property(EmailSubmissionProperty::Parameters))
        else {
            return Ok(AddressObject {
                email,
                parameters: None,
                smtp_parameters: Cow::Borrowed("\n"),
            });
        };

        let mut parameters = VecMap::with_capacity(object.len());
        let mut smtp_parameters = String::new();
        for (name, value) in object.into_vec() {
            let name = name.into_string();
            if name.is_empty() {
                continue;
            }
            if !smtp_parameters.is_empty() {
                smtp_parameters.push(' ');
            }
            smtp_parameters.push_str(&name);
            if let Value::Str(value) = value {
                smtp_parameters.push('=');
                Self::write_parameter_value(&mut smtp_parameters, &name, &value);
                parameters.append(name, Some(value.into_owned()));
            } else {
                parameters.append(name, None);
            }
        }
        smtp_parameters.push('\n');

        Ok(AddressObject {
            email,
            parameters: Some(parameters),
            smtp_parameters: Cow::Owned(smtp_parameters),
        })
    }

    fn write_parameter_value(smtp_parameters: &mut String, name: &str, value: &str) {
        hashify::fnc_map_ignore_case!(name.as_bytes(),
            b"ENVID" => { let _ = write!(smtp_parameters, "{}", XText(value)); },
            b"AUTH" => { let _ = write!(smtp_parameters, "{}", XText(value)); },
            b"ORCPT" => {
                let _ = match value.split_once(';') {
                    Some((kind, address)) if kind.eq_ignore_ascii_case("utf-8") => {
                        write!(smtp_parameters, "{kind};{}", Utf8AddrXText(address))
                    }
                    Some((kind, address)) => write!(smtp_parameters, "{};{}", XText(kind), XText(address)),
                    None => write!(smtp_parameters, "{}", XText(value)),
                };
            },
            _ => { smtp_parameters.push_str(value); }
        )
    }

    fn into_mail_from(self) -> Result<(MailFrom<Cow<'static, str>>, Address), SubmissionError> {
        let mail_from = Rfc5321Parser::new(&mut self.smtp_parameters.as_bytes().iter())
            .mail_from_parameters(Cow::Borrowed(&self.email))
            .map_err(|err| {
                SetError::invalid_property(
                    EmailSubmissionProperty::Envelope,
                    format!("Failed to parse mailFrom parameters: {err}."),
                )
            })?
            .into_static();
        Ok((mail_from, self.into_stored()))
    }

    fn into_rcpt_to(self) -> Result<(RcptTo<Cow<'static, str>>, Address), SubmissionError> {
        let rcpt_to = Rfc5321Parser::new(&mut self.smtp_parameters.as_bytes().iter())
            .rcpt_to_parameters(Cow::Borrowed(&self.email))
            .map_err(|err| {
                SetError::invalid_property(
                    EmailSubmissionProperty::Envelope,
                    format!("Failed to parse rcptTo parameters: {err}."),
                )
            })?
            .into_static();
        Ok((rcpt_to, self.into_stored()))
    }

    fn into_stored(self) -> Address {
        Address {
            email: self.email,
            parameters: self.parameters,
        }
    }
}

impl IntoStatic for Cow<'_, str> {
    type Static = Cow<'static, str>;

    fn into_static(self) -> Self::Static {
        Cow::Owned(self.into_owned())
    }
}

impl IntoStatic for Mtrk<Cow<'_, str>> {
    type Static = Mtrk<Cow<'static, str>>;

    fn into_static(self) -> Self::Static {
        Mtrk {
            certifier: self.certifier.into_static(),
            timeout: self.timeout,
        }
    }
}

impl IntoStatic for MailFrom<Cow<'_, str>> {
    type Static = MailFrom<Cow<'static, str>>;

    fn into_static(self) -> Self::Static {
        MailFrom {
            address: self.address.into_static(),
            flags: self.flags,
            size: self.size,
            trans_id: self.trans_id.map(IntoStatic::into_static),
            by: self.by,
            env_id: self.env_id.map(IntoStatic::into_static),
            solicit: self.solicit.map(IntoStatic::into_static),
            mtrk: self.mtrk.map(IntoStatic::into_static),
            auth: self.auth.map(IntoStatic::into_static),
            hold_for: self.hold_for,
            hold_until: self.hold_until,
            mt_priority: self.mt_priority,
        }
    }
}

impl IntoStatic for RcptTo<Cow<'_, str>> {
    type Static = RcptTo<Cow<'static, str>>;

    fn into_static(self) -> Self::Static {
        RcptTo {
            address: self.address.into_static(),
            orcpt: self.orcpt.map(IntoStatic::into_static),
            rrvs: self.rrvs,
            flags: self.flags,
        }
    }
}
