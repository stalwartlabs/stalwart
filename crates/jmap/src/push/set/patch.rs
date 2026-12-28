/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::EXPIRES_MAX;
use crate::{
    api::set::{PatchObject, PatchTarget},
    push::email_push::ParseEmailPush,
};
use common::auth::AccessToken;
use email::push::{EmailPush, Keys, PushSubscription};
use encodify::base64::{Base64, Padding, URL_SAFE};
use jmap_proto::{
    error::set::SetError,
    object::push_subscription::{self, PushSubscriptionProperty, PushSubscriptionValue},
};
use jmap_tools::{Key, Map, Value};
use store::write::now;
use utils::{map::bitmap::Bitmap, outbound::OutboundPolicy};

const URL_SAFE_INDIFFERENT: Base64 = URL_SAFE.with_padding(Padding::Optional);
const AUTH_SECRET_LEN: usize = 16;

trait ParseKeys: Sized {
    fn parse(
        value: &Map<'_, PushSubscriptionProperty, PushSubscriptionValue>,
    ) -> Result<Self, &'static str>;
}

impl PatchObject<push_subscription::PushSubscription> for PushSubscription {
    type Context<'x> = &'x AccessToken;

    fn apply_property(
        &mut self,
        target: PatchTarget,
        property: PushSubscriptionProperty,
        value: Value<'_, PushSubscriptionProperty, PushSubscriptionValue>,
        access_token: &AccessToken,
    ) -> Result<(), SetError<PushSubscriptionProperty>> {
        let is_create = target.is_create();

        match (property, value) {
            (PushSubscriptionProperty::DeviceClientId, Value::Str(value))
                if is_create && value.len() < 255 =>
            {
                self.device_client_id = value.into_owned();
            }
            (PushSubscriptionProperty::Url, Value::Str(value))
                if is_create && value.len() < 512 =>
            {
                OutboundPolicy::PublicOnly
                    .parse_url(value.as_ref())
                    .map_err(|err| {
                        SetError::invalid_property(PushSubscriptionProperty::Url, err.as_str())
                    })?;
                self.url = value.into_owned();
            }
            (PushSubscriptionProperty::Keys, Value::Object(value))
                if is_create && value.len() == 2 =>
            {
                self.keys = Some(Keys::parse(&value).map_err(|description| {
                    SetError::invalid_property(PushSubscriptionProperty::Keys, description)
                })?);
            }
            (PushSubscriptionProperty::Keys, Value::Null) => {
                self.keys = None;
            }
            (
                PushSubscriptionProperty::Expires,
                Value::Element(PushSubscriptionValue::Date(value)),
            ) => {
                self.expires = value.timestamp().clamp(1, now() as i64 + EXPIRES_MAX) as u64;
            }
            (PushSubscriptionProperty::Expires, Value::Null) => {
                self.expires = now() + EXPIRES_MAX as u64;
            }
            (PushSubscriptionProperty::Types, value @ (Value::Array(_) | Value::Null)) => {
                self.types = match value {
                    Value::Array(types) => types
                        .into_iter()
                        .map(|item| match item {
                            Value::Element(PushSubscriptionValue::Types(typ)) => Ok(typ),
                            _ => Err(SetError::invalid_property(
                                PushSubscriptionProperty::Types,
                                "Invalid data type.",
                            )),
                        })
                        .collect::<Result<_, _>>()?,
                    _ => Bitmap::all(),
                };
                if !is_create {
                    access_token.restrict_data_types(&mut self.types);
                }
            }
            (PushSubscriptionProperty::VerificationCode, Value::Str(value)) if !is_create => {
                if self.verification_code != value {
                    return Err(SetError::invalid_property(
                        PushSubscriptionProperty::VerificationCode,
                        "Verification code does not match.",
                    ));
                }
                self.verified = true;
            }
            (PushSubscriptionProperty::VerificationCode, Value::Null) => {}
            (PushSubscriptionProperty::EmailPush, Value::Null) => {
                self.email_push.clear();
            }
            (PushSubscriptionProperty::EmailPush, Value::Object(configs)) => {
                self.email_push = EmailPush::parse_all(&configs, access_token)?;
            }
            (PushSubscriptionProperty::Id, value) => {
                target.check_id(PushSubscriptionProperty::Id, &value)?;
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

impl ParseKeys for Keys {
    fn parse(
        value: &Map<'_, PushSubscriptionProperty, PushSubscriptionValue>,
    ) -> Result<Self, &'static str> {
        let decode = |property| {
            value
                .get(&Key::Property(property))
                .and_then(|value| value.as_str())
                .and_then(|value| URL_SAFE_INDIFFERENT.decode(value.as_bytes()).ok())
        };
        let (Some(auth), Some(p256dh)) = (
            decode(PushSubscriptionProperty::Auth),
            decode(PushSubscriptionProperty::P256dh),
        ) else {
            return Err("Failed to decode keys.");
        };

        if p256::PublicKey::from_sec1_bytes(&p256dh).is_err() {
            return Err("Invalid P-256 ECDH public key.");
        }
        if auth.len() != AUTH_SECRET_LEN {
            return Err("Invalid auth secret, expected 16 octets.");
        }

        Ok(Keys { auth, p256dh })
    }
}
