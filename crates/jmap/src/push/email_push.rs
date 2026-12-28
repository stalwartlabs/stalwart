/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::filter::FilterTokens;
use common::auth::AccessToken;
use email::push::{ArchivedEmailPush, EmailPush, Urgency};
use jmap_proto::{
    error::set::SetError,
    method::query::FilterWrapper,
    object::{
        email::{EmailFilter, EmailProperty},
        push_subscription::{EmailPushProperty, PushSubscriptionProperty, PushSubscriptionValue},
    },
};
use jmap_tools::{Key, Map, Property, Value};
use registry::schema::enums::Permission;
use serde::Deserialize;
use std::str::FromStr;
use types::id::Id;

type ConfigMap<'x> = Map<'x, PushSubscriptionProperty, PushSubscriptionValue>;
type ConfigValue<'x> = Value<'x, PushSubscriptionProperty, PushSubscriptionValue>;
type ConfigError = SetError<PushSubscriptionProperty>;

pub(super) trait ParseEmailPush: Sized {
    fn parse_all(
        configs: &ConfigMap<'_>,
        access_token: &AccessToken,
    ) -> Result<Vec<Self>, ConfigError>;

    fn parse(account_id: u32, config: &ConfigValue<'_>) -> Result<Self, &'static str>;
}

pub(super) trait EmailPushConfig {
    fn to_value(&self) -> ConfigValue<'static>;
}

trait ParseUrgency: Sized {
    fn parse(value: &str) -> Option<Self>;
}

impl ParseEmailPush for EmailPush {
    fn parse_all(
        configs: &ConfigMap<'_>,
        access_token: &AccessToken,
    ) -> Result<Vec<Self>, ConfigError> {
        if !configs.is_empty() && !access_token.has_permission(Permission::JmapEmailGet) {
            return Err(SetError::forbidden()
                .with_description("Email push requires permission to read emails."));
        }

        let mut result = Vec::with_capacity(configs.len());
        for (account_key, config) in configs.iter() {
            let account_id = Id::from_str(account_key.to_string().as_ref())
                .map(|id| id.document_id())
                .map_err(|_| {
                    SetError::invalid_property(
                        PushSubscriptionProperty::EmailPush,
                        "Invalid account id in emailPush map.",
                    )
                })?;
            if !access_token.is_member(account_id) {
                return Err(SetError::forbidden()
                    .with_description("No access to one of the accounts in the emailPush map."));
            }
            result.push(EmailPush::parse(account_id, config).map_err(|description| {
                SetError::invalid_property(PushSubscriptionProperty::EmailPush, description)
            })?);
        }

        Ok(result)
    }

    fn parse(account_id: u32, config: &ConfigValue<'_>) -> Result<Self, &'static str> {
        let config = config
            .as_object()
            .ok_or("EmailPushConfig must be an object.")?;
        let mut email_push = EmailPush {
            account_id,
            ..Default::default()
        };

        for (key, value) in config.iter() {
            let key = key.to_string();
            hashify::fnc_map!(key.as_bytes(),
                b"filter" => {
                    email_push.filter = FilterWrapper::<EmailFilter>::deserialize(value)
                        .map_err(|_| "Invalid filter.")?
                        .filter;
                },
                b"properties" => {
                    let properties = value
                        .as_array()
                        .ok_or("EmailPushConfig properties must be an array.")?;
                    for property in properties {
                        let name = property.as_str().ok_or("Email property must be a string.")?;
                        let property = EmailProperty::try_parse(None, name.as_ref())
                            .ok_or("Unknown email property.")?;
                        email_push.properties.push(
                            EmailPushProperty::try_from(&property)
                                .map_err(|_| "Unsupported email push property.")?,
                        );
                    }
                },
                b"urgency" => {
                    email_push.urgency = value
                        .as_str()
                        .and_then(|value| Urgency::parse(value.as_ref()))
                        .ok_or("Invalid urgency value.")?;
                },
                _ => {
                    return Err("Unknown EmailPushConfig property.");
                }
            );
        }

        Ok(email_push)
    }
}

impl EmailPushConfig for ArchivedEmailPush {
    fn to_value(&self) -> ConfigValue<'static> {
        let properties = self
            .properties
            .iter()
            .map(|property| Value::Str(EmailProperty::from(property).to_cow()))
            .collect();

        Value::Object(
            Map::with_capacity(3)
                .with_key_value(
                    Key::Borrowed("filter"),
                    FilterTokens::new(&self.filter)
                        .into_value()
                        .unwrap_or(Value::Null),
                )
                .with_key_value(Key::Borrowed("properties"), Value::Array(properties))
                .with_key_value(
                    Key::Borrowed("urgency"),
                    Value::Str(Urgency::from(&self.urgency).as_str().into()),
                ),
        )
    }
}

impl ParseUrgency for Urgency {
    fn parse(value: &str) -> Option<Self> {
        hashify::map!(value.as_bytes(), Urgency,
            "very-low" => Urgency::VeryLow,
            "low" => Urgency::Low,
            "normal" => Urgency::Normal,
            "high" => Urgency::High,
        )
        .copied()
    }
}
