/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{email_push::EmailPushConfig, store::StoredPushSubscriptions};
use common::{Server, auth::AccessToken};
use email::push::PushSubscriptions;
use jmap_proto::{
    method::get::{GetRequest, GetResponse, all_ids},
    object::push_subscription::{self, PushSubscriptionProperty, PushSubscriptionValue},
    types::date::UTCDate,
};
use jmap_tools::{Key, Map, Value};
use std::future::Future;
use store::write::now;
use trc::AddContext;
use types::id::Id;
use utils::map::bitmap::Bitmap;

pub trait PushSubscriptionFetch: Sync + Send {
    fn push_subscription_get(
        &self,
        request: GetRequest<push_subscription::PushSubscription>,
        access_token: &AccessToken,
    ) -> impl Future<Output = trc::Result<GetResponse<push_subscription::PushSubscription>>> + Send;
}

impl PushSubscriptionFetch for Server {
    async fn push_subscription_get(
        &self,
        mut request: GetRequest<push_subscription::PushSubscription>,
        access_token: &AccessToken,
    ) -> trc::Result<GetResponse<push_subscription::PushSubscription>> {
        let (ids, not_found_ids) = request.unwrap_ids(self.core.jmap.get_max_objects)?;
        let properties = request.unwrap_properties(&[
            PushSubscriptionProperty::Id,
            PushSubscriptionProperty::DeviceClientId,
            PushSubscriptionProperty::VerificationCode,
            PushSubscriptionProperty::Expires,
            PushSubscriptionProperty::Types,
        ]);

        let account_id = access_token.account_id();

        let mut response = GetResponse {
            account_id: request.account_id.into(),
            state: None,
            list: Vec::new(),
            not_found: not_found_ids,
        };

        let Some(archive) = PushSubscriptions::archive(self, account_id).await? else {
            for id in ids.unwrap_or_default() {
                response.push_not_found(id);
            }
            return Ok(response);
        };
        let subscriptions = archive
            .to_unarchived::<PushSubscriptions>()
            .caused_by(trc::location!())?;

        let ids = if let Some(ids) = ids {
            ids
        } else {
            all_ids(
                subscriptions
                    .inner
                    .subscriptions
                    .iter()
                    .map(|s| Id::from(s.id.to_native())),
                self.core.jmap.get_max_objects,
            )?
        };

        for id in ids {
            // Obtain the push subscription object
            let document_id = id.document_id();
            let Some(push) = subscriptions
                .inner
                .subscriptions
                .iter()
                .find(|p| p.id.to_native() == document_id)
            else {
                response.push_not_found(id);
                continue;
            };

            let mut result = Map::with_capacity(properties.len());
            for property in &properties {
                match property {
                    PushSubscriptionProperty::Id => {
                        result.insert_unchecked(PushSubscriptionProperty::Id, id);
                    }
                    PushSubscriptionProperty::Url | PushSubscriptionProperty::Keys => {
                        return Err(trc::JmapEvent::Forbidden
                            .into_err()
                            .details("The 'url' and 'keys' properties are not readable"));
                    }
                    PushSubscriptionProperty::DeviceClientId => {
                        result.insert_unchecked(
                            PushSubscriptionProperty::DeviceClientId,
                            &push.device_client_id,
                        );
                    }
                    PushSubscriptionProperty::VerificationCode => {
                        if push.verified {
                            result.insert_unchecked(
                                PushSubscriptionProperty::VerificationCode,
                                &push.verification_code,
                            );
                        } else {
                            result.insert_unchecked(
                                PushSubscriptionProperty::VerificationCode,
                                Value::Null,
                            );
                        }
                    }
                    PushSubscriptionProperty::Types => {
                        let mut types = Vec::new();
                        for typ in Bitmap::from(&push.types).into_iter() {
                            types.push(Value::Element(PushSubscriptionValue::Types(typ)));
                        }
                        result
                            .insert_unchecked(PushSubscriptionProperty::Types, Value::Array(types));
                    }
                    PushSubscriptionProperty::Expires => {
                        if push.expires > 0 {
                            result.insert_unchecked(
                                PushSubscriptionProperty::Expires,
                                Value::Element(PushSubscriptionValue::Date(
                                    UTCDate::from_timestamp(u64::from(push.expires) as i64),
                                )),
                            );
                        } else {
                            result.insert_unchecked(PushSubscriptionProperty::Expires, Value::Null);
                        }
                    }
                    PushSubscriptionProperty::EmailPush => {
                        let value = if push.email_push.is_empty() {
                            Value::Null
                        } else {
                            let mut configs = Map::with_capacity(push.email_push.len());
                            for config in push.email_push.iter() {
                                configs.insert_unchecked(
                                    Key::Owned(Id::from(config.account_id.to_native()).as_string()),
                                    config.to_value(),
                                );
                            }
                            Value::Object(configs)
                        };
                        result.insert_unchecked(PushSubscriptionProperty::EmailPush, value);
                    }
                    property => {
                        result.insert_unchecked(property.clone(), Value::Null);
                    }
                }
            }
            response.list.push(result.into());
        }

        let current_time = now();
        if subscriptions
            .inner
            .subscriptions
            .iter()
            .any(|s| s.expires.to_native() < current_time)
        {
            let mut current = subscriptions.deserialize::<PushSubscriptions>()?;
            current.subscriptions.retain(|s| s.expires >= current_time);
            current.replace(self, account_id, Some(archive)).await?;
        }

        Ok(response)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap/src/push/get/tests.rs"]
mod tests;
