/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::store::StoredPushSubscriptions;
use crate::api::set::{PatchObject, PatchTarget, RecordOutcome};
use common::{Server, auth::AccessToken};
use email::push::{PushSubscription, PushSubscriptions};
use jmap_proto::{
    error::set::{SetError, SetErrorType},
    method::set::{SetRequest, SetResponse},
    object::push_subscription::{self, PushSubscriptionProperty, PushSubscriptionValue},
    types::date::UTCDate,
};
use jmap_tools::{Map, Value};
use rand::distr::Alphanumeric;
use registry::schema::enums::StorageQuota;
use std::future::Future;
use store::{
    rand::{RngExt, rng},
    write::now,
};
use trc::AddContext;
use types::id::Id;
use utils::map::bitmap::Bitmap;

mod patch;

const EXPIRES_MAX: i64 = 7 * 24 * 3600;
const VERIFICATION_CODE_LEN: usize = 32;

type SubscriptionValue<'x> = Value<'x, PushSubscriptionProperty, PushSubscriptionValue>;
type SubscriptionError = SetError<PushSubscriptionProperty>;

pub trait PushSubscriptionSet: Sync + Send {
    fn push_subscription_set(
        &self,
        request: SetRequest<'_, push_subscription::PushSubscription>,
        access_token: &AccessToken,
    ) -> impl Future<Output = trc::Result<SetResponse<push_subscription::PushSubscription>>> + Send;
}

struct SubscriptionList<'x> {
    access_token: &'x AccessToken,
    subscriptions: Vec<PushSubscription>,
    max_subscriptions: usize,
    max_id: u32,
    has_changes: bool,
}

impl PushSubscriptionSet for Server {
    async fn push_subscription_set(
        &self,
        mut request: SetRequest<'_, push_subscription::PushSubscription>,
        access_token: &AccessToken,
    ) -> trc::Result<SetResponse<push_subscription::PushSubscription>> {
        let account_id = access_token.account_id();
        let archive = PushSubscriptions::archive(self, account_id).await?;
        let stored = match &archive {
            Some(archive) => archive
                .deserialize::<PushSubscriptions>()
                .caused_by(trc::location!())?,
            None => PushSubscriptions::default(),
        };

        let mut response = SetResponse::from_request(&request, self.core.jmap.set_max_objects)?;
        let will_destroy = response.collect_will_destroy(request.unwrap_destroy());
        let account = self.account(account_id).await.caused_by(trc::location!())?;
        let mut list = SubscriptionList::new(
            access_token,
            stored,
            self.object_quota(account.object_quotas(), StorageQuota::MaxPushSubscriptions) as usize,
        );

        for (id, object) in request.unwrap_create() {
            match list.create(object, &response) {
                Ok(created) => {
                    response.created.insert(id, created);
                }
                Err(err) => response.not_created.append(id, err),
            }
        }

        for (id, object) in request.unwrap_update() {
            let Some(id) = response.accept_update(id, &will_destroy) else {
                continue;
            };
            match list.update(id, object, &response) {
                Ok(()) => response.updated.append(id, None),
                Err(err) => response.not_updated.append(id, err),
            }
        }

        for id in will_destroy {
            if list.destroy(id) {
                response.destroyed.push(id);
            } else {
                response.not_destroyed.append(id, SetError::not_found());
            }
        }

        if list.has_changes {
            PushSubscriptions {
                subscriptions: list.subscriptions,
            }
            .replace(self, account_id, archive)
            .await?;
        }

        Ok(response)
    }
}

impl<'x> SubscriptionList<'x> {
    fn new(
        access_token: &'x AccessToken,
        stored: PushSubscriptions,
        max_subscriptions: usize,
    ) -> Self {
        let mut subscriptions = stored.subscriptions;
        let num_stored = subscriptions.len();
        let max_id = subscriptions.iter().map(|s| s.id).max().unwrap_or_default();
        let current_time = now();
        subscriptions.retain(|s| s.expires > current_time);

        SubscriptionList {
            access_token,
            has_changes: subscriptions.len() != num_stored,
            subscriptions,
            max_subscriptions,
            max_id,
        }
    }

    fn create(
        &mut self,
        object: SubscriptionValue<'_>,
        response: &SetResponse<push_subscription::PushSubscription>,
    ) -> Result<SubscriptionValue<'static>, SubscriptionError> {
        if self.subscriptions.len() >= self.max_subscriptions {
            return Err(SetError::new(SetErrorType::OverQuota).with_description(
                "There are too many subscriptions, please delete some before adding a new one.",
            ));
        }

        let mut push = PushSubscription {
            types: Bitmap::all(),
            ..Default::default()
        };
        push.apply_patch(PatchTarget::Create, object, response, self.access_token)?;
        self.access_token.restrict_data_types(&mut push.types);

        if push.device_client_id.is_empty() || push.url.is_empty() {
            return Err(SetError::invalid_properties()
                .with_properties([
                    PushSubscriptionProperty::DeviceClientId,
                    PushSubscriptionProperty::Url,
                ])
                .with_description("Missing required properties"));
        }

        if push.expires == 0 {
            push.expires = now() + EXPIRES_MAX as u64;
        }
        push.verification_code = rng()
            .sample_iter(Alphanumeric)
            .take(VERIFICATION_CODE_LEN)
            .map(char::from)
            .collect();
        self.max_id += 1;
        push.id = self.max_id;

        let created = Map::with_capacity(3)
            .with_key_value(
                PushSubscriptionProperty::Id,
                PushSubscriptionValue::Id(push.id.into()),
            )
            .with_key_value(PushSubscriptionProperty::Keys, Value::Null)
            .with_key_value(
                PushSubscriptionProperty::Expires,
                PushSubscriptionValue::Date(UTCDate::from_timestamp(push.expires as i64)),
            );
        self.subscriptions.push(push);
        self.has_changes = true;

        Ok(created.into())
    }

    fn update(
        &mut self,
        id: Id,
        object: SubscriptionValue<'_>,
        response: &SetResponse<push_subscription::PushSubscription>,
    ) -> Result<(), SubscriptionError> {
        let document_id = id.document_id();
        let stored = self
            .subscriptions
            .iter_mut()
            .find(|push| push.id == document_id)
            .ok_or_else(SetError::not_found)?;
        let mut push = stored.clone();
        push.apply_patch(PatchTarget::Update(id), object, response, self.access_token)?;
        *stored = push;
        self.has_changes = true;

        Ok(())
    }

    fn destroy(&mut self, id: Id) -> bool {
        let document_id = id.document_id();
        let position = self
            .subscriptions
            .iter()
            .position(|push| push.id == document_id);
        if let Some(position) = position {
            self.subscriptions.swap_remove(position);
            self.has_changes = true;
        }
        position.is_some()
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/jmap/src/push/set/tests.rs"]
mod tests;
