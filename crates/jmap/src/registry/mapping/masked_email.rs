/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::set::SetFailure,
    registry::{
        mapping::ObjectResponse,
        prepare::{PrepareContext, PrepareObject, PrepareResult},
    },
};
use common::{auth::AccountCache, network::masked::MaskedAddress};
use jmap_proto::error::set::SetError;
use rand::{RngExt, distr::Alphanumeric};
use registry::{
    jmap::JmapValue,
    schema::{
        enums::StorageQuota,
        prelude::{ObjectType, Property},
        structs::MaskedEmail,
    },
};
use std::mem;
use store::{
    registry::{RegistryObjectCounter, RegistryQuery},
    write::now,
};
use utils::DomainPart;

const RANDOM_PREFIX_LEN: usize = 16;

#[derive(Default)]
struct RequestedAddress {
    prefix: Option<String>,
    domain: Option<String>,
}

impl PrepareObject for MaskedEmail {
    async fn prepare(&mut self, old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        let mut response = ObjectResponse::default();
        if old.is_some() {
            for (property, value) in mem::take(&mut cx.unpatched) {
                if !matches!(
                    (property, value),
                    (Property::Email, JmapValue::Str(email)) if email == self.email
                ) {
                    return Err(SetError::invalid_property(
                        property,
                        "Cannot modify read-only property",
                    )
                    .into());
                }
            }
            return Ok(response);
        }

        // Validate quotas
        let num_masked = cx
            .server
            .registry()
            .query::<RegistryObjectCounter>(
                RegistryQuery::new(ObjectType::MaskedEmail).with_account(cx.account_id),
            )
            .await?
            .0 as u32;
        let account = cx.server.account(cx.account_id).await?;
        let masked_quota = cx
            .server
            .object_quota(account.object_quotas(), StorageQuota::MaxMaskedAddresses);
        if num_masked >= masked_quota {
            return Err(SetError::over_quota()
                .with_description(format!(
                    "You have exceeded your quota of {masked_quota} masked addresses."
                ))
                .into());
        }

        // If not specified, use the first available domain and a random prefix
        let requested = RequestedAddress::parse(cx, &account).await?;
        let domain = match requested.domain {
            Some(domain) => domain,
            None => account
                .name
                .try_domain_part()
                .ok_or_else(|| {
                    SetError::forbidden()
                        .with_property(Property::EmailDomain)
                        .with_description("No valid domain is available for this account.")
                })?
                .to_string(),
        };
        let prefix = requested.prefix.unwrap_or_else(|| {
            rand::rng()
                .sample_iter(Alphanumeric)
                .take(RANDOM_PREFIX_LEN)
                .map(|ch| char::from(ch.to_ascii_lowercase()))
                .collect()
        });

        let address_id = cx.server.registry().assign_id();
        self.email = MaskedAddress::generate(
            address_id,
            self.expires_at
                .map(|t| (t.timestamp() as u64).saturating_sub(now()))
                .filter(|t| *t > 0)
                .map(|t| t as u32),
            &prefix,
            &domain,
        );
        response.id = Some(address_id.into());
        response
            .object
            .insert_unchecked(Property::Email, self.email.clone());
        Ok(response)
    }
}

impl RequestedAddress {
    async fn parse(
        cx: &mut PrepareContext<'_>,
        account: &AccountCache,
    ) -> Result<Self, SetFailure<Property>> {
        let mut requested = RequestedAddress::default();
        for (property, value) in mem::take(&mut cx.unpatched) {
            match (property, value) {
                (Property::EmailPrefix, JmapValue::Str(prefix))
                    if (1..=64).contains(&prefix.len())
                        && !prefix.starts_with('_')
                        && prefix
                            .bytes()
                            .all(|ch| ch.is_ascii_alphanumeric() || ch == b'_') =>
                {
                    requested.prefix = Some(prefix.to_lowercase());
                }
                (Property::EmailDomain, JmapValue::Str(domain)) if !domain.is_empty() => {
                    let domain = domain.to_lowercase();
                    if !cx.server.domain(&domain).await?.is_some_and(|domain| {
                        account
                            .addresses
                            .iter()
                            .any(|address| address.domain_id == domain.id)
                    }) {
                        return Err(SetError::forbidden()
                            .with_property(property)
                            .with_description("The specified domain is not valid for this account.")
                            .into());
                    }
                    requested.domain = Some(domain);
                }
                (_, JmapValue::Null) => {}
                _ => {
                    return Err(SetError::invalid_properties()
                        .with_property(property)
                        .into());
                }
            }
        }
        Ok(requested)
    }
}
