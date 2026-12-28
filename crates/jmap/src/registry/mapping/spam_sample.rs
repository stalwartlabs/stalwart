/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::set::{RecordOutcome, SetFailure},
    blob::download::BlobDownload,
    registry::{
        mapping::{RegistryGetResponse, RegistryItems, RegistryQueryResponse, RegistrySetResponse},
        patch::{PatchObject, PatchOptions},
        query::RegistryQueryFilters,
    },
};
use common::{Server, auth::AccessToken};
use jmap_proto::{error::set::SetError, method::query::QueryResponse};
use mail_parser::{MessageParser, thread_name};
use registry::{
    jmap::{IntoValue, JmapValue},
    schema::{
        enums::Permission,
        prelude::{ObjectType, Property},
        structs::SpamTrainingSample,
    },
    types::{EnumImpl, ObjectImpl, datetime::UTCDateTime, id::ObjectId},
};
use std::{mem, str::FromStr};
use store::{
    SerializeInfallible,
    registry::RegistryQuery,
    write::{BatchBuilder, BlobLink, BlobOp, RegistryClass, ValueClass, blob::BlobLinkValue, now},
};
use trc::AddContext;
use types::{blob::BlobClass, id::Id};

trait SampleAccess: Sync + Send {
    fn can_access_samples(
        &self,
        access_token: &AccessToken,
        account_id: u32,
        owner_id: Option<Id>,
    ) -> impl Future<Output = trc::Result<bool>> + Send;
}

trait SampleAdmin {
    fn is_tenant_admin(&self) -> bool;
}

trait SampleKeys {
    fn owner_document_id(&self) -> u32;

    fn index_class(&self, item_id: u64) -> ValueClass;
}

impl RegistrySetResponse<'_> {
    pub(crate) async fn spam_samples(mut self) -> trc::Result<Self> {
        self.fail_all_update("Spam training samples cannot be modified.");

        let mut batch = BatchBuilder::new();
        for (client_id, value) in mem::take(&mut self.create) {
            let result = self.create_sample(&mut batch, value).await;
            if let Some((client_id, item_id)) = self.response.record_create(client_id, result)? {
                self.response.created(client_id, item_id);
            }
        }
        for id in mem::take(&mut self.destroy) {
            let result = self.destroy_sample(&mut batch, id).await;
            self.response.record_destroy(id, result)?;
        }

        if !batch.is_empty() {
            self.server
                .commit_batch(batch)
                .await
                .caused_by(trc::location!())?;
        }

        Ok(self)
    }

    async fn create_sample(
        &self,
        batch: &mut BatchBuilder,
        value: JmapValue<'_>,
    ) -> Result<u64, SetFailure<Property>> {
        let hold_samples_for = self
            .server
            .core
            .spam
            .classifier
            .as_ref()
            .map(|config| config.hold_samples_for)
            .ok_or_else(|| {
                SetError::forbidden()
                    .with_description("Spam classifier is not configured on the server")
            })?;
        let expires_at = now() + hold_samples_for;

        let mut sample = SpamTrainingSample::default();
        sample.set_from(
            value,
            PatchOptions::default().with_can_set_account(!self.is_account_filtered),
        )?;
        let refused = |reason: &'static str| SetError::invalid_property(Property::BlobId, reason);
        if sample.blob_id.hash.is_empty() {
            return Err(refused("blobId is required").into());
        }
        if sample.blob_id.section.is_some()
            || matches!(sample.blob_id.class, BlobClass::Embedded { .. })
        {
            return Err(refused("blobId must refer to a stored email message").into());
        }
        let blob = self
            .server
            .blob_download_with_extra(&sample.blob_id, self.access_token)
            .await?
            .ok_or_else(|| refused("blobId does not exist or is not accessible"))?;
        let max_size = self.server.core.email.mail_max_size;
        if blob.bytes.len() > max_size {
            return Err(SetError::invalid_property(
                Property::BlobId,
                format!("blob size exceeds maximum of {max_size} bytes"),
            )
            .into());
        }
        let message = MessageParser::new()
            .parse(&blob.bytes)
            .ok_or_else(|| refused("Blob content is not a valid email message"))?;

        let subject = message.subject().map(thread_name).unwrap_or_default();
        let from = message
            .from()
            .and_then(|from| from.first().and_then(|addr| addr.address()))
            .unwrap_or_default();
        if subject.is_empty() && from.is_empty() {
            return Err(refused("Email message must have a subject or a from header").into());
        }

        sample.subject = subject.to_string();
        sample.from = from.to_lowercase();
        sample.expires_at = UTCDateTime::from_timestamp(expires_at as i64);
        if self.is_account_filtered {
            sample.account_id = Some(self.account_id.into());
        }

        let object_id = ObjectType::SpamTrainingSample.to_id();
        let item_id = self.server.registry().assign_id();
        let blob_size = blob.bytes.len().saturating_sub(blob.extra_headers_len);
        batch
            .with_account_id(sample.owner_document_id())
            .set(
                BlobOp::Link {
                    hash: sample.blob_id.hash.clone(),
                    to: BlobLink::Temporary { until: expires_at },
                },
                BlobLinkValue::new(blob_size).with_object_id(ObjectId::new(
                    ObjectType::SpamTrainingSample,
                    item_id.into(),
                )),
            )
            .set(sample.index_class(item_id), vec![])
            .set(
                ValueClass::Registry(RegistryClass::Item { object_id, item_id }),
                sample.to_pickled_vec(),
            )
            .commit_point();
        Ok(item_id)
    }

    async fn destroy_sample(
        &self,
        batch: &mut BatchBuilder,
        id: Id,
    ) -> Result<(), SetFailure<Property>> {
        let sample = self
            .server
            .registry_item::<SpamTrainingSample>(self.object_type, id)
            .await?
            .ok_or_else(SetError::not_found)?;
        if self.is_account_filtered
            && !self
                .server
                .can_access_samples(self.access_token, self.account_id, sample.account_id)
                .await?
        {
            return Err(SetError::not_found().into());
        }

        let item_id = id.id();
        batch
            .with_account_id(sample.owner_document_id())
            .clear(ValueClass::Registry(RegistryClass::Item {
                object_id: self.object_type.to_id(),
                item_id,
            }))
            .clear(sample.index_class(item_id))
            .clear(BlobOp::Link {
                hash: sample.blob_id.hash,
                to: BlobLink::Temporary {
                    until: sample.expires_at.timestamp() as u64,
                },
            })
            .commit_point();
        Ok(())
    }
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn spam_samples(mut self) -> trc::Result<Self> {
        let ids = match self.ids.take() {
            Some(ids) => ids,
            None => {
                let query = RegistryQuery::new(self.object_type);
                let query = if self.is_account_filtered {
                    query.with_account(self.account_id)
                } else {
                    query.greater_than_or_equal(Property::AccountId, 0u64)
                }
                .with_limit(self.server.core.jmap.get_max_objects);
                self.server.registry().query::<Vec<Id>>(query).await?
            }
        };

        for id in ids {
            if let Some(mut sample) = self
                .server
                .registry_item::<SpamTrainingSample>(self.object_type, id)
                .await?
                && (!self.is_account_filtered
                    || self
                        .server
                        .can_access_samples(self.access_token, self.account_id, sample.account_id)
                        .await?)
            {
                if self.is_account_filtered {
                    sample.blob_id.class = BlobClass::Reserved {
                        account_id: self.account_id,
                        expires: sample.expires_at.timestamp() as u64,
                    };
                }
                self.insert(id, sample.into_value());
            } else {
                self.not_found(id);
            }
        }

        Ok(self)
    }
}

impl RegistryQueryResponse<'_> {
    pub(crate) async fn spam_samples(mut self) -> trc::Result<QueryResponse> {
        let can_impersonate = self.access_token.has_permission(Permission::Impersonate);
        let can_filter_account = can_impersonate || self.access_token.is_tenant_admin();
        let mut account_id = None;

        self.request
            .extract_filters(|property, _, value| match property {
                Property::AccountId if can_filter_account => {
                    account_id = value.as_str().and_then(|id| Id::from_str(id).ok());
                    account_id.is_some()
                }

                _ => false,
            })?;

        if let Some(account_id) = account_id
            && !can_impersonate
            && !self
                .server
                .can_access_samples(
                    self.access_token,
                    self.request.account_id.document_id(),
                    Some(account_id),
                )
                .await?
        {
            return Err(trc::JmapEvent::Forbidden
                .into_err()
                .details("Spam training samples of this account are not accessible."));
        }

        let query = if let Some(account_id) = account_id {
            RegistryQuery::new(self.object_type).with_account(account_id.document_id())
        } else if !can_impersonate {
            RegistryQuery::new(self.object_type).with_account(self.request.account_id.document_id())
        } else {
            RegistryQuery::new(self.object_type).greater_than_or_equal(Property::AccountId, 0u64)
        };

        self.respond_by_id(query).await
    }
}

impl SampleAccess for Server {
    async fn can_access_samples(
        &self,
        access_token: &AccessToken,
        account_id: u32,
        owner_id: Option<Id>,
    ) -> trc::Result<bool> {
        let Some(owner_id) = owner_id.map(|id| id.document_id()) else {
            return Ok(false);
        };
        if owner_id == account_id {
            return Ok(true);
        }

        Ok(access_token.is_tenant_admin()
            && self
                .try_account(owner_id)
                .await?
                .is_some_and(|owner| owner.is_same_tenant(access_token)))
    }
}

impl SampleKeys for SpamTrainingSample {
    fn owner_document_id(&self) -> u32 {
        self.account_id
            .map(|id| id.document_id())
            .unwrap_or(u32::MAX)
    }

    fn index_class(&self, item_id: u64) -> ValueClass {
        ValueClass::Registry(RegistryClass::Index {
            index_id: Property::AccountId.to_id(),
            object_id: ObjectType::SpamTrainingSample.to_id(),
            item_id,
            key: (self.owner_document_id() as u64).serialize(),
        })
    }
}

impl SampleAdmin for AccessToken {
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    fn is_tenant_admin(&self) -> bool {
        self.tenant_id().is_some() && self.has_permission(Permission::SysAccountUpdate)
    }
    // SPDX-SnippetEnd

    #[cfg(not(feature = "enterprise"))]
    fn is_tenant_admin(&self) -> bool {
        false
    }
}
