/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use crate::{
    api::set::{RecordOutcome, SetFailure},
    registry::{
        mapping::{RegistryGetResponse, RegistryItems, RegistryQueryResponse, RegistrySetResponse},
        patch::parse_future_date,
        query::RegistryQueryFilters,
    },
};
use jmap_proto::{error::set::SetError, method::query::QueryResponse};
use jmap_tools::{Key, Value};
use registry::{
    jmap::{IntoValue, JmapValue},
    schema::{
        enums::{ArchivedItemStatus, Permission},
        prelude::{Object, ObjectType, Property},
        structs::{ArchivedItem, Task, TaskRestoreArchivedItem, TaskStatus},
    },
    types::{EnumImpl, ObjectImpl, datetime::UTCDateTime, id::ObjectId},
};
use std::{mem, str::FromStr};
use store::{
    SerializeInfallible,
    registry::RegistryQuery,
    write::{
        BatchBuilder, BlobLink, BlobOp, RegistryClass, ValueClass, assert::AssertValue,
        blob::BlobLinkValue,
    },
};
use trc::AddContext;
use types::{blob::BlobClass, id::Id};

enum ArchiveChange {
    Extend(UTCDateTime),
    Restore,
}

trait ParseArchiveChange {
    fn parse_change(self) -> Result<Option<ArchiveChange>, SetError<Property>>;
}

trait ArchiveKeys {
    fn index_class(&self, item_id: u64) -> ValueClass;
}

impl RegistrySetResponse<'_> {
    pub(crate) async fn archived_items(mut self) -> trc::Result<Self> {
        self.fail_all_create("Archived items cannot be created");

        let mut batch = BatchBuilder::new();
        for (id, value) in mem::take(&mut self.update) {
            let result = self.update_archived_item(&mut batch, id, value).await;
            self.response.record_update(id, result.map(|_| None))?;
        }
        for id in mem::take(&mut self.destroy) {
            let result = self.destroy_archived_item(&mut batch, id).await;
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

    async fn update_archived_item(
        &self,
        batch: &mut BatchBuilder,
        id: Id,
        value: JmapValue<'_>,
    ) -> Result<(), SetFailure<Property>> {
        let change = value.parse_change()?.ok_or_else(SetError::not_found)?;
        let item = self
            .server
            .registry_item::<Object>(self.object_type, id)
            .await?
            .filter(|item| {
                !self.is_account_filtered || item.inner.account_id() == Some(self.account_id.into())
            })
            .ok_or_else(SetError::not_found)?;
        let revision = item.revision;
        let item = ArchivedItem::from(item);
        match change {
            ArchiveChange::Extend(archived_until) => {
                if item.archived_until() != archived_until {
                    self.extend_archived_item(batch, id, revision, item, archived_until)
                        .await?;
                }
                Ok(())
            }
            ArchiveChange::Restore => self.restore_archived_item(batch, id, revision, item).await,
        }
    }

    async fn extend_archived_item(
        &self,
        batch: &mut BatchBuilder,
        id: Id,
        revision: u64,
        mut item: ArchivedItem,
        archived_until: UTCDateTime,
    ) -> trc::Result<()> {
        let old_archived_until = item.archived_until().timestamp() as u64;
        let account_id = item.account_id().document_id();
        let blob_hash = item.blob_id().hash.clone();
        let size = self
            .server
            .store()
            .blob_link_size(
                &blob_hash,
                BlobClass::Reserved {
                    account_id,
                    expires: old_archived_until,
                },
            )
            .await
            .caused_by(trc::location!())?
            .or(item.size())
            .unwrap_or_default();
        item.set_archived_until(archived_until);

        let class = ValueClass::Registry(RegistryClass::Item {
            object_id: self.object_type.to_id(),
            item_id: id.id(),
        });
        batch
            .with_account_id(account_id)
            .assert_value(class.clone(), AssertValue::Hash(revision))
            .clear(BlobOp::Link {
                hash: blob_hash.clone(),
                to: BlobLink::Temporary {
                    until: old_archived_until,
                },
            })
            .set(
                BlobOp::Link {
                    hash: blob_hash,
                    to: BlobLink::Temporary {
                        until: archived_until.timestamp() as u64,
                    },
                },
                BlobLinkValue::new(size)
                    .with_object_id(ObjectId::new(ObjectType::ArchivedItem, id)),
            )
            .set(class, item.to_pickled_vec())
            .commit_point();
        Ok(())
    }

    async fn restore_archived_item(
        &self,
        batch: &mut BatchBuilder,
        id: Id,
        revision: u64,
        mut item: ArchivedItem,
    ) -> Result<(), SetFailure<Property>> {
        let account_id = item.account_id();
        if self
            .server
            .registry()
            .get_fresh(ObjectId::new(ObjectType::Account, account_id))
            .await
            .caused_by(trc::location!())?
            .is_none()
        {
            return Err(SetError::forbidden()
                .with_description("The account no longer exists, recover it first")
                .into());
        }

        let class = ValueClass::Registry(RegistryClass::Item {
            object_id: self.object_type.to_id(),
            item_id: id.id(),
        });
        batch
            .assert_value(class.clone(), AssertValue::Hash(revision))
            .clear(item.index_class(id.id()))
            .clear(class)
            .schedule_task(Task::RestoreArchivedItem(TaskRestoreArchivedItem {
                account_id,
                archived_item_type: item.object_type(),
                archived_until: item.archived_until(),
                blob_id: item.blob_id().clone(),
                created_at: item.created_at(),
                name: item.take_restore_name(),
                status: TaskStatus::now(),
            }))
            .commit_point();
        Ok(())
    }

    async fn destroy_archived_item(
        &self,
        batch: &mut BatchBuilder,
        id: Id,
    ) -> Result<(), SetFailure<Property>> {
        let item = self
            .server
            .registry_item::<ArchivedItem>(self.object_type, id)
            .await?
            .filter(|item| {
                !self.is_account_filtered || item.account_id().document_id() == self.account_id
            })
            .ok_or_else(SetError::not_found)?;
        let item_id = id.id();
        batch
            .with_account_id(item.account_id().document_id())
            .clear(item.index_class(item_id))
            .clear(ValueClass::Registry(RegistryClass::Item {
                object_id: self.object_type.to_id(),
                item_id,
            }))
            .clear(BlobOp::Link {
                to: BlobLink::Temporary {
                    until: item.archived_until().timestamp() as u64,
                },
                hash: item.into_blob_id().hash,
            })
            .commit_point();
        Ok(())
    }
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn archived_items(mut self) -> trc::Result<Self> {
        let ids = match self.ids.take() {
            Some(ids) => ids,
            None => {
                let query = RegistryQuery::new(self.object_type)
                    .with_account(self.account_id)
                    .with_limit(self.server.core.jmap.get_max_objects);
                self.server.registry().query::<Vec<Id>>(query).await?
            }
        };

        for id in ids {
            if let Some(mut item) = self
                .server
                .registry_item::<ArchivedItem>(self.object_type, id)
                .await?
                .filter(|item| {
                    !self.is_account_filtered || item.account_id().document_id() == self.account_id
                })
            {
                if self.is_account_filtered {
                    let archived_until = item.archived_until();
                    item.blob_id_mut().class = BlobClass::Reserved {
                        account_id: self.account_id,
                        expires: archived_until.timestamp() as u64,
                    };
                }
                self.insert(id, item.into_value());
            } else {
                self.not_found(id);
            }
        }

        Ok(self)
    }
}

impl RegistryQueryResponse<'_> {
    pub(crate) async fn archived_items(mut self) -> trc::Result<QueryResponse> {
        let can_impersonate = self.access_token.has_permission(Permission::Impersonate);
        let mut account_id = None;

        self.request
            .extract_filters(|property, _, value| match property {
                Property::AccountId if can_impersonate => {
                    account_id = value.as_str().and_then(|id| Id::from_str(id).ok());
                    account_id.is_some()
                }
                Property::AccountId => true,
                _ => false,
            })?;

        let account_id = account_id.unwrap_or(self.request.account_id);
        let query = RegistryQuery::new(self.object_type).with_account(account_id.document_id());
        self.respond_by_id(query).await
    }
}

impl ParseArchiveChange for JmapValue<'_> {
    fn parse_change(self) -> Result<Option<ArchiveChange>, SetError<Property>> {
        let mut status = ArchivedItemStatus::Archived;
        let mut archived_until = None;
        for (key, value) in self.into_expanded_object() {
            match (key, value) {
                (Key::Property(Property::Status), Value::Str(value)) => {
                    status = ArchivedItemStatus::parse(&value).ok_or_else(|| {
                        SetError::invalid_patch()
                            .with_property(Property::Status)
                            .with_description("Invalid value for property")
                    })?;
                }
                (Key::Property(Property::ArchivedUntil), Value::Str(value)) => {
                    archived_until = Some(parse_future_date(Property::ArchivedUntil, &value)?);
                }
                (Key::Property(Property::Id), _) => {}
                (key, _) => {
                    return Err(SetError::invalid_properties().with_property(key.into_owned()));
                }
            }
        }
        Ok(match status {
            ArchivedItemStatus::RequestRestore => Some(ArchiveChange::Restore),
            ArchivedItemStatus::Archived => archived_until.map(ArchiveChange::Extend),
        })
    }
}

impl ArchiveKeys for ArchivedItem {
    fn index_class(&self, item_id: u64) -> ValueClass {
        ValueClass::Registry(RegistryClass::Index {
            index_id: Property::AccountId.to_id(),
            object_id: ObjectType::ArchivedItem.to_id(),
            item_id,
            key: self.account_id().id().serialize(),
        })
    }
}
