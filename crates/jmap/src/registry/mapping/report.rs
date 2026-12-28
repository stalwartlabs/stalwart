/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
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
    schema::prelude::{Object, ObjectInner, ObjectType, Property},
    types::{EnumImpl, datetime::UTCDateTime},
};
use smtp::reporting::{
    aggregate::{ReportItem, read_dmarc_records, read_tls_policies},
    index::{ExternalReportIndex, InternalReportIndex},
};
use std::{mem, str::FromStr};
use store::{
    U64_LEN,
    registry::{RegistryFilter, RegistryFilterValue, RegistryQuery},
    write::{BatchBuilder, RegistryClass, ValueClass, assert::AssertValue, key::KeySerializer},
};
use trc::AddContext;
use types::id::Id;

#[derive(Default)]
struct ReportChanges {
    batch: BatchBuilder,
    closed: Vec<ReportItem>,
}

trait ReportType {
    fn is_internal_report(&self) -> bool;

    fn all_reports(self) -> RegistryFilter;
}

trait ParseDelivery {
    fn parse_deliver_at(self) -> Result<UTCDateTime, SetError<Property>>;
}

impl ReportChanges {
    fn close(&mut self, object_type: ObjectType, item_id: u64, revision: u64) {
        self.batch.assert_value(
            ValueClass::Registry(RegistryClass::Item {
                object_id: object_type.to_id(),
                item_id,
            }),
            AssertValue::Hash(revision),
        );
        let item = ReportItem::new(object_type, item_id);
        item.clear(&mut self.batch);
        self.closed.push(item);
    }
}

impl RegistrySetResponse<'_> {
    pub(crate) async fn reports(mut self) -> trc::Result<Self> {
        self.fail_all_create("Reports cannot be created");
        if !self.object_type.is_internal_report() {
            self.fail_all_update("External reports cannot be updated");
        }

        let mut changes = ReportChanges::default();
        for (id, value) in mem::take(&mut self.update) {
            let result = self.reschedule_report(&mut changes, id, value).await;
            self.response.record_update(id, result.map(|_| None))?;
        }
        for id in mem::take(&mut self.destroy) {
            let result = self.destroy_report(&mut changes, id).await;
            self.response.record_destroy(id, result)?;
        }

        if !changes.batch.is_empty() {
            self.server
                .commit_batch(changes.batch)
                .await
                .caused_by(trc::location!())?;
        }
        for item in changes.closed {
            if let Err(err) = item.clear_orphans(self.server.store()).await {
                trc::error!(err.details("Failed to clear orphaned report rows"));
            }
        }

        Ok(self)
    }

    async fn reschedule_report(
        &self,
        changes: &mut ReportChanges,
        id: Id,
        value: JmapValue<'_>,
    ) -> Result<(), SetFailure<Property>> {
        let deliver_at = value.parse_deliver_at()?;
        let mut report = self
            .server
            .registry_item::<Object>(self.object_type, id)
            .await?
            .ok_or_else(SetError::not_found)?;
        let batch = &mut changes.batch;
        match &mut report.inner {
            ObjectInner::DmarcInternalReport(inner) => {
                inner.reschedule_ops(batch, id.id(), report.revision, deliver_at);
            }
            ObjectInner::TlsInternalReport(inner) => {
                inner.reschedule_ops(batch, id.id(), report.revision, deliver_at);
            }
            _ => {}
        }
        batch.commit_point();
        Ok(())
    }

    async fn destroy_report(
        &self,
        changes: &mut ReportChanges,
        id: Id,
    ) -> Result<(), SetFailure<Property>> {
        let report = self
            .server
            .registry_item::<Object>(self.object_type, id)
            .await?;
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let report = report.filter(|report| {
            !self.is_tenant_filtered
                || report.inner.member_tenant_id() == self.access_token.tenant_id().map(Id::from)
        });
        // SPDX-SnippetEnd
        let report = report.ok_or_else(SetError::not_found)?;

        let item_id = id.id();
        match &report.inner {
            ObjectInner::DmarcExternalReport(report) => {
                report.write_ops(&mut changes.batch, item_id, false)
            }
            ObjectInner::TlsExternalReport(report) => {
                report.write_ops(&mut changes.batch, item_id, false)
            }
            ObjectInner::ArfExternalReport(report) => {
                report.write_ops(&mut changes.batch, item_id, false)
            }
            ObjectInner::DmarcInternalReport(inner) => {
                changes.close(self.object_type, item_id, report.revision);
                inner.write_ops(&mut changes.batch, item_id, false);
            }
            ObjectInner::TlsInternalReport(inner) => {
                changes.close(self.object_type, item_id, report.revision);
                inner.write_ops(&mut changes.batch, item_id, false);
            }
            _ => {}
        }
        changes.batch.commit_point();
        Ok(())
    }
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn reports(mut self) -> trc::Result<Self> {
        let ids = match self.ids.take() {
            Some(ids) => ids,
            None => {
                let query = RegistryQuery::new(self.object_type);
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                let query = if self.is_tenant_filtered && !self.object_type.is_internal_report() {
                    query.with_tenant(self.access_token.tenant_id())
                } else {
                    query.filter(self.object_type.all_reports())
                };
                // SPDX-SnippetEnd
                #[cfg(not(feature = "enterprise"))]
                let query = query.filter(self.object_type.all_reports());
                self.server
                    .registry()
                    .query::<Vec<Id>>(query.with_limit(self.server.core.jmap.get_max_objects))
                    .await?
            }
        };

        for id in ids {
            let report = self
                .server
                .registry_item::<Object>(self.object_type, id)
                .await?;
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            let report = report.filter(|report| {
                !self.is_tenant_filtered
                    || report.inner.member_tenant_id()
                        == self.access_token.tenant_id().map(Id::from)
            });
            // SPDX-SnippetEnd
            let Some(mut report) = report else {
                self.not_found(id);
                continue;
            };
            match &mut report.inner {
                ObjectInner::DmarcInternalReport(report) => {
                    read_dmarc_records(self.server.store(), id.id(), report, usize::MAX).await?;
                }
                ObjectInner::TlsInternalReport(report) => {
                    read_tls_policies(self.server.store(), id.id(), report, usize::MAX).await?;
                }
                _ => {}
            }
            self.insert(id, report.into_value());
        }

        Ok(self)
    }
}

impl RegistryQueryResponse<'_> {
    pub(crate) async fn reports(mut self) -> trc::Result<QueryResponse> {
        let mut query = RegistryQuery::new(self.object_type);
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        {
            query = query.with_tenant(self.access_token.tenant_id());
        }
        // SPDX-SnippetEnd
        let is_internal = self.object_type.is_internal_report();

        self.request
            .extract_filters(|property, op, value| match property {
                Property::Domain if is_internal => {
                    if let serde_json::Value::String(domain) = value {
                        query.filters.extend(domain_filters(&domain));
                        true
                    } else {
                        false
                    }
                }
                Property::Text if !is_internal => {
                    if let serde_json::Value::String(value) = value {
                        query.filters.push(RegistryFilter::text(property, value));
                        true
                    } else {
                        false
                    }
                }
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                Property::MemberTenantId if !is_internal => {
                    if self.access_token.tenant_id().is_none()
                        && let Some(id) = value.as_str().and_then(|s| Id::from_str(s).ok())
                    {
                        query
                            .filters
                            .push(RegistryFilter::equal(property, id.id(), false));
                        true
                    } else {
                        false
                    }
                }
                // SPDX-SnippetEnd
                Property::TotalFailedSessions | Property::TotalSuccessfulSessions
                    if !is_internal =>
                {
                    if let Some(value) = value.as_u64() {
                        query.filters.push(RegistryFilter {
                            property,
                            op,
                            value: value.into(),
                            is_pk: false,
                        });
                        true
                    } else {
                        false
                    }
                }
                Property::ExpiresAt if !is_internal => {
                    if let Some(value) = value
                        .as_str()
                        .and_then(|value| UTCDateTime::from_str(value).ok())
                    {
                        query.filters.push(RegistryFilter {
                            property,
                            op,
                            value: (value.timestamp() as u64).into(),
                            is_pk: false,
                        });
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            })?;

        let params = self
            .request
            .extract_parameters(self.server.core.jmap.query_max_results, Some(Property::Id))?;

        if !query.has_filters() {
            query.filters.push(self.object_type.all_reports());
        }
        let page = self
            .server
            .registry()
            .query_page::<Vec<Id>>(params.paged(query))
            .await?;
        let position = params.page_position(page.position)?;
        let mut results = page.ids;
        match params.sort_by {
            Property::Id => {
                if params.needs_reversal() {
                    results.sort_unstable_by(|a, b| b.cmp(a));
                }
            }
            Property::Domain if is_internal => {
                if !results.is_empty() {
                    results = self
                        .server
                        .registry()
                        .sort_by_pk(
                            self.object_type,
                            Property::Domain,
                            Some(results),
                            params.sort_ascending,
                        )
                        .await?;
                }
            }
            Property::ExpiresAt if !is_internal => {
                if !results.is_empty() {
                    results = self
                        .server
                        .registry()
                        .sort_by_index(
                            self.object_type,
                            Property::ExpiresAt,
                            Some(results),
                            params.sort_ascending,
                        )
                        .await?;
                }
            }
            _ => return Err(params.unsupported_sort()),
        }

        self.respond(results, position)
    }
}

impl ReportType for ObjectType {
    fn is_internal_report(&self) -> bool {
        matches!(
            self,
            ObjectType::DmarcInternalReport | ObjectType::TlsInternalReport
        )
    }

    fn all_reports(self) -> RegistryFilter {
        if self.is_internal_report() {
            RegistryFilter::greater_than(Property::Domain, RegistryFilterValue::Bytes(vec![]), true)
        } else {
            RegistryFilter::greater_than(Property::ExpiresAt, 0u64, false)
        }
    }
}

impl ParseDelivery for JmapValue<'_> {
    fn parse_deliver_at(self) -> Result<UTCDateTime, SetError<Property>> {
        let mut deliver_at = None;
        for (key, value) in self.into_expanded_object() {
            match (key, value) {
                (Key::Property(Property::DeliverAt), Value::Str(value)) => {
                    deliver_at = Some(parse_future_date(Property::DeliverAt, &value)?);
                }
                (Key::Property(Property::Id), _) => {}
                (key, _) => {
                    return Err(SetError::invalid_properties().with_property(key.into_owned()));
                }
            }
        }
        deliver_at.ok_or_else(|| {
            SetError::invalid_patch()
                .with_property(Property::DeliverAt)
                .with_description("Missing required property")
        })
    }
}

fn domain_filters(domain: &str) -> [RegistryFilter; 2] {
    let from = KeySerializer::new(domain.len() + 1 + (U64_LEN * 2))
        .write(domain)
        .write(0u8)
        .finalize();
    let mut to = from.clone();
    to.extend_from_slice(&[u8::MAX; U64_LEN * 2]);
    [
        RegistryFilter::greater_than_or_equal(
            Property::Domain,
            RegistryFilterValue::Bytes(from),
            true,
        ),
        RegistryFilter::less_than_or_equal(Property::Domain, RegistryFilterValue::Bytes(to), true),
    ]
}
