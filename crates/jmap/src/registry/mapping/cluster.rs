/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{
    mapping::{ObjectResponse, RegistryGetResponse, RegistryQueryResponse},
    prepare::{PrepareContext, PrepareObject, PrepareResult},
    query::RegistryQueryFilters,
};
use common::Server;
use jmap_proto::{error::set::SetError, method::query::QueryResponse};
use registry::{
    jmap::IntoValue,
    schema::{
        prelude::Property,
        structs::{Coordinator, InMemoryStore},
    },
};
use store::ahash::AHashSet;
use types::id::Id;

impl RegistryGetResponse<'_> {
    pub(crate) async fn cluster_nodes(mut self) -> trc::Result<Self> {
        let nodes = self.server.registry().cluster_node_list().await?;
        let mut ids = self
            .ids
            .take()
            .map(|ids| ids.into_iter().map(|id| id.id()).collect::<AHashSet<_>>());

        for node in nodes {
            if ids.as_mut().is_none_or(|ids| ids.remove(&node.node_id)) {
                self.insert(node.node_id.into(), node.into_value());
            }
        }

        for id in ids.into_iter().flatten() {
            self.not_found(id.into());
        }

        Ok(self)
    }
}

impl RegistryQueryResponse<'_> {
    pub(crate) async fn cluster_nodes(self) -> trc::Result<QueryResponse> {
        if !self.request.filter.is_empty() {
            return Err(trc::JmapEvent::UnsupportedFilter
                .into_err()
                .details("Cluster nodes cannot be filtered"));
        }
        if !self.request.is_sorted_only_by(Property::NodeId) {
            return Err(trc::JmapEvent::UnsupportedSort
                .into_err()
                .details("Only sorting by 'nodeId' is supported for cluster nodes"));
        }

        let nodes = self.server.registry().cluster_node_list().await?;

        self.respond(nodes.into_iter().map(|node| node.node_id), None)
    }
}

pub(crate) trait CoordinatorSupport {
    fn check_coordinator(
        &self,
        server: &Server,
    ) -> impl Future<Output = trc::Result<Result<(), SetError<Property>>>> + Send;
}

impl CoordinatorSupport for InMemoryStore {
    async fn check_coordinator(
        &self,
        server: &Server,
    ) -> trc::Result<Result<(), SetError<Property>>> {
        if matches!(self, InMemoryStore::Default)
            && !matches!(
                server
                    .registry()
                    .object::<Coordinator>(Id::singleton())
                    .await?
                    .unwrap_or_default(),
                Coordinator::Disabled
            )
        {
            return Ok(Err(SetError::invalid_property(
                Property::Type,
                concat!(
                    "The local in-memory store cannot be used while a cluster coordinator is ",
                    "configured, disable the coordinator first."
                ),
            )));
        }
        Ok(Ok(()))
    }
}

impl PrepareObject for InMemoryStore {
    async fn prepare(&mut self, _old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        self.check_coordinator(cx.server).await??;
        Ok(ObjectResponse::default())
    }
}

impl PrepareObject for Coordinator {
    async fn prepare(&mut self, _old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        if !matches!(self, Coordinator::Disabled)
            && matches!(
                cx.server
                    .registry()
                    .object::<InMemoryStore>(Id::singleton())
                    .await?
                    .unwrap_or_default(),
                InMemoryStore::Default
            )
        {
            return Err(SetError::invalid_property(
                Property::Type,
                concat!(
                    "A cluster coordinator requires a Stalwart Keep or Redis in-memory store, ",
                    "configure one first."
                ),
            )
            .into());
        }
        Ok(ObjectResponse::default())
    }
}
