/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::MetadataSupport;
use common::Server;
use jmap_proto::object::metadata::{MetadataProperty, MetadataRoot, MetadataSelection, Selection};
use jmap_tools::{Element, Key, Map, Value};
use std::mem;
use store::roaring::RoaringBitmap;
use types::{
    collection::Collection,
    metadata::{MetadataKinds, MetadataView, Namespace},
};

#[derive(Debug, Default)]
pub struct MetadataDocuments {
    shared: RoaringBitmap,
    requested: RoaringBitmap,
    pub(super) repeated: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataGet {
    collection: Collection,
    pub(super) shared: Selection,
    pub(super) private: Selection,
}

#[derive(Debug)]
pub(super) struct MetadataOutputs<P: MetadataProperty, E: Element<Property = P>>(
    pub(super) Vec<(u32, Value<'static, P, E>)>,
);

#[derive(Debug)]
pub struct MetadataValues<P: MetadataProperty, E: Element<Property = P>> {
    shared: Option<MetadataOutputs<P, E>>,
    private: Option<MetadataOutputs<P, E>>,
    repeated: Vec<u32>,
}

impl MetadataDocuments {
    pub fn insert(&mut self, document_id: u32, kinds: MetadataKinds) {
        if !self.requested.insert(document_id) {
            self.repeated.push(document_id);
        }
        if kinds.contains(MetadataKinds::JMAP) {
            self.shared.insert(document_id);
        }
    }

    pub fn shared(&self) -> &RoaringBitmap {
        &self.shared
    }

    pub fn requested(&self) -> &RoaringBitmap {
        &self.requested
    }
}

impl MetadataGet {
    pub fn new(support: Option<&MetadataSupport>, selection: MetadataSelection) -> Option<Self> {
        let support = support?;
        let get = MetadataGet {
            collection: support.object_type().collection(),
            shared: selection.shared.storable(),
            private: if support.supports_private() {
                selection.private.storable()
            } else {
                Selection::None
            },
        };
        (!get.shared.is_none() || !get.private.is_none()).then_some(get)
    }

    pub fn wants_shared(&self) -> bool {
        !self.shared.is_none()
    }

    pub fn wants_private(&self) -> bool {
        !self.private.is_none()
    }

    pub async fn load<P, E>(
        &self,
        server: &Server,
        account_id: u32,
        private_viewer: Option<u32>,
        documents: &MetadataDocuments,
    ) -> trc::Result<MetadataValues<P, E>>
    where
        P: MetadataProperty + Send + Sync,
        E: Element<Property = P> + Send + Sync,
    {
        let shared = if self.wants_shared() {
            let mut outputs = MetadataOutputs::default();
            if !documents.shared.is_empty() {
                server
                    .metadata_containers(
                        account_id,
                        self.collection,
                        &documents.shared,
                        |document_id, view, _| {
                            outputs.collect(&self.shared, document_id, &view);
                            Ok(true)
                        },
                    )
                    .await?;
            }
            Some(outputs)
        } else {
            None
        };

        let private = match private_viewer {
            Some(viewer_id) if self.wants_private() && !documents.requested.is_empty() => {
                let mut outputs = MetadataOutputs::default();
                server
                    .private_metadata_containers(
                        account_id,
                        viewer_id,
                        self.collection,
                        &documents.requested,
                        |document_id, view, _| {
                            outputs.collect(&self.private, document_id, &view);
                            Ok(true)
                        },
                    )
                    .await?;
                Some(outputs)
            }
            _ => self.wants_private().then(MetadataOutputs::default),
        };

        Ok(MetadataValues::new(
            shared,
            private,
            documents.repeated.clone(),
        ))
    }
}

impl<P: MetadataProperty, E: Element<Property = P>> Default for MetadataOutputs<P, E> {
    fn default() -> Self {
        MetadataOutputs(Vec::new())
    }
}

impl<P: MetadataProperty, E: Element<Property = P>> MetadataOutputs<P, E> {
    pub(super) fn collect(
        &mut self,
        selection: &Selection,
        document_id: u32,
        view: &MetadataView<'_>,
    ) {
        let mut output = Map::new();
        for (namespace, value) in view.jmap() {
            if selection.contains(namespace.name())
                && let Some(value) = value.to_value::<P, E>()
            {
                let key = match namespace {
                    Namespace::Registered(namespace) => Key::Borrowed(namespace.name),
                    Namespace::Vendor(name) => Key::Owned(name.to_string()),
                };
                output.insert_unchecked(key, value.into_owned());
            }
        }
        if !output.is_empty() {
            self.0.push((document_id, Value::Object(output)));
        }
    }

    fn sorted(mut self) -> Self {
        if !self.0.is_sorted_by_key(|(document_id, _)| *document_id) {
            self.0.sort_unstable_by_key(|(document_id, _)| *document_id);
        }
        self
    }

    fn take(&mut self, document_id: u32, is_repeated: bool) -> Value<'static, P, E> {
        let output = self
            .0
            .binary_search_by_key(&document_id, |(document_id, _)| *document_id)
            .ok()
            .and_then(|position| self.0.get_mut(position))
            .map(|(_, output)| output);
        match output {
            Some(output) if is_repeated => output.clone(),
            Some(output) => mem::replace(output, Value::Object(Map::new())),
            None => Value::Object(Map::new()),
        }
    }
}

impl<P, E> MetadataValues<P, E>
where
    P: MetadataProperty,
    E: Element<Property = P>,
{
    pub(super) fn new(
        shared: Option<MetadataOutputs<P, E>>,
        private: Option<MetadataOutputs<P, E>>,
        mut repeated: Vec<u32>,
    ) -> Self {
        repeated.sort_unstable();
        repeated.dedup();
        MetadataValues {
            shared: shared.map(MetadataOutputs::sorted),
            private: private.map(MetadataOutputs::sorted),
            repeated,
        }
    }

    pub fn insert_into(&mut self, document_id: u32, object: &mut Map<'_, P, E>) {
        let is_repeated = self.repeated.binary_search(&document_id).is_ok();
        for (root, outputs) in [
            (MetadataRoot::Shared, self.shared.as_mut()),
            (MetadataRoot::Private, self.private.as_mut()),
        ] {
            if let Some(outputs) = outputs {
                object.insert_unchecked(
                    P::from_metadata_root(root),
                    outputs.take(document_id, is_repeated),
                );
            }
        }
    }
}
