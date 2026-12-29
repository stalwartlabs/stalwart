/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{MetadataAccess, ObjectMetadata, validate::ValidatedPatches, write::MetadataUpdate};
use common::storage::metadata::ContainerChange;
use jmap_proto::{
    error::set::SetError,
    object::metadata::{MetadataProperty, MetadataRoot},
};
use jmap_tools::{Element, Map, Value};
use store::write::metadata::MetadataBuf;
use types::metadata::EncodedMetadata;

trait CopySource {
    fn copied(&self) -> Option<ContainerChange>;

    fn copied_without_jmap(&self) -> Option<ContainerChange>;
}

impl MetadataUpdate {
    pub fn copied(shared: Option<&MetadataBuf>, private: Option<&MetadataBuf>) -> Self {
        MetadataUpdate::new(
            shared.and_then(CopySource::copied),
            private.and_then(CopySource::copied),
        )
    }

    pub fn copied_without_jmap(shared: Option<&MetadataBuf>) -> Self {
        MetadataUpdate::new(shared.and_then(CopySource::copied_without_jmap), None)
    }

    fn patched_copy(
        patched: Option<&ContainerChange>,
        source: Option<&MetadataBuf>,
    ) -> Option<ContainerChange> {
        match patched {
            Some(change) => change.next().cloned().map(ContainerChange::copied),
            None => source.and_then(CopySource::copied),
        }
    }
}

impl CopySource for MetadataBuf {
    fn copied(&self) -> Option<ContainerChange> {
        EncodedMetadata::from_view(&self.view()).map(ContainerChange::copied)
    }

    fn copied_without_jmap(&self) -> Option<ContainerChange> {
        EncodedMetadata::from_view_without_jmap(&self.view()).map(ContainerChange::copied)
    }
}

impl ValidatedPatches {
    pub fn apply_to_copy<P: MetadataProperty>(
        mut self,
        access: MetadataAccess,
        shared: Option<&MetadataBuf>,
        private: Option<&MetadataBuf>,
    ) -> Result<MetadataUpdate, SetError<P>> {
        if !access.may_write_shared {
            self.shared.clear();
        }
        let update = self.apply::<P>(shared, private)?;
        Ok(MetadataUpdate::new(
            if access.may_write_shared {
                MetadataUpdate::patched_copy(update.shared(), shared)
            } else {
                shared.and_then(CopySource::copied_without_jmap)
            },
            MetadataUpdate::patched_copy(update.private(), private),
        ))
    }
}

impl ObjectMetadata {
    pub fn omitted_from_copy<P, E>(
        &self,
        access: MetadataAccess,
    ) -> Option<(P, Value<'static, P, E>)>
    where
        P: MetadataProperty,
        E: Element<Property = P>,
    {
        (!access.may_write_shared && self.support().is_some()).then(|| {
            (
                P::from_metadata_root(MetadataRoot::Shared),
                Value::Object(Map::from(Vec::new())),
            )
        })
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/jmap/src/api/metadata/copy/tests.rs"]
mod tests;
