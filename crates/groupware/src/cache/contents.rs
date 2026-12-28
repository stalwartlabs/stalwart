/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::GroupwareResources;
use store::roaring::RoaringBitmap;

pub trait ContainerContents {
    fn contents_of(&self, container_ids: &[u32]) -> (Vec<u32>, RoaringBitmap);
}

impl ContainerContents for GroupwareResources {
    fn contents_of(&self, container_ids: &[u32]) -> (Vec<u32>, RoaringBitmap) {
        let mut document_ids = Vec::new();
        let mut with_metadata = RoaringBitmap::new();
        for child in container_ids
            .iter()
            .flat_map(|&container_id| self.children(container_id))
        {
            let document_id = child.document_id();
            document_ids.push(document_id);
            if !child.resource.metadata_kinds().is_empty() {
                with_metadata.insert(document_id);
            }
        }
        document_ids.sort_unstable();
        document_ids.dedup();
        (document_ids, with_metadata)
    }
}
