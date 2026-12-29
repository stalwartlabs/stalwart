/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::DavName;
use jmap_proto::object::JmapObjectId;
use jmap_tools::{Element, JsonPointerItem, Key, Property, Value};
use store::ahash::AHashSet;

pub(crate) struct InvalidParentIds;

pub(crate) trait ParentIds {
    fn patch_parent_ids<P: Property + JmapObjectId, E: Element<Property = P>>(
        &mut self,
        parent_id: Option<&JsonPointerItem<P>>,
        update: Value<'_, P, E>,
    ) -> Result<(), InvalidParentIds>;
}

impl ParentIds for Vec<DavName> {
    fn patch_parent_ids<P: Property + JmapObjectId, E: Element<Property = P>>(
        &mut self,
        parent_id: Option<&JsonPointerItem<P>>,
        update: Value<'_, P, E>,
    ) -> Result<(), InvalidParentIds> {
        let Some(parent_id) = parent_id else {
            let Value::Object(parent_ids) = update else {
                return Err(InvalidParentIds);
            };
            let mut new_ids = parent_ids
                .into_expanded_boolean_set()
                .filter_map(|key| match key {
                    Key::Property(property) => property.as_id().map(|id| id.document_id()),
                    _ => None,
                })
                .collect::<AHashSet<_>>();
            self.retain(|name| new_ids.remove(&name.parent_id));
            self.extend(new_ids.into_iter().map(DavName::new_with_rand_name));
            return Ok(());
        };

        let JsonPointerItem::Key(Key::Property(property)) = parent_id else {
            return Err(InvalidParentIds);
        };
        let parent_id = property.as_id().ok_or(InvalidParentIds)?.document_id();
        match update {
            Value::Bool(false) | Value::Null => {
                self.retain(|name| name.parent_id != parent_id);
            }
            Value::Bool(true) => {
                if !self.iter().any(|name| name.parent_id == parent_id) {
                    self.push(DavName::new_with_rand_name(parent_id));
                }
            }
            _ => return Err(InvalidParentIds),
        }
        Ok(())
    }
}
