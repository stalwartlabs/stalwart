/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    contact::{ArchivedContactCard, ArchivedContactCardContent, ContactCard, ContactCardContent},
    write::{ItemWrite, StoredItem},
};
use calcard::vcard::VCardVersion;
use common::storage::index::{GroupwareWrite, ObjectIndexBuilder, SplitUpdate};
use store::write::{Archive, BatchBuilder, now};
use types::collection::Collection;

impl ContactCard {
    pub fn update_full(
        self,
        content: ContactCardContent,
        version: VCardVersion,
        write: ItemWrite,
        stored: StoredItem<'_, ArchivedContactCard, ArchivedContactCardContent>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<String> {
        let mut new_card = self;
        new_card.modified = now() as i64;

        let update = SplitUpdate::full(stored.item, stored.content, new_card, content, version)?;
        let etag = update.etag();

        write
            .select(Collection::ContactCard, batch)
            .custom(update.into_builder(write.changed_by, write.parent_slot))?
            .commit_point();

        Ok(etag)
    }

    pub fn update_meta(
        self,
        write: ItemWrite,
        card: Archive<&ArchivedContactCard>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<String> {
        let mut new_card = self;
        new_card.modified = now() as i64;

        let update = SplitUpdate::meta_only(card, new_card);
        let etag = update.etag();

        write
            .select(Collection::ContactCard, batch)
            .custom(update.into_builder(write.changed_by, write.parent_slot))?
            .commit_point();

        Ok(etag)
    }

    pub fn insert(
        self,
        content: ContactCardContent,
        version: VCardVersion,
        write: ItemWrite,
        batch: &mut BatchBuilder,
    ) -> trc::Result<String> {
        let mut card = self;
        let now = now() as i64;
        card.modified = now;
        card.created = now;

        let changes = GroupwareWrite::full(card, content, version)?;
        let etag = format!("\"{}\"", changes.meta().etag);

        write
            .select(Collection::ContactCard, batch)
            .custom(
                ObjectIndexBuilder::<(), _>::new()
                    .with_changes(changes)
                    .with_changed_by(write.changed_by)
                    .with_pending_id_opt(write.parent_slot),
            )?
            .commit_point();

        Ok(etag)
    }
}
