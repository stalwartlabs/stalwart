/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub mod containers;

use crate::{
    METADATA_KINDS,
    calendar::{ArchivedCalendarEvent, Calendar, CalendarEvent},
    contact::{AddressBook, ArchivedContactCard, ContactCard},
    file::{ArchivedFileNode, FileNode, storage::ModifiedTime},
};
use common::storage::{
    dav::FilePresence,
    index::{GroupwareWrite, PresenceFlags, RewritePresence, rewrite_archive},
};
use store::write::{Archive, BatchBuilder};
use trc::AddContext;
use types::{collection::Collection, metadata::MetadataKinds};

impl PresenceFlags for Calendar {
    const COLLECTION: Collection = Collection::Calendar;
    const TRACKED: MetadataKinds = METADATA_KINDS;

    fn set_metadata_kinds(&mut self, kinds: MetadataKinds) {
        self.presence = kinds.bits() & Self::TRACKED.bits();
    }
}

impl PresenceFlags for AddressBook {
    const COLLECTION: Collection = Collection::AddressBook;
    const TRACKED: MetadataKinds = METADATA_KINDS;

    fn set_metadata_kinds(&mut self, kinds: MetadataKinds) {
        self.presence = kinds.bits() & Self::TRACKED.bits();
    }
}

impl RewritePresence for CalendarEvent {
    fn record_kinds(&mut self, kinds: MetadataKinds) {
        self.set_metadata_kinds(kinds);
    }

    fn rewrite_presence(
        current: &Archive<&ArchivedCalendarEvent>,
        kinds: MetadataKinds,
        account_id: u32,
        document_id: u32,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        if current.inner.metadata_kinds() == tracked_kinds(kinds.bits()) {
            return Ok(());
        }
        let mut event = current
            .deserialize::<CalendarEvent>()
            .caused_by(trc::location!())?;
        event.set_metadata_kinds(kinds);
        rewrite_archive(
            current,
            GroupwareWrite::meta_only(event, current.inner),
            Collection::CalendarEvent,
            account_id,
            document_id,
            batch,
        )
    }
}

impl RewritePresence for ContactCard {
    fn record_kinds(&mut self, kinds: MetadataKinds) {
        self.set_metadata_kinds(kinds);
    }

    fn rewrite_presence(
        current: &Archive<&ArchivedContactCard>,
        kinds: MetadataKinds,
        account_id: u32,
        document_id: u32,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        if current.inner.metadata_kinds() == tracked_kinds(kinds.bits()) {
            return Ok(());
        }
        let mut card = current
            .deserialize::<ContactCard>()
            .caused_by(trc::location!())?;
        card.set_metadata_kinds(kinds);
        rewrite_archive(
            current,
            GroupwareWrite::meta_only(card, current.inner),
            Collection::ContactCard,
            account_id,
            document_id,
            batch,
        )
    }
}

impl FileNode {
    pub fn stamp_metadata(&mut self, presence: FilePresence) {
        self.set_presence(presence);
        self.stamp_update(ModifiedTime::Keep);
    }

    pub fn write_stamped_metadata(
        self,
        current: &Archive<&ArchivedFileNode>,
        account_id: u32,
        document_id: u32,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        rewrite_archive(
            current,
            self,
            Collection::FileNode,
            account_id,
            document_id,
            batch,
        )
    }
}

pub(crate) fn tracked_kinds(bits: u8) -> MetadataKinds {
    MetadataKinds::from_bits(bits & METADATA_KINDS.bits()).unwrap_or(MetadataKinds::NONE)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/metadata/tests.rs"]
mod tests;
