/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use crate::{
    calendar::{ArchivedCalendarEvent, ArchivedCalendarEventContent},
    contact::ArchivedContactCard,
    file::ArchivedFileNode,
};
use ahash::AHashMap;
use calcard::{icalendar::ICalendarProperty, vcard::VCardProperty};
use common::{Server, storage::index::SplitCurrent};
use registry::{
    schema::structs::{
        ArchivedCalendarEvent as ArchivedEventItem, ArchivedContactCard as ArchivedCardItem,
        ArchivedFileNode as ArchivedFileItem, ArchivedItem,
    },
    types::datetime::UTCDateTime,
};
use std::time::Duration;
use store::write::BatchBuilder;
use types::blob_hash::{ArchivedBlobHash, BlobHash};

pub(crate) trait GroupwareArchive: Sync + Send {
    fn archive_event(
        &self,
        batch: &mut BatchBuilder,
        account_id: u32,
        retention: Duration,
        event: &ArchivedCalendarEvent,
        content: &ArchivedCalendarEventContent,
    ) -> impl Future<Output = trc::Result<()>> + Send;

    fn archive_card(
        &self,
        batch: &mut BatchBuilder,
        account_id: u32,
        retention: Duration,
        current: &SplitCurrent<'_, ArchivedContactCard>,
    ) -> impl Future<Output = trc::Result<()>> + Send;

    fn archive_file(
        &self,
        batch: &mut BatchBuilder,
        account_id: u32,
        until: u64,
        node: &ArchivedFileNode,
    );
}

impl GroupwareArchive for Server {
    async fn archive_event(
        &self,
        batch: &mut BatchBuilder,
        account_id: u32,
        retention: Duration,
        event: &ArchivedCalendarEvent,
        content: &ArchivedCalendarEventContent,
    ) -> trc::Result<()> {
        let ical = &content.data.event;
        let mut contents = String::with_capacity(event.size.to_native() as usize);
        let _ = ical.write_to(&mut contents);
        let title = event
            .display_name
            .as_deref()
            .or_else(|| {
                ical.components
                    .iter()
                    .filter(|component| component.component_type.is_event_or_todo())
                    .find_map(|component| component.property(&ICalendarProperty::Summary))
                    .and_then(|entry| entry.values.first())
                    .and_then(|value| value.as_text())
            })
            .unwrap_or_default()
            .to_string();
        let start_time = UTCDateTime::from_timestamp(event.start.to_native());
        let created_at = UTCDateTime::from_timestamp(event.created.to_native());

        self.archive_contents(batch, account_id, retention, contents.as_bytes(), |slot| {
            ArchivedItem::CalendarEvent(ArchivedEventItem {
                title,
                start_time: Some(start_time),
                created_at,
                account_id: account_id.into(),
                archived_at: slot.archived_at,
                archived_until: slot.archived_until,
                blob_id: slot.blob_id,
            })
        })
        .await
    }

    async fn archive_card(
        &self,
        batch: &mut BatchBuilder,
        account_id: u32,
        retention: Duration,
        current: &SplitCurrent<'_, ArchivedContactCard>,
    ) -> trc::Result<()> {
        let SplitCurrent::Full { meta, content } = current else {
            return Ok(());
        };
        let card = meta.inner;
        let vcard = &content.card;
        let mut contents = String::with_capacity(card.size.to_native() as usize);
        let _ = vcard.write_to(
            &mut contents,
            vcard.version().unwrap_or(self.core.groupware.vcard_version),
        );
        let name = card
            .display_name
            .as_deref()
            .or_else(|| {
                vcard
                    .property(&VCardProperty::Fn)
                    .and_then(|entry| entry.values.first())
                    .and_then(|value| value.as_text())
            })
            .map(Into::into);
        let created_at = UTCDateTime::from_timestamp(card.created.to_native());

        self.archive_contents(batch, account_id, retention, contents.as_bytes(), |slot| {
            ArchivedItem::ContactCard(ArchivedCardItem {
                name,
                created_at,
                account_id: account_id.into(),
                archived_at: slot.archived_at,
                archived_until: slot.archived_until,
                blob_id: slot.blob_id,
            })
        })
        .await
    }

    fn archive_file(
        &self,
        batch: &mut BatchBuilder,
        account_id: u32,
        until: u64,
        node: &ArchivedFileNode,
    ) {
        let Some(file) = node.file() else {
            return;
        };
        let created_at = UTCDateTime::from_timestamp(node.created.to_native());

        self.archive_blob(
            batch,
            account_id,
            until,
            (&file.blob_hash).into(),
            file.size.to_native().into(),
            |slot| {
                ArchivedItem::FileNode(ArchivedFileItem {
                    name: node.name.to_string(),
                    created_at,
                    account_id: account_id.into(),
                    archived_at: slot.archived_at,
                    archived_until: slot.archived_until,
                    blob_id: slot.blob_id,
                })
            },
        );
    }
}

pub(crate) struct ArchiveExpiry {
    until: u64,
    repeats: AHashMap<BlobHash, u64>,
}

impl ArchiveExpiry {
    pub(crate) fn new(until: u64) -> Self {
        ArchiveExpiry {
            until,
            repeats: AHashMap::new(),
        }
    }

    pub(crate) fn until(&mut self, hash: &ArchivedBlobHash) -> u64 {
        let repeats = self.repeats.entry(hash.into()).or_default();
        let until = self.until + *repeats;
        *repeats += 1;
        until
    }
}
