/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::render::MailShape;
use common::{
    Server,
    storage::batch::{DocumentBatch, Lookup, MAX_BATCH_BYTES, MAX_BATCH_DOCUMENTS},
};
use email::message::messagedata::{EmailMessageData, MetadataForm, MetadataValue};
use trc::AddContext;

pub(crate) const MAIL_ROWS_PER_READ: usize = MAX_BATCH_DOCUMENTS;

pub(crate) struct MailRows {
    batch: DocumentBatch<MetadataValue>,
}

impl MailRows {
    pub fn new() -> Self {
        MailRows {
            batch: DocumentBatch::new(MAX_BATCH_BYTES),
        }
    }

    pub async fn read(
        &mut self,
        server: &Server,
        account_id: u32,
        shape: &MailShape<'_>,
        document_ids: impl IntoIterator<Item = u32>,
    ) -> trc::Result<()> {
        self.batch.reset();
        if !shape.reads_metadata() {
            return Ok(());
        }
        for document_id in document_ids.into_iter().take(MAIL_ROWS_PER_READ) {
            self.batch.request(document_id);
        }
        server
            .read_metadata_batch(account_id, MetadataForm::Row, &mut self.batch)
            .await
            .caused_by(trc::location!())
    }

    pub fn lookup(&self, document_id: u32) -> Lookup<'_, MetadataValue> {
        self.batch.lookup(document_id)
    }
}
