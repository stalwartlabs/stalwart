/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::Server;
use store::write::{Archive, ArchiveBytes};
use trc::AddContext;
use types::{collection::Collection, field::CalendarEventField};

pub(in crate::scheduling) struct StoredEventCopy {
    pub account_id: u32,
    pub document_id: u32,
    pub event: Archive<ArchiveBytes>,
    pub content: Archive<ArchiveBytes>,
}

impl StoredEventCopy {
    pub async fn load(
        server: &Server,
        account_id: u32,
        document_id: u32,
    ) -> trc::Result<Option<Self>> {
        let (event, content) = server
            .archive_and_field(
                account_id,
                Collection::CalendarEvent,
                document_id,
                CalendarEventField::Content.field(),
            )
            .await
            .caused_by(trc::location!())?;
        Ok(event.zip(content).map(|(event, content)| StoredEventCopy {
            account_id,
            document_id,
            event,
            content,
        }))
    }
}
