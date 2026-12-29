/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#[cfg(feature = "enterprise")]
use crate::archive::GroupwareArchive;
use crate::{
    Disposal,
    contact::{ArchivedContactCard, ContactCard, ContactCardContent},
};
use common::{
    Server,
    auth::ChangedBy,
    storage::{
        index::{ObjectIndexBuilder, SplitCurrent, SplitUpdate},
        metadata::ContainerCleanup,
    },
};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder, now},
};
use trc::AddContext;
use types::{
    collection::{Collection, VanishedCollection},
    field::ContactField,
};

pub struct CardDelete<'x> {
    server: &'x Server,
    changed_by: ChangedBy,
    account_id: u32,
    document_id: u32,
    card: Archive<&'x ArchivedContactCard>,
    content: Option<Archive<ArchiveBytes>>,
    cleanup: Option<&'x ContainerCleanup>,
    #[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
    disposal: Disposal,
}

impl<'x> CardDelete<'x> {
    pub fn new(
        server: &'x Server,
        changed_by: ChangedBy,
        account_id: u32,
        document_id: u32,
        card: Archive<&'x ArchivedContactCard>,
    ) -> Self {
        CardDelete {
            server,
            changed_by,
            account_id,
            document_id,
            card,
            content: None,
            cleanup: None,
            disposal: Disposal::Archive,
        }
    }

    pub fn with_content(mut self, content: Option<Archive<ArchiveBytes>>) -> Self {
        self.content = content;
        self
    }

    pub fn with_cleanup(mut self, cleanup: &'x ContainerCleanup) -> Self {
        self.cleanup = Some(cleanup);
        self
    }

    pub fn with_disposal(mut self, disposal: Disposal) -> Self {
        self.disposal = disposal;
        self
    }

    pub async fn remove_from(
        self,
        addressbook_ids: &[u32],
        delete_path: Option<String>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let removed = self
            .card
            .inner
            .addressbook_ids()
            .filter(|addressbook_id| addressbook_ids.contains(addressbook_id))
            .count();
        if removed == 0 {
            return Ok(());
        }

        if removed < self.card.inner.names.len() {
            self.unlink(addressbook_ids, batch)?;
        } else {
            self.clear(batch).await?;
        }

        if let Some(delete_path) = delete_path {
            batch.log_vanished_item(VanishedCollection::AddressBook, delete_path);
        }

        batch.commit_point();

        Ok(())
    }

    pub async fn remove(self, batch: &mut BatchBuilder) -> trc::Result<()> {
        self.clear(batch).await?;
        batch.commit_point();

        Ok(())
    }

    fn unlink(self, addressbook_ids: &[u32], batch: &mut BatchBuilder) -> trc::Result<()> {
        let mut new_card = self
            .card
            .deserialize::<ContactCard>()
            .caused_by(trc::location!())?;
        new_card
            .names
            .retain(|name| !addressbook_ids.contains(&name.parent_id));
        new_card.modified = now() as i64;
        batch
            .with_account_id(self.account_id)
            .with_collection(Collection::ContactCard)
            .with_document(self.document_id)
            .custom(SplitUpdate::meta_only(self.card, new_card).into_builder(self.changed_by, None))
            .caused_by(trc::location!())?;

        Ok(())
    }

    async fn clear(self, batch: &mut BatchBuilder) -> trc::Result<()> {
        let content = match self.content {
            Some(content) => Some(content),
            None => self
                .server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                    self.account_id,
                    Collection::ContactCard,
                    self.document_id,
                    ContactField::Content,
                ))
                .await
                .caused_by(trc::location!())?,
        };
        let no_cleanup;
        let cleanup = match self.cleanup {
            Some(cleanup) => cleanup,
            None => {
                no_cleanup = ContainerCleanup::empty(Collection::ContactCard);
                &no_cleanup
            }
        };
        self.server
            .release_or_read(
                cleanup,
                batch,
                self.changed_by,
                self.account_id,
                self.document_id,
                self.card.inner.metadata_kinds(),
            )
            .await?;
        let current = match &content {
            Some(content) => SplitCurrent::Full {
                meta: self.card,
                content: content
                    .to_unarchived::<ContactCardContent>()
                    .caused_by(trc::location!())?
                    .inner,
            },
            None => SplitCurrent::MetaOnly(self.card),
        };

        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if let Some(retention) = self
            .disposal
            .retention(self.server, Collection::ContactCard)
        {
            self.server
                .archive_card(batch, self.account_id, retention, &current)
                .await
                .caused_by(trc::location!())?;
        }
        // SPDX-SnippetEnd

        batch
            .with_account_id(self.account_id)
            .with_collection(Collection::ContactCard)
            .with_document(self.document_id)
            .custom(
                ObjectIndexBuilder::<_, ()>::new()
                    .with_changed_by(self.changed_by)
                    .with_current(current),
            )
            .caused_by(trc::location!())?;

        Ok(())
    }
}
