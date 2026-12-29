/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::SieveScript;
use common::{Server, auth::AccessToken, storage::index::ObjectIndexBuilder};
use store::write::BatchBuilder;
use store::{
    ValueKey,
    roaring::RoaringBitmap,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::collection::Collection;

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use super::ArchivedSieveScript;
#[cfg(feature = "enterprise")]
use registry::schema::structs::{ArchivedItem, ArchivedSieveScript as ArchivedScriptItem};
#[cfg(feature = "enterprise")]
use store::write::now;
// SPDX-SnippetEnd

pub trait SieveScriptDelete: Sync + Send {
    fn sieve_script_delete(
        &self,
        account_id: u32,
        document_id: u32,
        access_token: &AccessToken,
        batch: &mut BatchBuilder,
    ) -> impl Future<Output = trc::Result<bool>> + Send;

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    fn sieve_script_archive(
        &self,
        batch: &mut BatchBuilder,
        account_id: u32,
        script: &ArchivedSieveScript,
    );
    // SPDX-SnippetEnd
}

impl SieveScriptDelete for Server {
    async fn sieve_script_delete(
        &self,
        account_id: u32,
        document_id: u32,
        access_token: &AccessToken,
        batch: &mut BatchBuilder,
    ) -> trc::Result<bool> {
        // Fetch record
        if let Some(obj_) = self
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                Collection::SieveScript,
                document_id,
            ))
            .await?
        {
            // Delete record
            let changed_by = self
                .charged_to(access_token.changed_by(), account_id)
                .await?;
            let script = obj_
                .to_unarchived::<SieveScript>()
                .caused_by(trc::location!())?;
            batch
                .with_account_id(account_id)
                .with_collection(Collection::SieveScript);
            if !script.inner.metadata_kinds().is_empty() {
                self.preload_container_cleanup(
                    changed_by,
                    account_id,
                    Collection::SieveScript,
                    &RoaringBitmap::from_iter([document_id]),
                )
                .await
                .caused_by(trc::location!())?
                .release_or_assert_absent(batch, account_id, document_id);
            }
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            self.sieve_script_archive(batch, account_id, script.inner);
            // SPDX-SnippetEnd
            batch
                .with_document(document_id)
                .custom(
                    ObjectIndexBuilder::<_, ()>::new()
                        .with_current(script)
                        .with_changed_by(changed_by),
                )
                .caused_by(trc::location!())?
                .commit_point();

            Ok(true)
        } else {
            Ok(false)
        }
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    fn sieve_script_archive(
        &self,
        batch: &mut BatchBuilder,
        account_id: u32,
        script: &ArchivedSieveScript,
    ) {
        let Some(retention) = self.deleted_items_retention(Collection::SieveScript) else {
            return;
        };
        self.archive_blob(
            batch,
            account_id,
            now() + retention.as_secs(),
            (&script.blob_hash).into(),
            script.size.to_native().into(),
            |slot| {
                ArchivedItem::SieveScript(ArchivedScriptItem {
                    name: script.name.to_string(),
                    created_at: slot.archived_at,
                    account_id: account_id.into(),
                    archived_at: slot.archived_at,
                    archived_until: slot.archived_until,
                    blob_id: slot.blob_id,
                })
            },
        );
    }
    // SPDX-SnippetEnd
}
