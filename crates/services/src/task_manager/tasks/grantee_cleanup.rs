/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod cleanup;
mod files;
mod stage;

use crate::task_manager::outcome::Outcome;
use cleanup::{GranteeCleanup, Purge};
use common::{Server, auth::AccountCache};
use email::mailbox::Mailbox;
use groupware::{calendar::Calendar, contact::AddressBook, file::FileNode};
use registry::schema::{
    enums::AccountType,
    structs::{TaskDestroyAccount, TaskShareRevokeCleanup},
};
use std::{iter, slice};
use store::{
    ValueKey,
    query::acl::AclQuery,
    rkyv::vec::ArchivedVec,
    write::{Archive, ArchiveBytes, assert::AssertValue},
};
use trc::{AddContext, EventType, StoreEvent};
use types::{acl::ArchivedAclGrant, collection::Collection};

pub(crate) trait GranteeCleanupTask: Sync + Send {
    fn remove_grantee_references(
        &self,
        task: &TaskDestroyAccount,
    ) -> impl Future<Output = trc::Result<()>> + Send;

    fn share_revoke_cleanup(
        &self,
        task: &TaskShareRevokeCleanup,
    ) -> impl Future<Output = Outcome> + Send;

    fn revoke_cleanup(
        &self,
        task: &TaskShareRevokeCleanup,
    ) -> impl Future<Output = trc::Result<()>> + Send;

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    fn revoke_cross_tenant_grants(
        &self,
        account_id: u32,
        tenant_id: Option<u32>,
    ) -> impl Future<Output = trc::Result<()>> + Send;
    // SPDX-SnippetEnd
}

impl GranteeCleanupTask for Server {
    async fn remove_grantee_references(&self, task: &TaskDestroyAccount) -> trc::Result<()> {
        let grantee_id = task.account_id.document_id();
        let member_group_ids = task.member_group_ids.as_slice();
        let mut items = Vec::new();
        for account_id in iter::once(grantee_id).chain(
            member_group_ids
                .iter()
                .map(|id| id.document_id())
                .filter(|group_id| *group_id != grantee_id),
        ) {
            items.extend(
                self.store()
                    .acl_query(AclQuery::HasAccess {
                        grant_account_id: account_id,
                    })
                    .await
                    .caused_by(trc::location!())?
                    .into_iter()
                    .filter(|item| item.to_account_id != grantee_id)
                    .map(|item| (item.to_account_id, item.to_collection, item.to_document_id)),
            );
        }
        if !member_group_ids.is_empty() {
            items.sort_unstable_by_key(|(owner_id, collection, document_id)| {
                (*owner_id, *collection as u8, *document_id)
            });
            items.dedup();
        }

        let purge = match task.account_type {
            AccountType::Group => Purge::Grantees(slice::from_ref(&grantee_id)),
            AccountType::User | AccountType::Resource => Purge::DeletedUser(grantee_id),
        };
        purge_grantee(self, purge, &items, |_| true).await
    }

    async fn share_revoke_cleanup(&self, task: &TaskShareRevokeCleanup) -> Outcome {
        match self.revoke_cleanup(task).await {
            Ok(()) => Outcome::done(),
            Err(err) => {
                let outcome = if is_transient(&err) {
                    Outcome::error(&err)
                } else {
                    Outcome::fatal(err.to_string())
                };
                trc::error!(
                    err.account_id(task.account_id.document_id())
                        .caused_by(trc::location!())
                        .details("Failed to clean up revoked share")
                );
                outcome
            }
        }
    }

    async fn revoke_cleanup(&self, task: &TaskShareRevokeCleanup) -> trc::Result<()> {
        let owner_id = task.account_id.document_id();
        let document_id = task.document_id.document_id();
        let collection = task.object_type.collection();
        let Some(owner) = self
            .try_account(owner_id)
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(());
        };
        let Some(archive) = self
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                owner_id,
                collection,
                document_id,
            ))
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(());
        };
        GranteeCleanup::new(self, owner_id, owner.changed_by(), Purge::LostAccess)
            .with_guard(
                collection,
                document_id,
                AssertValue::Archive(archive.version),
            )
            .run(iter::once((collection, document_id)))
            .await
            .add_context(|err| err.account_id(owner_id).document_id(document_id))
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    async fn revoke_cross_tenant_grants(
        &self,
        account_id: u32,
        tenant_id: Option<u32>,
    ) -> trc::Result<()> {
        use super::rebuild_shares::SHARED_COLLECTIONS;
        use common::auth::ChangedBy;
        use files::StoredFiles;
        use types::field::Field;

        let received = self
            .store()
            .acl_query(AclQuery::HasAccess {
                grant_account_id: account_id,
            })
            .await
            .caused_by(trc::location!())?
            .into_iter()
            .filter(|item| item.to_account_id != account_id)
            .map(|item| (item.to_account_id, item.to_collection, item.to_document_id))
            .collect::<Vec<_>>();
        purge_grantee(
            self,
            Purge::Grantees(slice::from_ref(&account_id)),
            &received,
            |owner| owner.tenant_id() != tenant_id,
        )
        .await?;

        let files = StoredFiles::read(self, account_id).await?;
        let mut given = files
            .shares()
            .iter()
            .filter(|share| share.account_id != account_id)
            .map(|share| (share.account_id, Collection::FileNode, share.document_id))
            .collect::<Vec<_>>();
        for collection in SHARED_COLLECTIONS
            .into_iter()
            .filter(|collection| *collection != Collection::FileNode)
        {
            self.archives(
                account_id,
                collection,
                Field::ARCHIVE,
                &(),
                |document_id, archive| {
                    if let Some(acls) = shared_acls(collection, &archive)? {
                        given.extend(
                            acls.iter()
                                .map(|grant| u32::from(grant.account_id))
                                .filter(|grantee_id| *grantee_id != account_id)
                                .map(|grantee_id| (grantee_id, collection, document_id)),
                        );
                    }
                    Ok(true)
                },
            )
            .await
            .caused_by(trc::location!())?;
        }
        given.sort_unstable_by_key(|(grantee_id, collection, document_id)| {
            (*grantee_id, *collection as u8, *document_id)
        });

        let changed_by = ChangedBy {
            account_id,
            tenant_id,
        };
        let mut foreign_ids = Vec::new();
        for grantee_items in given.chunk_by(|a, b| a.0 == b.0) {
            let Some(grantee_id) = grantee_items.first().map(|item| item.0) else {
                continue;
            };
            let result = match self.try_account(grantee_id).await {
                Ok(Some(grantee)) if grantee.tenant_id() != tenant_id => {
                    foreign_ids.push(grantee_id);
                    GranteeCleanup::new(
                        self,
                        account_id,
                        changed_by,
                        Purge::Grantees(slice::from_ref(&grantee_id)),
                    )
                    .run(
                        grantee_items
                            .iter()
                            .map(|(_, collection, document_id)| (*collection, *document_id))
                            .filter(|(collection, _)| *collection != Collection::FileNode),
                    )
                    .await
                }
                Ok(_) => Ok(()),
                Err(err) => Err(err),
            };
            if let Err(err) = result {
                skip_unless_transient(err.account_id(account_id).caused_by(trc::location!()))?;
            }
        }

        let folder_ids = given
            .iter()
            .filter(|(grantee_id, collection, _)| {
                *collection == Collection::FileNode && foreign_ids.contains(grantee_id)
            })
            .map(|(_, collection, document_id)| (*collection, *document_id));
        GranteeCleanup::new(self, account_id, changed_by, Purge::Grantees(&foreign_ids))
            .with_files(files)
            .run(folder_ids)
            .await
            .or_else(|err| {
                skip_unless_transient(err.account_id(account_id).caused_by(trc::location!()))
            })
    }
    // SPDX-SnippetEnd
}

async fn purge_grantee(
    server: &Server,
    purge: Purge<'_>,
    items: &[(u32, Collection, u32)],
    purges_owner: impl Fn(&AccountCache) -> bool,
) -> trc::Result<()> {
    for owner_items in items.chunk_by(|a, b| a.0 == b.0) {
        let Some(owner_id) = owner_items.first().map(|item| item.0) else {
            continue;
        };

        let result = match server.try_account(owner_id).await {
            Ok(Some(owner)) if purges_owner(&owner) => {
                GranteeCleanup::new(server, owner_id, owner.changed_by(), purge)
                    .run(
                        owner_items
                            .iter()
                            .map(|(_, collection, document_id)| (*collection, *document_id)),
                    )
                    .await
            }
            Ok(_) => Ok(()),
            Err(err) => Err(err),
        };

        if let Err(err) = result {
            skip_unless_transient(err.account_id(owner_id).caused_by(trc::location!()))?;
        }
    }

    Ok(())
}

pub(crate) fn shared_acls(
    collection: Collection,
    archive: &Archive<ArchiveBytes>,
) -> trc::Result<Option<&ArchivedVec<ArchivedAclGrant>>> {
    Ok(match collection {
        Collection::Mailbox => Some(&archive.unarchive::<Mailbox>()?.acls),
        Collection::Calendar => Some(&archive.unarchive::<Calendar>()?.acls),
        Collection::AddressBook => Some(&archive.unarchive::<AddressBook>()?.acls),
        Collection::FileNode => Some(&archive.unarchive::<FileNode>()?.acls),
        _ => None,
    })
}

fn skip_unless_transient(err: trc::Error) -> trc::Result<()> {
    if is_transient(&err) {
        Err(err)
    } else {
        trc::error!(err.ctx(trc::Key::Reason, "Skipped during grantee reference cleanup"));
        Ok(())
    }
}

fn is_transient(err: &trc::Error) -> bool {
    matches!(
        err.event_type(),
        EventType::Store(
            StoreEvent::AssertValueFailed
                | StoreEvent::FoundationdbError
                | StoreEvent::MysqlError
                | StoreEvent::PostgresqlError
                | StoreEvent::RocksdbError
                | StoreEvent::SqliteError
                | StoreEvent::RedisError
                | StoreEvent::KeepError
                | StoreEvent::S3Error
                | StoreEvent::AzureError
                | StoreEvent::FilesystemError
                | StoreEvent::PoolError
                | StoreEvent::DataWrite
                | StoreEvent::DataIterate
                | StoreEvent::BlobRead
                | StoreEvent::BlobWrite
                | StoreEvent::BlobDelete
                | StoreEvent::SqlQuery
                | StoreEvent::NotConfigured
        )
    )
}
