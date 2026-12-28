/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{FileReject, FileTree};
use common::{
    GroupwareResources, Server,
    auth::AccountCache,
    storage::quota::{DiskQuotaBudget, ObjectQuotaUsage},
};
use registry::schema::enums::StorageQuota;
use trc::AddContext;

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct ObjectCounts {
    pub(super) files: usize,
    pub(super) folders: usize,
}

pub(super) struct FileQuota {
    files: ObjectQuotaUsage,
    folders: ObjectQuotaUsage,
    disk: DiskQuotaBudget,
    loaded_disk: DiskQuotaBudget,
}

impl FileTree<'_> {
    pub async fn with_quota(self) -> trc::Result<Self> {
        self.with_quota_of(None).await
    }

    pub async fn with_move_quota(self, from_account_id: u32) -> trc::Result<Self> {
        self.with_quota_of(Some(from_account_id)).await
    }

    async fn with_quota_of(mut self, from_account_id: Option<u32>) -> trc::Result<Self> {
        let account = self
            .server
            .account(self.account_id)
            .await
            .caused_by(trc::location!())?;
        let disk = match from_account_id {
            Some(from_account_id) => {
                self.server
                    .move_quota_budget(&account, from_account_id)
                    .await
            }
            None => self.server.disk_quota_budget(&account).await,
        }
        .caused_by(trc::location!())?;
        self.quota = FileQuota::new(self.server, &account, self.resources, disk);
        Ok(self)
    }

    #[inline(always)]
    pub fn has_disk_limit(&self) -> bool {
        self.quota.disk.is_limited()
    }

    #[inline(always)]
    pub fn validate_disk_quota(&self, bytes: u64) -> Result<(), FileReject> {
        self.quota.disk.check(bytes).map_err(FileReject::DiskQuota)
    }

    #[inline(always)]
    pub fn reserve_disk_quota(&mut self, bytes: u64) {
        self.quota.disk.reserve(bytes);
    }

    #[inline(always)]
    pub(super) fn release_disk_quota(&mut self, bytes: u64) {
        self.quota.disk.release(bytes);
    }

    pub fn validate_quota(&self, is_folder: bool) -> Result<(), FileReject> {
        self.validate_quota_of(ObjectCounts {
            files: usize::from(!is_folder),
            folders: usize::from(is_folder),
        })
    }

    pub(super) fn validate_quota_of(&self, added: ObjectCounts) -> Result<(), FileReject> {
        let folders = self.accepted_folders.len();
        for (added, usage, accepted, released, reject) in [
            (
                added.folders,
                &self.quota.folders,
                folders,
                self.destroyed_counts.folders,
                FileReject::TooManyFolders,
            ),
            (
                added.files,
                &self.quota.files,
                self.created.saturating_sub(folders),
                self.destroyed_counts.files,
                FileReject::TooManyFiles,
            ),
        ] {
            let Some(before_last) = added.checked_sub(1) else {
                continue;
            };
            let pending = accepted + before_last;
            let has_room = ObjectQuotaUsage {
                used: usage.used.saturating_sub(released),
                limit: usage.limit,
            }
            .has_room(pending);
            if !has_room && !(self.options.replace_over_limit && pending < released) {
                return Err(reject);
            }
        }
        Ok(())
    }
}

impl FileQuota {
    fn new(
        server: &Server,
        account: &AccountCache,
        resources: &GroupwareResources,
        disk: DiskQuotaBudget,
    ) -> Self {
        let files_limit = server.object_quota_limit(account, StorageQuota::MaxFiles);
        let folders_limit = server.object_quota_limit(account, StorageQuota::MaxFolders);
        if files_limit.is_none() && folders_limit.is_none() {
            return Self {
                disk,
                loaded_disk: disk,
                ..Self::unlimited()
            };
        }

        let folders = resources.resources.count(true);
        let files = resources.resources.len().saturating_sub(folders);
        let usage = |limit: Option<usize>, used| {
            limit.map_or_else(ObjectQuotaUsage::unlimited, |limit| ObjectQuotaUsage {
                used,
                limit,
            })
        };
        Self {
            files: usage(files_limit, files),
            folders: usage(folders_limit, folders),
            disk,
            loaded_disk: disk,
        }
    }

    pub(super) fn restart(&mut self) {
        self.disk = self.loaded_disk;
    }

    pub(super) fn unlimited() -> Self {
        Self {
            files: ObjectQuotaUsage::unlimited(),
            folders: ObjectQuotaUsage::unlimited(),
            disk: DiskQuotaBudget::unlimited(),
            loaded_disk: DiskQuotaBudget::unlimited(),
        }
    }
}
