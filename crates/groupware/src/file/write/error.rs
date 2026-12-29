/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{FileNameError, NodeRef};
use trc::LimitEvent;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileReject {
    NotFound,
    NotPermitted,
    Destroyed,
    RootNotAllowed,
    MoveNotAllowed,
    InvalidName(FileNameError),
    ParentNotFound,
    ParentDestroyed,
    ParentCycle,
    TooDeep,
    CopyHasSameNames,
    HasRole,
    ReplacesSource,
    Exists(NodeRef),
    ReplacesModified(u32),
    HasChildren,
    TooManyFiles,
    TooManyFolders,
    DiskQuota(LimitEvent),
}

impl From<FileNameError> for FileReject {
    fn from(err: FileNameError) -> Self {
        FileReject::InvalidName(err)
    }
}
