/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use dav_proto::schema::{Namespace, property::ReportSet};
use hyper::StatusCode;
use std::fmt::Write;
use store::write::{Archive, AssignedIds, BatchBuilder};
use types::{acl::Acl, collection::Collection};

pub mod acl;
pub(crate) mod container;
pub mod dead;
pub mod lock;
pub(crate) mod moved;
pub(crate) mod precondition;
pub mod propfind;
pub(crate) mod proppatch;
mod query;
pub(crate) mod representation;
mod resource;
pub mod search;
pub mod uri;
pub(crate) mod vanished;

pub(crate) use query::{
    CalendarQueryFilter, DavQuery, DavQueryFilter, DavQueryResource, QueryOptions, SyncType,
};
pub(crate) use resource::{ArchivedResource, CacheFit, CachedItem, EventContent, MergedOverrides};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContainerOperation {
    Copy,
    Remove,
}

impl ContainerOperation {
    pub(crate) fn from_move(is_move: bool) -> Self {
        if is_move {
            ContainerOperation::Remove
        } else {
            ContainerOperation::Copy
        }
    }

    pub(crate) fn required_acls(self) -> impl Iterator<Item = Acl> {
        let acls: &'static [Acl] = match self {
            ContainerOperation::Copy => &[Acl::ReadItems],
            ContainerOperation::Remove => &[Acl::Delete],
        };
        acls.iter().copied()
    }
}

pub(crate) fn assert_parent_limit(
    prev_count: usize,
    count: usize,
    max: usize,
) -> crate::Result<()> {
    if count <= max || count <= prev_count {
        Ok(())
    } else {
        Err(crate::DavError::Code(StatusCode::FORBIDDEN))
    }
}

pub(crate) trait ETag {
    fn etag(&self) -> String;
}

pub(crate) trait ExtractETag {
    fn etag(&self) -> Option<String>;
}

impl<T> ETag for Archive<T> {
    fn etag(&self) -> String {
        quoted_etag(self.version.hash().unwrap_or_default().into())
    }
}

impl ExtractETag for BatchBuilder {
    fn etag(&self) -> Option<String> {
        self.last_archive_hash()
            .map(|hash| quoted_etag(hash.into()))
    }
}

impl ExtractETag for AssignedIds {
    fn etag(&self) -> Option<String> {
        self.last_archive_hash()
            .map(|hash| quoted_etag(hash.into()))
    }
}

pub(crate) fn quoted_etag(hash: u64) -> String {
    let mut etag = String::with_capacity(22);
    let _ = write!(etag, "\"{hash}\"");
    etag
}

pub(crate) trait DavCollection {
    fn namespace(&self) -> Namespace;
    fn report_set(&self) -> Vec<ReportSet>;
}

impl DavCollection for Collection {
    fn namespace(&self) -> Namespace {
        match self {
            Collection::Calendar
            | Collection::CalendarEvent
            | Collection::CalendarEventNotification => Namespace::CalDav,
            Collection::AddressBook | Collection::ContactCard => Namespace::CardDav,
            _ => Namespace::Dav,
        }
    }

    fn report_set(&self) -> Vec<ReportSet> {
        match self {
            Collection::Principal => ReportSet::principal(),
            Collection::Calendar | Collection::CalendarEvent => ReportSet::calendar(),
            Collection::AddressBook | Collection::ContactCard => ReportSet::addressbook(),
            _ => ReportSet::file(),
        }
    }
}
