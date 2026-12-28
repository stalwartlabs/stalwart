/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError,
    common::{
        quoted_etag,
        uri::{OwnedUri, UriResource},
    },
    request::DavRequest,
};
use common::{
    DavResourcePath, GroupwareResources,
    auth::AccessToken,
    storage::dav::{DavFileNameError, FILE_KIND_SYMLINK, MAX_FILE_NODE_DEPTH, dav_file_name},
};
use dav_proto::schema::property::{DavProperty, WebDavProperty};
use groupware::file::{
    ArchivedFileNode,
    write::{FileReject, FileTree, FileTreeOptions},
};
use hyper::StatusCode;
use registry::{schema::enums::StorageQuota, types::EnumImpl};
use types::acl::Acl;

pub mod copy_move;
pub mod delete;
pub mod get;
pub mod mkcol;
pub mod proppatch;
mod transfer;
pub mod update;

pub(crate) static FILE_CONTAINER_PROPS: [DavProperty; 19] = [
    DavProperty::WebDav(WebDavProperty::CreationDate),
    DavProperty::WebDav(WebDavProperty::DisplayName),
    DavProperty::WebDav(WebDavProperty::GetETag),
    DavProperty::WebDav(WebDavProperty::GetLastModified),
    DavProperty::WebDav(WebDavProperty::ResourceType),
    DavProperty::WebDav(WebDavProperty::LockDiscovery),
    DavProperty::WebDav(WebDavProperty::SupportedLock),
    DavProperty::WebDav(WebDavProperty::CurrentUserPrincipal),
    DavProperty::WebDav(WebDavProperty::SyncToken),
    DavProperty::WebDav(WebDavProperty::Owner),
    DavProperty::WebDav(WebDavProperty::SupportedPrivilegeSet),
    DavProperty::WebDav(WebDavProperty::CurrentUserPrivilegeSet),
    DavProperty::WebDav(WebDavProperty::Acl),
    DavProperty::WebDav(WebDavProperty::AclRestrictions),
    DavProperty::WebDav(WebDavProperty::InheritedAclSet),
    DavProperty::WebDav(WebDavProperty::PrincipalCollectionSet),
    DavProperty::WebDav(WebDavProperty::SupportedReportSet),
    DavProperty::WebDav(WebDavProperty::QuotaAvailableBytes),
    DavProperty::WebDav(WebDavProperty::QuotaUsedBytes),
];

pub(crate) static FILE_ITEM_PROPS: [DavProperty; 19] = [
    DavProperty::WebDav(WebDavProperty::CreationDate),
    DavProperty::WebDav(WebDavProperty::DisplayName),
    DavProperty::WebDav(WebDavProperty::GetETag),
    DavProperty::WebDav(WebDavProperty::GetLastModified),
    DavProperty::WebDav(WebDavProperty::ResourceType),
    DavProperty::WebDav(WebDavProperty::LockDiscovery),
    DavProperty::WebDav(WebDavProperty::SupportedLock),
    DavProperty::WebDav(WebDavProperty::CurrentUserPrincipal),
    DavProperty::WebDav(WebDavProperty::SyncToken),
    DavProperty::WebDav(WebDavProperty::Owner),
    DavProperty::WebDav(WebDavProperty::SupportedPrivilegeSet),
    DavProperty::WebDav(WebDavProperty::CurrentUserPrivilegeSet),
    DavProperty::WebDav(WebDavProperty::Acl),
    DavProperty::WebDav(WebDavProperty::AclRestrictions),
    DavProperty::WebDav(WebDavProperty::InheritedAclSet),
    DavProperty::WebDav(WebDavProperty::PrincipalCollectionSet),
    DavProperty::WebDav(WebDavProperty::GetContentLanguage),
    DavProperty::WebDav(WebDavProperty::GetContentLength),
    DavProperty::WebDav(WebDavProperty::GetContentType),
];

pub(crate) trait FromDavResource {
    fn from_dav_resource(item: DavResourcePath<'_>) -> Self;
}

pub(crate) struct FileItemId {
    pub document_id: u32,
    pub is_container: bool,
}

pub(crate) trait DavFileResource {
    fn map_resource<T: FromDavResource>(
        &self,
        resource: &OwnedUri<'_>,
    ) -> crate::Result<UriResource<u32, T>>;

    fn map_directory_parent(&self, resource: &str) -> crate::Result<Option<DavResourcePath<'_>>>;

    fn hide_undiscoverable(
        &self,
        tree: &FileTree<'_>,
        path: &str,
        hidden_target: StatusCode,
        hidden_parent: StatusCode,
    ) -> crate::Result<()>;

    fn hide_undiscoverable_for(
        &self,
        access_token: &AccessToken,
        path: &str,
        hidden_target: StatusCode,
        hidden_parent: StatusCode,
    ) -> crate::Result<()>;

    fn hide_unless(
        &self,
        path: &str,
        hidden_target: StatusCode,
        hidden_parent: StatusCode,
        is_discoverable: impl Fn(u32) -> bool,
    ) -> crate::Result<()>;

    fn stored_parent_id(
        &self,
        access_token: &AccessToken,
        is_member: bool,
        parent_id: Option<u32>,
        acl: Acl,
    ) -> crate::Result<u32>;

    fn subtree_height(&self, root: DavResourcePath<'_>, depth: usize) -> usize;
}

pub(crate) trait FileETag {
    fn file_etag(&self) -> String;
}

pub(crate) trait FileResourcePath {
    fn is_symlink(&self) -> bool;
}

impl DavFileResource for GroupwareResources {
    fn map_resource<T: FromDavResource>(
        &self,
        resource: &OwnedUri<'_>,
    ) -> crate::Result<UriResource<u32, T>> {
        resource
            .resource
            .and_then(|r| self.by_path(r))
            .filter(|r| !r.is_symlink())
            .map(|r| UriResource {
                collection: resource.collection,
                account_id: resource.account_id,
                resource: T::from_dav_resource(r),
            })
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))
    }

    fn map_directory_parent(&self, resource: &str) -> crate::Result<Option<DavResourcePath<'_>>> {
        self.map_parent(resource)
            .map(|(parent, _)| parent)
            .filter(|parent| parent.as_ref().is_none_or(DavResourcePath::is_container))
            .ok_or(DavError::Code(StatusCode::CONFLICT))
    }

    fn hide_undiscoverable(
        &self,
        tree: &FileTree<'_>,
        path: &str,
        hidden_target: StatusCode,
        hidden_parent: StatusCode,
    ) -> crate::Result<()> {
        if tree.is_owner() {
            return Ok(());
        }
        self.hide_unless(path, hidden_target, hidden_parent, |document_id| {
            tree.is_visible(document_id)
        })
    }

    fn hide_undiscoverable_for(
        &self,
        access_token: &AccessToken,
        path: &str,
        hidden_target: StatusCode,
        hidden_parent: StatusCode,
    ) -> crate::Result<()> {
        self.hide_unless(path, hidden_target, hidden_parent, |document_id| {
            self.file_discoverable(access_token, document_id)
        })
    }

    fn hide_unless(
        &self,
        path: &str,
        hidden_target: StatusCode,
        hidden_parent: StatusCode,
        is_discoverable: impl Fn(u32) -> bool,
    ) -> crate::Result<()> {
        let mut current = Some(path);
        let mut status = hidden_target;
        while let Some(path) = current {
            if let Some(resource) = self.by_path(path) {
                return if is_discoverable(resource.document_id()) {
                    Ok(())
                } else {
                    Err(DavError::Code(status))
                };
            }
            status = hidden_parent;
            current = path.rsplit_once('/').map(|(parent, _)| parent);
        }
        Ok(())
    }

    fn stored_parent_id(
        &self,
        access_token: &AccessToken,
        is_member: bool,
        parent_id: Option<u32>,
        acl: Acl,
    ) -> crate::Result<u32> {
        match parent_id {
            Some(parent_id)
                if is_member || self.file_acl(access_token, parent_id).contains(acl) =>
            {
                Ok(parent_id + 1)
            }
            None if is_member => Ok(0),
            _ => Err(DavError::Code(StatusCode::FORBIDDEN)),
        }
    }

    fn subtree_height(&self, root: DavResourcePath<'_>, depth: usize) -> usize {
        if depth == 0 {
            return 0;
        }
        let base = root.path().split('/').count();
        self.subtree_of(root.document_id(), root.path())
            .map(|resource| resource.path().split('/').count().saturating_sub(base))
            .max()
            .unwrap_or_default()
            .min(depth)
    }
}

impl DavRequest<'_> {
    pub(super) fn new_file_name(&self, path: &str) -> crate::Result<String> {
        let name = file_name_from_uri(self.headers.uri)?;
        if path.split('/').count() > MAX_FILE_NODE_DEPTH {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }
        Ok(name)
    }

    pub(crate) async fn file_tree<'x>(
        &'x self,
        account_id: u32,
        resources: &'x GroupwareResources,
    ) -> trc::Result<FileTree<'x>> {
        Ok(FileTree::new(
            self.server,
            self.access_token,
            account_id,
            self.changed_by(account_id).await?,
            resources,
            FileTreeOptions {
                remove_children: true,
                replace_over_limit: true,
                ..Default::default()
            },
        ))
    }
}

impl From<FileReject> for DavError {
    fn from(reject: FileReject) -> Self {
        let over_quota = |object: StorageQuota| {
            DavError::Internal(
                trc::LimitEvent::Quota
                    .into_err()
                    .ctx(trc::Key::ObjectType, object.as_str()),
            )
        };
        DavError::Code(match reject {
            FileReject::DiskQuota(event) => return DavError::Internal(event.into_err()),
            FileReject::TooManyFiles => return over_quota(StorageQuota::MaxFiles),
            FileReject::TooManyFolders => return over_quota(StorageQuota::MaxFolders),
            FileReject::NotFound => StatusCode::NOT_FOUND,
            FileReject::NotPermitted
            | FileReject::MoveNotAllowed
            | FileReject::RootNotAllowed
            | FileReject::HasRole
            | FileReject::TooDeep
            | FileReject::CopyHasSameNames => StatusCode::FORBIDDEN,
            FileReject::InvalidName(_) => StatusCode::BAD_REQUEST,
            FileReject::Destroyed
            | FileReject::ParentNotFound
            | FileReject::ParentDestroyed
            | FileReject::ParentCycle
            | FileReject::ReplacesSource
            | FileReject::Exists(_)
            | FileReject::ReplacesModified(_)
            | FileReject::HasChildren => StatusCode::CONFLICT,
        })
    }
}

impl FileResourcePath for DavResourcePath<'_> {
    fn is_symlink(&self) -> bool {
        self.resource.file_kind() == Some(FILE_KIND_SYMLINK)
    }
}

impl FileETag for ArchivedFileNode {
    fn file_etag(&self) -> String {
        quoted_etag(self.etag.to_native().into())
    }
}

pub(crate) fn file_name_from_uri(uri: &str) -> crate::Result<String> {
    let segment = uri
        .trim_end_matches('/')
        .rsplit_once('/')
        .map_or(uri, |(_, segment)| segment);
    dav_file_name(segment).map_err(|err| {
        DavError::Code(match err {
            DavFileNameError::TooLong => StatusCode::URI_TOO_LONG,
            DavFileNameError::Empty
            | DavFileNameError::InvalidCharacter
            | DavFileNameError::ReservedName => StatusCode::BAD_REQUEST,
        })
    })
}

impl FromDavResource for u32 {
    fn from_dav_resource(item: DavResourcePath) -> Self {
        item.document_id()
    }
}

impl FromDavResource for FileItemId {
    fn from_dav_resource(item: DavResourcePath) -> Self {
        FileItemId {
            document_id: item.document_id(),
            is_container: item.is_container(),
        }
    }
}
