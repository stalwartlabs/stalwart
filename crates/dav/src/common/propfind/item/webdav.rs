/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{Answer, ItemView};
use crate::{
    common::{
        ArchivedResource,
        acl::{AclPrivileges, Privileges},
        propfind::{PropFindData, SyncTokenUrn},
    },
    principal::AccountHrefs,
};
use common::storage::dav::DISPLAY_NAME_PROPERTY;
use dav_proto::{
    responses::Constant,
    schema::{
        property::{DavValue, Privilege, Rfc1123DateTime, WebDavProperty},
        response::{Ace, AclRestrictions, Href},
    },
};
use groupware::DavResourceName;
use std::borrow::Cow;
use trc::AddContext;
use types::{acl::Acl, collection::Collection};

impl<'x> ItemView<'x> {
    pub(super) fn webdav_property(&self, property: &WebDavProperty) -> Option<Answer<'x>> {
        Some(match property {
            WebDavProperty::CreationDate => {
                Answer::Value(DavValue::Timestamp(self.archive.created()))
            }
            WebDavProperty::DisplayName => self.display_name(),
            WebDavProperty::GetContentLanguage => Answer::Unknown,
            WebDavProperty::GetContentLength => Answer::or_unknown(match self.archive {
                ArchivedResource::CalendarEvent(_, None) if self.is_private_view => None,
                archive => archive.content_length().map(u64::from),
            }),
            WebDavProperty::GetContentType => self
                .archive
                .content_type()
                .map_or(Answer::Unknown, |media_type| {
                    Answer::Text(Cow::Borrowed(media_type))
                }),
            WebDavProperty::GetETag => Answer::Value(DavValue::ETag(self.archive.etag())),
            WebDavProperty::GetLastModified => Answer::Value(DavValue::Rfc1123Date(
                Rfc1123DateTime::new(self.archive.modified()),
            )),
            WebDavProperty::ResourceType => self.resource_type(),
            WebDavProperty::SupportedLock if self.ctx.is_scheduling => Answer::EMPTY,
            WebDavProperty::SupportedLock => Answer::Constant(Constant::SUPPORTED_LOCK),
            WebDavProperty::SupportedReportSet => self
                .archive
                .supported_report_set()
                .map_or(Answer::Unknown, Answer::Constant),
            WebDavProperty::Group | WebDavProperty::InheritedAclSet => Answer::EMPTY,
            WebDavProperty::SupportedPrivilegeSet => Answer::Constant(if self.ctx.is_scheduling {
                if self.is_schedule_inbox() {
                    Constant::INBOX_SUPPORTED_PRIVILEGES
                } else {
                    Constant::OUTBOX_SUPPORTED_PRIVILEGES
                }
            } else if self.ctx.collections.container == Collection::Calendar {
                Constant::CALENDAR_SUPPORTED_PRIVILEGES
            } else {
                Constant::SUPPORTED_PRIVILEGES
            }),
            WebDavProperty::AclRestrictions => Answer::value(
                AclRestrictions::default()
                    .with_no_invert()
                    .with_grant_only(),
            ),
            WebDavProperty::PrincipalCollectionSet => Answer::value(vec![Href(
                DavResourceName::Principal.collection_path().to_string(),
            )]),
            WebDavProperty::GetCTag
            | WebDavProperty::SyncToken
            | WebDavProperty::LockDiscovery
            | WebDavProperty::CurrentUserPrincipal
            | WebDavProperty::QuotaAvailableBytes
            | WebDavProperty::QuotaUsedBytes
            | WebDavProperty::Owner
            | WebDavProperty::CurrentUserPrivilegeSet
            | WebDavProperty::Acl => return None,
        })
    }

    pub(super) async fn webdav_account_property(
        &self,
        property: &WebDavProperty,
        data: &mut PropFindData,
    ) -> crate::Result<Answer<'x>> {
        let request = self.request;
        let ctx = self.ctx;
        let account_id = self.item.account_id;

        Ok(match property {
            WebDavProperty::GetCTag if self.item.is_container => Answer::Value(DavValue::ETag(
                data.resources(request, account_id, ctx.collections.sync, 0)
                    .await
                    .caused_by(trc::location!())?
                    .highest_change_id,
            )),
            WebDavProperty::GetCTag => Answer::Unset,
            WebDavProperty::SyncToken => Answer::value(
                data.resources(request, account_id, ctx.collections.sync, 0)
                    .await
                    .caused_by(trc::location!())?
                    .sync_token(),
            ),
            WebDavProperty::LockDiscovery => data
                .locks(request, account_id, ctx.collections.container, self.item)
                .await
                .caused_by(trc::location!())?
                .map_or(Answer::EMPTY, Answer::value),
            WebDavProperty::CurrentUserPrincipal if ctx.query.expand => {
                self.expanded_principal(request.access_token.account_id(), data)
                    .await?
            }
            WebDavProperty::CurrentUserPrincipal => {
                Answer::value(vec![ctx.account_info.principal_href()])
            }
            WebDavProperty::QuotaAvailableBytes | WebDavProperty::QuotaUsedBytes
                if self.item.is_container && !request.access_token.is_member(account_id) =>
            {
                Answer::Forbidden
            }
            WebDavProperty::QuotaAvailableBytes if self.item.is_container => Answer::or_unknown(
                data.quota(request, account_id)
                    .await
                    .caused_by(trc::location!())?
                    .available,
            ),
            WebDavProperty::QuotaUsedBytes if self.item.is_container => Answer::value(
                data.quota(request, account_id)
                    .await
                    .caused_by(trc::location!())?
                    .used,
            ),
            WebDavProperty::Owner if ctx.query.expand => {
                self.expanded_principal(account_id, data).await?
            }
            WebDavProperty::Owner => Answer::value(vec![
                data.owner(request, ctx.account_info, account_id)
                    .await
                    .caused_by(trc::location!())?,
            ]),
            WebDavProperty::CurrentUserPrivilegeSet
                if !ctx.is_scheduling && request.access_token.is_member(account_id) =>
            {
                Answer::Constant(if ctx.collections.container == Collection::Calendar {
                    Constant::CALENDAR_MEMBER_PRIVILEGES
                } else {
                    Constant::MEMBER_PRIVILEGES
                })
            }
            WebDavProperty::CurrentUserPrivilegeSet => {
                let privileges = self.current_user_privileges(data).await?;
                Answer::or_unknown((!privileges.is_empty()).then_some(privileges))
            }
            WebDavProperty::Acl => match self.archive.acls() {
                Some(acls) => Answer::value(
                    request
                        .resolve_ace(
                            account_id,
                            acls,
                            ctx.query
                                .expand
                                .then_some((&ctx.query.propfind, &mut data.principals)),
                        )
                        .await?,
                ),
                None if self.archive.is_file() => Answer::value(Vec::<Ace>::new()),
                None => Answer::Unknown,
            },
            _ => Answer::Unknown,
        })
    }

    pub(super) fn display_name(&self) -> Answer<'x> {
        let name = if self.archive.is_file() {
            self.container
                .and_then(|container| container.view().dav_property(&DISPLAY_NAME_PROPERTY))
                .and_then(|value| value.text())
        } else {
            self.archive
                .display_name(self.personal_id)
                .filter(|_| !self.is_private_view)
                .map(Cow::Borrowed)
        };
        name.map_or(Answer::Unknown, Answer::Text)
    }

    pub(super) fn resource_type(&self) -> Answer<'x> {
        self.archive
            .resource_type()
            .map_or(Answer::EMPTY, Answer::Constant)
    }

    async fn expanded_principal(
        &self,
        account_id: u32,
        data: &mut PropFindData,
    ) -> crate::Result<Answer<'x>> {
        Ok(data
            .principals
            .expand(self.request, account_id, &self.ctx.query.propfind)
            .await?
            .map_or(Answer::EMPTY, |response| {
                Answer::Value(DavValue::Response(response))
            }))
    }

    async fn current_user_privileges(
        &self,
        data: &mut PropFindData,
    ) -> trc::Result<Vec<Privilege>> {
        let access_token = self.request.access_token;
        let ctx = self.ctx;
        let account_id = self.item.account_id;

        Ok(if ctx.is_scheduling {
            Privilege::scheduling(self.is_schedule_inbox(), access_token.is_member(account_id))
        } else if self.archive.is_file() {
            let mut acl = match data
                .accounts
                .get(&account_id)
                .and_then(|account| account.file_access.as_ref())
            {
                Some(access) => access.acl(self.item.document_id),
                None => data
                    .resources(self.request, account_id, ctx.collections.sync, 0)
                    .await
                    .caused_by(trc::location!())?
                    .file_acl(access_token, self.item.document_id),
            };
            if !self.item.is_container {
                acl.remove(Acl::Share);
            }
            acl.privileges()
        } else if let Some(acls) = self.archive.acls() {
            access_token.current_privilege_set(
                account_id,
                acls,
                ctx.collections.container == Collection::Calendar,
            )
        } else if let Some(parent_id) = self.item.parent_id {
            data.resources(self.request, account_id, ctx.collections.sync, 0)
                .await
                .caused_by(trc::location!())?
                .container_acl(access_token, parent_id)
                .privileges()
        } else {
            Vec::new()
        })
    }

    fn is_schedule_inbox(&self) -> bool {
        matches!(
            self.archive,
            ArchivedResource::CalendarEventNotification(..)
                | ArchivedResource::CalendarEventNotificationCollection(true)
        )
    }
}
