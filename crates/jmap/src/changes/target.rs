/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::metadata::MetadataType,
    changes::page::{ChangeKind, PartialProperties},
};
use common::{Server, auth::AccessToken};
use email::cache::{MessageCacheFetch, email::MessageCacheAccess, mailbox::MailboxCacheAccess};
use groupware::{
    cache::GroupwareCache,
    calendar::{EVENT_SECRET, notification::CalendarNotificationViewers},
};
use jmap_proto::request::method::MethodObject;
use store::{query::log::Change, roaring::RoaringBitmap};
use trc::AddContext;
use types::{acl::Acl, collection::SyncCollection};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoggedObject {
    Email,
    Mailbox,
    Thread,
    Identity,
    EmailSubmission,
    AddressBook,
    ContactCard,
    FileNode,
    Calendar,
    CalendarEvent,
    CalendarEventNotification,
    ShareNotification,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ObjectLog {
    pub object: LoggedObject,
    pub collection: SyncCollection,
    pub is_container: bool,
    pub metadata: Option<MetadataType>,
    hidden: HiddenChanges,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HiddenChanges {
    Drop,
    ReportAsDestroyed,
}

impl LoggedObject {
    pub fn from_method_object(object: MethodObject) -> Option<Self> {
        Some(match object {
            MethodObject::Email => LoggedObject::Email,
            MethodObject::Mailbox => LoggedObject::Mailbox,
            MethodObject::Thread => LoggedObject::Thread,
            MethodObject::Identity => LoggedObject::Identity,
            MethodObject::EmailSubmission => LoggedObject::EmailSubmission,
            MethodObject::AddressBook => LoggedObject::AddressBook,
            MethodObject::ContactCard => LoggedObject::ContactCard,
            MethodObject::FileNode => LoggedObject::FileNode,
            MethodObject::Calendar => LoggedObject::Calendar,
            MethodObject::CalendarEvent => LoggedObject::CalendarEvent,
            MethodObject::CalendarEventNotification => LoggedObject::CalendarEventNotification,
            MethodObject::ShareNotification => LoggedObject::ShareNotification,
            MethodObject::Core
            | MethodObject::Blob
            | MethodObject::PushSubscription
            | MethodObject::SearchSnippet
            | MethodObject::VacationResponse
            | MethodObject::SieveScript
            | MethodObject::Principal
            | MethodObject::Quota
            | MethodObject::ParticipantIdentity
            | MethodObject::Mdn
            | MethodObject::Registry(_) => return None,
        })
    }

    pub(crate) fn log(self) -> ObjectLog {
        use HiddenChanges::{Drop, ReportAsDestroyed};

        let (collection, is_container, metadata, hidden) = match self {
            LoggedObject::Email => (
                SyncCollection::Email,
                false,
                Some(MetadataType::Email),
                Drop,
            ),
            LoggedObject::Mailbox => (
                SyncCollection::Email,
                true,
                Some(MetadataType::Mailbox),
                ReportAsDestroyed,
            ),
            LoggedObject::Thread => (SyncCollection::Thread, true, None, Drop),
            LoggedObject::Identity => (SyncCollection::Identity, false, None, Drop),
            LoggedObject::EmailSubmission => (SyncCollection::EmailSubmission, false, None, Drop),
            LoggedObject::AddressBook => (
                SyncCollection::AddressBook,
                true,
                Some(MetadataType::AddressBook),
                ReportAsDestroyed,
            ),
            LoggedObject::ContactCard => (
                SyncCollection::AddressBook,
                false,
                Some(MetadataType::ContactCard),
                ReportAsDestroyed,
            ),
            LoggedObject::FileNode => (
                SyncCollection::FileNode,
                false,
                Some(MetadataType::FileNode),
                ReportAsDestroyed,
            ),
            LoggedObject::Calendar => (
                SyncCollection::Calendar,
                true,
                Some(MetadataType::Calendar),
                ReportAsDestroyed,
            ),
            LoggedObject::CalendarEvent => (
                SyncCollection::Calendar,
                false,
                Some(MetadataType::CalendarEvent),
                ReportAsDestroyed,
            ),
            LoggedObject::CalendarEventNotification => (
                SyncCollection::CalendarEventNotification,
                false,
                None,
                ReportAsDestroyed,
            ),
            LoggedObject::ShareNotification => {
                (SyncCollection::ShareNotification, false, None, Drop)
            }
        };

        ObjectLog {
            object: self,
            collection,
            is_container,
            metadata,
            hidden,
        }
    }
}

impl ObjectLog {
    pub fn partial_properties(&self) -> PartialProperties {
        match self.object {
            LoggedObject::Mailbox => PartialProperties::Counts,
            _ => PartialProperties::Unknown,
        }
    }

    pub fn visible_change(
        &self,
        change: Change,
        visible_ids: Option<&RoaringBitmap>,
    ) -> Option<Change> {
        let Some(visible_ids) = visible_ids else {
            return Some(change);
        };
        let id = change.id_of_kind(self.is_container)?;

        if visible_ids.contains(id as u32) {
            Some(change)
        } else {
            self.hidden.rewrite(change, id)
        }
    }

    pub async fn visible_ids(
        &self,
        server: &Server,
        access_token: &AccessToken,
        account_id: u32,
        min_change_id: u64,
    ) -> trc::Result<Option<RoaringBitmap>> {
        if self.object != LoggedObject::CalendarEventNotification
            && access_token.is_member(account_id)
        {
            return Ok(None);
        }
        let resources = || {
            server.fetch_groupware_resources_at(
                access_token.account_id(),
                account_id,
                self.collection,
                min_change_id,
            )
        };

        Ok(Some(match self.object {
            LoggedObject::Email => server
                .get_messages_at(account_id, min_change_id)
                .await?
                .shared_messages(access_token, Acl::ReadItems),
            LoggedObject::Mailbox => server
                .get_messages_at(account_id, min_change_id)
                .await?
                .shared_mailboxes(access_token, Acl::Read),
            LoggedObject::Thread => {
                let cache = server.get_messages_at(account_id, min_change_id).await?;
                let shared = cache.shared_messages(access_token, Acl::ReadItems);
                cache
                    .emails
                    .iter()
                    .filter(|item| shared.contains(item.document_id()))
                    .map(|item| item.thread_id())
                    .collect()
            }
            LoggedObject::AddressBook | LoggedObject::Calendar => resources()
                .await?
                .shared_containers(access_token, [Acl::Read, Acl::ReadItems], true),
            LoggedObject::ContactCard => {
                resources()
                    .await?
                    .shared_items(access_token, [Acl::ReadItems], true)
            }
            LoggedObject::CalendarEvent => {
                let cache = resources().await?;
                let mut shared_ids = cache.shared_items(access_token, [Acl::ReadItems], true);
                shared_ids -= cache.event_ids_with_flags(EVENT_SECRET);
                shared_ids
            }
            LoggedObject::CalendarEventNotification => {
                let cache = resources().await.caused_by(trc::location!())?;
                server
                    .notification_viewer(access_token, account_id)
                    .await
                    .caused_by(trc::location!())?
                    .visible_notifications(&cache)
            }
            LoggedObject::FileNode => resources().await?.file_access(access_token).discoverable,
            LoggedObject::Identity
            | LoggedObject::EmailSubmission
            | LoggedObject::ShareNotification => RoaringBitmap::new(),
        }))
    }
}

impl HiddenChanges {
    fn rewrite(self, change: Change, id: u64) -> Option<Change> {
        match self {
            HiddenChanges::Drop => None,
            HiddenChanges::ReportAsDestroyed => match change {
                Change::DeleteItem(_) | Change::DeleteContainer(_) => Some(change),
                Change::UpdateItem(_) => Some(Change::DeleteItem(id)),
                Change::UpdateContainer(_) => Some(Change::DeleteContainer(id)),
                Change::InsertItem(_)
                | Change::InsertContainer(_)
                | Change::UpdateContainerPartial(..)
                | Change::UpdateItemMetadata(_) => None,
            },
        }
    }
}
