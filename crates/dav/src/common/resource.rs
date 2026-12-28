/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{
    GroupwareResourceMetadata, GroupwareResourceRef, storage::dav::FILE_DEFAULT_MEDIA_TYPE,
};
use dav_proto::responses::Constant;
use groupware::{
    SizeWriter,
    calendar::{
        ArchivedCalendar, ArchivedCalendarEvent, ArchivedCalendarEventContent,
        ArchivedCalendarEventNotification, ArchivedCalendarEventNotificationContent, Calendar,
        CalendarEvent, CalendarEventContent, CalendarEventData, CalendarEventNotification,
        CalendarEventNotificationContent,
        privacy::{CachedEventPrivacy, EventPrivacy},
    },
    contact::{
        AddressBook, ArchivedAddressBook, ArchivedContactCard, ArchivedContactCardContent,
        ContactCard, ContactCardContent,
    },
    file::{ArchivedFileNode, FileNode},
};
use rkyv::vec::ArchivedVec;
use store::write::{Archive, ArchiveBytes};
use types::{acl::ArchivedAclGrant, collection::Collection};

pub(crate) enum ArchivedResource<'x> {
    Calendar(Archive<&'x ArchivedCalendar>),
    CalendarEvent(Archive<&'x ArchivedCalendarEvent>, Option<EventContent<'x>>),
    CalendarEventNotification(
        Archive<&'x ArchivedCalendarEventNotification>,
        Option<&'x ArchivedCalendarEventNotificationContent>,
    ),
    CalendarEventNotificationCollection(bool),
    AddressBook(Archive<&'x ArchivedAddressBook>),
    ContactCard(
        Archive<&'x ArchivedContactCard>,
        Option<&'x ArchivedContactCardContent>,
    ),
    FileNode(Archive<&'x ArchivedFileNode>),
    Cached(CachedItem<'x>),
}

#[derive(Clone, Copy)]
pub(crate) struct CachedItem<'x> {
    etag: u32,
    created: i64,
    modified: i64,
    kind: CachedKind<'x>,
}

#[derive(Clone, Copy)]
enum CachedKind<'x> {
    CalendarEvent {
        privacy: EventPrivacy,
    },
    ContactCard,
    File {
        size: Option<u32>,
        media_type: Option<&'x str>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CacheFit {
    Exact,
    InexactMediaType,
    Inexact,
}

impl<'x> CachedItem<'x> {
    pub fn new(collection: Collection, resource: GroupwareResourceRef<'x>) -> Option<Self> {
        let kind = match collection {
            Collection::CalendarEvent => CachedKind::CalendarEvent {
                privacy: resource.event_privacy()?,
            },
            Collection::ContactCard => CachedKind::ContactCard,
            Collection::FileNode => CachedKind::File {
                size: resource.size(),
                media_type: if resource.file_flags()?.has_exact_media_type() {
                    resource.media_type()
                } else {
                    None
                },
            },
            _ => return None,
        };
        Some(CachedItem {
            etag: resource.etag(),
            created: resource.created_at()?,
            modified: resource.modified_at()?,
            kind,
        })
    }

    pub fn event_privacy(&self) -> Option<EventPrivacy> {
        match self.kind {
            CachedKind::CalendarEvent { privacy } => Some(privacy),
            CachedKind::ContactCard | CachedKind::File { .. } => None,
        }
    }

    fn content_length(&self) -> Option<u32> {
        match self.kind {
            CachedKind::File { size, .. } => size,
            CachedKind::CalendarEvent { .. } | CachedKind::ContactCard => None,
        }
    }

    fn content_type(&self) -> Option<&'x str> {
        match self.kind {
            CachedKind::CalendarEvent { .. } => Some("text/calendar"),
            CachedKind::ContactCard => Some("text/vcard"),
            CachedKind::File { media_type, .. } => media_type,
        }
    }

    pub fn fit(resource: &GroupwareResourceRef<'_>) -> CacheFit {
        match resource.resource.data {
            GroupwareResourceMetadata::CalendarEvent {
                modified_at: i32::MIN | i32::MAX,
                ..
            }
            | GroupwareResourceMetadata::ContactCard {
                modified_at: i32::MIN | i32::MAX,
                ..
            }
            | GroupwareResourceMetadata::File {
                created_delta: i32::MIN | i32::MAX,
                ..
            } => CacheFit::Inexact,
            GroupwareResourceMetadata::File { flags, .. } => {
                if resource.created_at().is_none() {
                    CacheFit::Inexact
                } else if flags.has_exact_media_type() {
                    CacheFit::Exact
                } else {
                    CacheFit::InexactMediaType
                }
            }
            _ => CacheFit::Exact,
        }
    }
}

pub(crate) enum EventContent<'x> {
    Stored(&'x ArchivedCalendarEventContent),
    View {
        stored: &'x ArchivedCalendarEventContent,
        view: CalendarEventData,
        merged_overrides: MergedOverrides,
    },
}

#[derive(Debug, Default)]
pub(crate) struct MergedOverrides {
    base_id: Option<u32>,
    ids: Vec<u32>,
}

impl MergedOverrides {
    pub fn push(&mut self, component_id: u32) {
        self.ids.push(component_id);
    }

    pub fn set_base(&mut self, base_id: Option<u32>) {
        self.base_id = base_id;
        self.ids.sort_unstable();
    }

    pub fn base_of(&self, component_id: u32) -> Option<u32> {
        self.base_id
            .filter(|_| self.ids.binary_search(&component_id).is_ok())
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty() || self.base_id.is_none()
    }
}

impl<'x> EventContent<'x> {
    pub fn stored(&self) -> &'x ArchivedCalendarEventContent {
        match self {
            EventContent::Stored(stored) | EventContent::View { stored, .. } => stored,
        }
    }

    pub fn view(&self) -> Option<&CalendarEventData> {
        match self {
            EventContent::Stored(_) => None,
            EventContent::View { view, .. } => Some(view),
        }
    }

    pub fn merged_overrides(&self) -> Option<&MergedOverrides> {
        match self {
            EventContent::Stored(_) => None,
            EventContent::View {
                merged_overrides, ..
            } => Some(merged_overrides),
        }
    }

    pub fn write_ical(&self, out: &mut String) {
        let _ = match self {
            EventContent::Stored(stored) => stored.unfiltered().event.write_to(out),
            EventContent::View { view, .. } => view.event.write_to(out),
        };
    }
}

impl<'x> ArchivedResource<'x> {
    pub fn from_archive(
        archive: &'x Archive<ArchiveBytes>,
        content: Option<&'x Archive<ArchiveBytes>>,
        collection: Collection,
    ) -> trc::Result<Self> {
        match collection {
            Collection::Calendar => archive
                .to_unarchived::<Calendar>()
                .map(ArchivedResource::Calendar),
            Collection::CalendarEvent => {
                let content = content
                    .map(|content| content.unarchive::<CalendarEventContent>())
                    .transpose()?
                    .map(EventContent::Stored);
                archive
                    .to_unarchived::<CalendarEvent>()
                    .map(|meta| ArchivedResource::CalendarEvent(meta, content))
            }
            Collection::CalendarEventNotification => {
                let content = content
                    .map(|content| content.unarchive::<CalendarEventNotificationContent>())
                    .transpose()?;
                archive
                    .to_unarchived::<CalendarEventNotification>()
                    .map(|meta| ArchivedResource::CalendarEventNotification(meta, content))
            }
            Collection::AddressBook => archive
                .to_unarchived::<AddressBook>()
                .map(ArchivedResource::AddressBook),
            Collection::FileNode => archive
                .to_unarchived::<FileNode>()
                .map(ArchivedResource::FileNode),
            Collection::ContactCard => {
                let content = content
                    .map(|content| content.unarchive::<ContactCardContent>())
                    .transpose()?;
                archive
                    .to_unarchived::<ContactCard>()
                    .map(|meta| ArchivedResource::ContactCard(meta, content))
            }
            _ => Err(trc::StoreEvent::UnexpectedError
                .into_err()
                .collection(collection)
                .details("Collection has no WebDAV resources")
                .caused_by(trc::location!())),
        }
    }

    pub fn etag(&self) -> u64 {
        let hash = match self {
            ArchivedResource::CalendarEvent(archive, _) => archive.inner.etag.to_native(),
            ArchivedResource::ContactCard(archive, _) => archive.inner.etag.to_native(),
            ArchivedResource::CalendarEventNotification(archive, _) => {
                archive.inner.etag.to_native()
            }
            ArchivedResource::Calendar(archive) => archive.version.hash().unwrap_or_default(),
            ArchivedResource::AddressBook(archive) => archive.version.hash().unwrap_or_default(),
            ArchivedResource::FileNode(archive) => archive.inner.etag.to_native(),
            ArchivedResource::CalendarEventNotificationCollection(_) => 0,
            ArchivedResource::Cached(item) => item.etag,
        };

        hash.into()
    }

    pub fn acls(&self) -> Option<&ArchivedVec<ArchivedAclGrant>> {
        match self {
            Self::Calendar(archive) => Some(&archive.inner.acls),
            Self::AddressBook(archive) => Some(&archive.inner.acls),
            Self::FileNode(archive) if archive.inner.is_directory() => Some(&archive.inner.acls),
            _ => None,
        }
    }

    pub fn created(&self) -> i64 {
        match self {
            ArchivedResource::Calendar(archive) => archive.inner.created.to_native(),
            ArchivedResource::CalendarEvent(archive, _) => archive.inner.created.to_native(),
            ArchivedResource::AddressBook(archive) => archive.inner.created.to_native(),
            ArchivedResource::ContactCard(archive, _) => archive.inner.created.to_native(),
            ArchivedResource::FileNode(archive) => archive.inner.created.to_native(),
            ArchivedResource::CalendarEventNotification(archive, _) => {
                archive.inner.created.to_native()
            }
            ArchivedResource::CalendarEventNotificationCollection(_) => 1634515200,
            ArchivedResource::Cached(item) => item.created,
        }
    }

    pub fn modified(&self) -> i64 {
        match self {
            ArchivedResource::Calendar(archive) => archive.inner.modified.to_native(),
            ArchivedResource::CalendarEvent(archive, _) => archive.inner.modified.to_native(),
            ArchivedResource::AddressBook(archive) => archive.inner.modified.to_native(),
            ArchivedResource::ContactCard(archive, _) => archive.inner.modified.to_native(),
            ArchivedResource::FileNode(archive) => archive.inner.modified.to_native(),
            ArchivedResource::CalendarEventNotification(archive, _) => {
                archive.inner.modified.to_native()
            }
            ArchivedResource::CalendarEventNotificationCollection(_) => 1634515200,
            ArchivedResource::Cached(item) => item.modified,
        }
    }

    pub fn is_file(&self) -> bool {
        matches!(
            self,
            ArchivedResource::FileNode(_)
                | ArchivedResource::Cached(CachedItem {
                    kind: CachedKind::File { .. },
                    ..
                })
        )
    }

    pub fn content_length(&self) -> Option<u32> {
        match self {
            ArchivedResource::FileNode(archive) => archive.inner.file().map(|f| f.size.to_native()),
            ArchivedResource::CalendarEvent(archive, content) => content
                .as_ref()
                .and_then(EventContent::view)
                .map(|view| SizeWriter::ical(&view.event) as u32)
                .or_else(|| archive.inner.size.to_native().into()),
            ArchivedResource::CalendarEventNotification(archive, _) => {
                archive.inner.size.to_native().into()
            }
            ArchivedResource::ContactCard(archive, _) => archive.inner.size.to_native().into(),
            ArchivedResource::Cached(item) => item.content_length(),
            ArchivedResource::AddressBook(_)
            | ArchivedResource::Calendar(_)
            | ArchivedResource::CalendarEventNotificationCollection(_) => None,
        }
    }

    pub fn content_type(&self) -> Option<&str> {
        match self {
            ArchivedResource::FileNode(archive) => archive
                .inner
                .file()
                .map(|f| f.media_type.as_deref().unwrap_or(FILE_DEFAULT_MEDIA_TYPE)),
            ArchivedResource::CalendarEvent(..)
            | ArchivedResource::CalendarEventNotification(..) => "text/calendar".into(),
            ArchivedResource::ContactCard(..) => "text/vcard".into(),
            ArchivedResource::Cached(item) => item.content_type(),
            ArchivedResource::AddressBook(_)
            | ArchivedResource::Calendar(_)
            | ArchivedResource::CalendarEventNotificationCollection(_) => None,
        }
    }

    pub fn display_name(&self, account_id: u32) -> Option<&str> {
        match self {
            ArchivedResource::Calendar(archive) => archive
                .inner
                .preferences(account_id)
                .map(|preferences| preferences.name.as_str()),
            ArchivedResource::CalendarEvent(archive, _) => archive.inner.display_name.as_deref(),
            ArchivedResource::AddressBook(archive) => archive
                .inner
                .preferences(account_id)
                .map(|preferences| preferences.name.as_str()),
            ArchivedResource::ContactCard(archive, _) => archive.inner.display_name.as_deref(),
            ArchivedResource::FileNode(_)
            | ArchivedResource::CalendarEventNotification(..)
            | ArchivedResource::CalendarEventNotificationCollection(_)
            | ArchivedResource::Cached(_) => None,
        }
    }

    pub fn supported_report_set(&self) -> Option<Constant> {
        Some(match self {
            ArchivedResource::Calendar(_) => Constant::CALENDAR_REPORTS,
            ArchivedResource::AddressBook(_) => Constant::ADDRESS_BOOK_REPORTS,
            ArchivedResource::FileNode(archive) if archive.inner.is_directory() => {
                Constant::FOLDER_REPORTS
            }
            ArchivedResource::CalendarEventNotificationCollection(_) => {
                Constant::SCHEDULING_REPORTS
            }
            _ => return None,
        })
    }

    pub fn resource_type(&self) -> Option<Constant> {
        Some(match self {
            ArchivedResource::Calendar(_) => Constant::CALENDAR_TYPE,
            ArchivedResource::AddressBook(_) => Constant::ADDRESS_BOOK_TYPE,
            ArchivedResource::FileNode(archive) if archive.inner.is_directory() => {
                Constant::FOLDER_TYPE
            }
            ArchivedResource::CalendarEventNotificationCollection(true) => Constant::INBOX_TYPE,
            ArchivedResource::CalendarEventNotificationCollection(false) => Constant::OUTBOX_TYPE,
            _ => return None,
        })
    }
}
