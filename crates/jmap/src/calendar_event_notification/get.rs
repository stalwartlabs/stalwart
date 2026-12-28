/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    blob::embedded::ImportFailure,
    calendar_event_notification::{NotificationTypeFlags, patch::JSCalendarPatch},
    changes::state::JmapCacheState,
};
use calcard::{
    icalendar::{
        ArchivedICalendar, ArchivedICalendarProperty, ICalendar, ICalendarEntry, ICalendarProperty,
    },
    jscalendar::{JSCalendar, JSCalendarProperty, import::ImportOptions},
};
use common::{
    GroupwareResourceRef, Server, auth::AccessToken, storage::dav::resource::NotificationRef,
};
use groupware::{
    cache::GroupwareCache,
    calendar::{
        ArchivedChangedBy, CalendarEventNotification, CalendarEventNotificationContent,
        EVENT_DRAFT, EVENT_HIDE_ATTENDEES, EVENT_INVITE_OTHERS, EVENT_INVITE_SELF,
        EVENT_NOTIFICATION_IS_CHANGE, EVENT_NOTIFICATION_IS_DRAFT,
        compare::ComparisonScope,
        identity::{CalendarAddresses, EventOwnership, ParticipantIdentityAddresses},
        notification::{
            CalendarNotificationViewers, NotificationViewer,
            hidden::{VersionFlags, VisibleChanges},
        },
        user::ICalendarUserData,
    },
};
use jmap_proto::{
    method::get::{GetRequest, all_ids},
    object::calendar_event_notification::{
        self, CalendarEventNotificationGetResponse, CalendarEventNotificationObject,
        CalendarEventNotificationProperty, CalendarEventNotificationType, PersonObject,
    },
    types::date::UTCDate,
};
use jmap_tools::{Key, Value};
use store::{
    ValueKey,
    ahash::AHashMap,
    write::{Archive, ArchiveBytes, serialize::rkyv_deserialize},
};
use trc::AddContext;
use types::{
    blob::BlobId,
    collection::{Collection, SyncCollection},
    field::CalendarNotificationField,
    id::Id,
};

pub trait CalendarEventNotificationGet: Sync + Send {
    fn calendar_event_notification_get(
        &self,
        request: GetRequest<calendar_event_notification::CalendarEventNotification>,
        access_token: &AccessToken,
    ) -> impl Future<Output = trc::Result<CalendarEventNotificationGetResponse>> + Send;
}

impl CalendarEventNotificationGet for Server {
    async fn calendar_event_notification_get(
        &self,
        mut request: GetRequest<calendar_event_notification::CalendarEventNotification>,
        access_token: &AccessToken,
    ) -> trc::Result<CalendarEventNotificationGetResponse> {
        let (ids, not_found_ids) = request.unwrap_ids(self.core.jmap.get_max_objects)?;
        let properties = request.unwrap_properties(&[
            CalendarEventNotificationProperty::Id,
            CalendarEventNotificationProperty::Created,
            CalendarEventNotificationProperty::ChangedBy,
            CalendarEventNotificationProperty::Comment,
            CalendarEventNotificationProperty::Type,
            CalendarEventNotificationProperty::CalendarEventId,
            CalendarEventNotificationProperty::IsDraft,
            CalendarEventNotificationProperty::Event,
            CalendarEventNotificationProperty::EventPatch,
        ]);
        let account_id = request.account_id.document_id();
        let cache = self
            .fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::CalendarEventNotification,
            )
            .await
            .caused_by(trc::location!())?;

        let viewer = self
            .notification_viewer(access_token, account_id)
            .await
            .caused_by(trc::location!())?;
        let ids = if let Some(ids) = ids {
            ids
        } else {
            all_ids(
                viewer
                    .visible_notifications(&cache)
                    .into_iter()
                    .map(Into::into),
                self.core.jmap.get_max_objects,
            )?
        };
        let mut response = CalendarEventNotificationGetResponse {
            account_id: request.account_id.into(),
            state: cache.get_state(false).into(),
            list: Vec::with_capacity(ids.len()),
            not_found: not_found_ids,
        };

        let mut projector = NotificationProjector::new(self, account_id, properties);
        for id in ids {
            let notification = match cache.item_by_id(id.document_id()).filter(|resource| {
                resource
                    .notification()
                    .is_some_and(|notification| viewer.can_view(&notification))
            }) {
                Some(resource) => projector.project(id, &resource, &viewer).await?,
                None => None,
            };
            match notification {
                Some(notification) => response.list.push(notification),
                None => response.push_not_found(id),
            }
        }

        Ok(response)
    }
}

struct NotificationProjector<'x> {
    server: &'x Server,
    account_id: u32,
    properties: Vec<CalendarEventNotificationProperty>,
    needs_archive: bool,
    needs_content: bool,
    wants_event: bool,
    wants_patch: bool,
    authors: AHashMap<u32, PersonObject>,
    identities: Option<CalendarAddresses>,
}

impl<'x> NotificationProjector<'x> {
    fn new(
        server: &'x Server,
        account_id: u32,
        properties: Vec<CalendarEventNotificationProperty>,
    ) -> Self {
        let wants_event = properties.contains(&CalendarEventNotificationProperty::Event);
        let wants_patch = properties.contains(&CalendarEventNotificationProperty::EventPatch);
        let needs_content = wants_event
            || wants_patch
            || properties.contains(&CalendarEventNotificationProperty::Comment);
        NotificationProjector {
            server,
            account_id,
            needs_archive: needs_content
                || properties.iter().any(|property| {
                    matches!(
                        property,
                        CalendarEventNotificationProperty::Type
                            | CalendarEventNotificationProperty::IsDraft
                            | CalendarEventNotificationProperty::ChangedBy
                    )
                }),
            needs_content,
            wants_event,
            wants_patch,
            properties,
            authors: AHashMap::new(),
            identities: None,
        }
    }

    async fn project(
        &mut self,
        id: Id,
        resource: &GroupwareResourceRef<'_>,
        viewer: &NotificationViewer,
    ) -> trc::Result<Option<CalendarEventNotificationObject>> {
        let server = self.server;
        let document_id = id.document_id();
        let Some(notification) = resource.notification() else {
            return Ok(None);
        };
        let version_flags = VersionFlags::from_notification(notification.flags);
        let may_hide = version_flags.hides_attendees()
            && !viewer.may_modify(&notification, EventOwnership::NotOwner);
        let wants_author = self
            .properties
            .contains(&CalendarEventNotificationProperty::ChangedBy);
        let archive = if self.needs_archive {
            let Some(archive) = server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                    self.account_id,
                    Collection::CalendarEventNotification,
                    document_id,
                ))
                .await?
            else {
                return Ok(None);
            };
            Some(archive)
        } else {
            None
        };
        let event = archive
            .as_ref()
            .map(|archive| archive.unarchive::<CalendarEventNotification>())
            .transpose()
            .caused_by(trc::location!())?;
        let content_archive = if self.needs_content || (may_hide && wants_author) {
            let Some(archive) = server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                    self.account_id,
                    Collection::CalendarEventNotification,
                    document_id,
                    CalendarNotificationField::Content,
                ))
                .await?
            else {
                return Ok(None);
            };
            Some(archive)
        } else {
            None
        };
        let content = content_archive
            .as_ref()
            .map(|archive| archive.unarchive::<CalendarEventNotificationContent>())
            .transpose()
            .caused_by(trc::location!())?;

        let is_change =
            event.is_some_and(|event| event.flags.to_native() & EVENT_NOTIFICATION_IS_CHANGE != 0);
        let wants_patch = self.wants_patch && is_change;
        let mut versions = EventVersions {
            flags: version_flags,
            ..Default::default()
        };
        let mut is_author_hidden = false;
        if let Some(content) = content {
            let needs_all = wants_patch || may_hide;
            if self.wants_event || needs_all {
                versions.previous = content.previous().map(EventVersions::load).transpose()?;
            }
            if needs_all || (self.wants_event && versions.previous.is_none()) {
                versions.current = content.current().map(EventVersions::load).transpose()?;
            }
            if may_hide {
                let itip_author = content
                    .itip_message()
                    .and(event)
                    .map(|event| &event.changed_by);
                match self
                    .restrict(&mut versions, &notification, viewer, itip_author)
                    .await?
                {
                    Some(author) => is_author_hidden = author == AuthorVisibility::Hidden,
                    None => return Ok(None),
                }
            }
        }

        let mut result = CalendarEventNotificationObject {
            id,
            ..Default::default()
        };
        for property in &self.properties {
            match property {
                CalendarEventNotificationProperty::Id
                | CalendarEventNotificationProperty::ChangedBy
                | CalendarEventNotificationProperty::Event
                | CalendarEventNotificationProperty::EventPatch => {}
                CalendarEventNotificationProperty::Created => {
                    result.created = resource.created_at().map(UTCDate::from_timestamp).into();
                }
                CalendarEventNotificationProperty::CalendarEventId => {
                    result.calendar_event_id = resource
                        .event_id()
                        .filter(|id| *id != u32::MAX)
                        .map(Id::from)
                        .into();
                }
                CalendarEventNotificationProperty::Comment => {
                    result.comment = content
                        .filter(|_| !is_author_hidden)
                        .and_then(|content| content.itip_message())
                        .and_then(MessageComment::comment)
                        .map(str::to_string)
                        .into();
                }
                CalendarEventNotificationProperty::Type => {
                    result.notification_type = event
                        .map(|event| {
                            CalendarEventNotificationType::from_flags(event.flags.to_native())
                        })
                        .into();
                }
                CalendarEventNotificationProperty::IsDraft => {
                    result.is_draft = event
                        .map(|event| event.flags & EVENT_NOTIFICATION_IS_DRAFT != 0)
                        .into();
                }
            }
        }

        if content.is_some() {
            let has_previous = versions.previous.is_some();
            let snapshot = (self.wants_event || wants_patch)
                .then(|| versions.previous_jscalendar())
                .transpose()?
                .flatten();
            let current = (wants_patch || (self.wants_event && !has_previous))
                .then(|| versions.current_jscalendar())
                .transpose()?
                .flatten();
            if self.wants_patch {
                result.event_patch = snapshot
                    .as_ref()
                    .zip(current.as_ref())
                    .filter(|_| is_change)
                    .map(|(previous, current)| previous.patch_to(current))
                    .into();
            }
            if self.wants_event {
                result.event = snapshot.or(current).into();
            }
        }
        if let Some(event) = event
            && wants_author
        {
            result.changed_by = Some(if is_author_hidden {
                PersonObject::default()
            } else {
                self.author(&event.changed_by).await
            })
            .into();
        }

        Ok(Some(result))
    }

    async fn restrict(
        &mut self,
        versions: &mut EventVersions,
        notification: &NotificationRef<'_>,
        viewer: &NotificationViewer,
        itip_author: Option<&ArchivedChangedBy>,
    ) -> trc::Result<Option<AuthorVisibility>> {
        let identities = match &self.identities {
            Some(identities) => identities,
            None => self.identities.insert(
                self.server
                    .account_identity_addresses(viewer.viewer_id())
                    .await
                    .caused_by(trc::location!())?,
            ),
        };
        if versions
            .ownership(identities)
            .is_some_and(|ownership| viewer.may_modify(notification, ownership))
        {
            return Ok(Some(AuthorVisibility::Visible));
        }
        if !versions.retain_visible(identities) {
            return Ok(None);
        }
        let author = match itip_author {
            Some(ArchivedChangedBy::PrincipalId(id)) => self
                .server
                .account_info(id.to_native())
                .await
                .map(|account| {
                    CalendarAddresses::from_emails(account.addresses().iter().map(String::as_str))
                })
                .unwrap_or_default(),
            Some(ArchivedChangedBy::CalendarAddress(email)) => {
                CalendarAddresses::from_emails([email.as_str()])
            }
            None => return Ok(Some(AuthorVisibility::Visible)),
        };
        Ok(Some(if versions.includes(&author) {
            AuthorVisibility::Visible
        } else {
            AuthorVisibility::Hidden
        }))
    }

    async fn author(&mut self, changed_by: &ArchivedChangedBy) -> PersonObject {
        let principal_id = match changed_by {
            ArchivedChangedBy::PrincipalId(id) => id.to_native(),
            ArchivedChangedBy::CalendarAddress(email) => {
                return PersonObject {
                    name: email.to_string(),
                    email: Some(email.to_string()),
                    principal_id: None,
                    calendar_address: Some(format!("mailto:{email}")),
                };
            }
        };
        if let Some(author) = self.authors.get(&principal_id) {
            return author.clone();
        }
        let mut author = PersonObject {
            principal_id: Some(principal_id.into()),
            ..Default::default()
        };
        if let Ok(account) = self.server.account_info(principal_id).await {
            author.name = account.description().unwrap_or(account.name()).to_string();
            author.email = account.addresses().first().cloned();
            author.calendar_address = author.email.as_ref().map(|email| format!("mailto:{email}"));
        }
        self.authors.insert(principal_id, author.clone());
        author
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthorVisibility {
    Visible,
    Hidden,
}

trait MessageComment {
    fn comment(&self) -> Option<&str>;
}

impl MessageComment for ArchivedICalendar {
    fn comment(&self) -> Option<&str> {
        self.components
            .iter()
            .filter(|component| component.component_type.is_scheduling_object())
            .flat_map(|component| component.entries.iter())
            .find(|entry| matches!(entry.name, ArchivedICalendarProperty::Comment))
            .and_then(|entry| entry.values.first())
            .and_then(|value| value.as_text())
    }
}

#[derive(Default)]
struct EventVersions {
    previous: Option<ICalendar>,
    current: Option<ICalendar>,
    flags: VersionFlags,
}

impl EventVersions {
    fn load(event: &ArchivedICalendar) -> trc::Result<ICalendar> {
        let mut event = rkyv_deserialize::<_, ICalendar>(event).caused_by(trc::location!())?;
        event.strip_user_data();
        Ok(event)
    }

    fn ownership(&self, identities: &CalendarAddresses) -> Option<EventOwnership> {
        self.current
            .as_ref()
            .or(self.previous.as_ref())
            .map(|event| identities.event_ownership(event))
    }

    fn retain_visible(&mut self, identities: &CalendarAddresses) -> bool {
        for (event, flags) in [
            (&mut self.previous, self.flags.previous),
            (&mut self.current, self.flags.current),
        ] {
            if let Some(event) = event
                && flags & EVENT_HIDE_ATTENDEES != 0
            {
                event.retain_visible_data(identities);
            }
        }
        match (&self.previous, &self.current) {
            (Some(_), Some(_)) if self.flags.has_changes() => true,
            (Some(previous), Some(current)) if self.flags.hides_attendees() => {
                current.has_visible_changes(previous, identities)
            }
            (Some(previous), Some(current)) => {
                !ComparisonScope::VisibleData.component_eq(current, 0, previous, 0)
            }
            _ => true,
        }
    }

    fn includes(&self, addresses: &CalendarAddresses) -> bool {
        [&self.previous, &self.current]
            .into_iter()
            .flatten()
            .flat_map(|event| event.components.iter())
            .flat_map(|component| component.entries.iter())
            .filter(|entry| {
                matches!(
                    entry.name,
                    ICalendarProperty::Organizer
                        | ICalendarProperty::Attendee
                        | ICalendarProperty::CalendarAddress
                )
            })
            .filter_map(ICalendarEntry::calendar_address)
            .any(|address| addresses.contains(address))
    }

    fn previous_jscalendar(&mut self) -> trc::Result<Option<JSCalendar<'static, Id, BlobId>>> {
        Self::jscalendar(self.previous.take(), self.flags.previous)
    }

    fn current_jscalendar(&mut self) -> trc::Result<Option<JSCalendar<'static, Id, BlobId>>> {
        Self::jscalendar(self.current.take(), self.flags.current)
    }

    fn jscalendar(
        event: Option<ICalendar>,
        flags: u16,
    ) -> trc::Result<Option<JSCalendar<'static, Id, BlobId>>> {
        let Some(event) = event else {
            return Ok(None);
        };
        let mut event = event
            .into_jscalendar_with::<Id, BlobId, _>(
                ImportOptions::new()
                    .include_ical_components(false)
                    .return_first(true),
            )
            .map_err(ImportFailure::into_event)?;
        if let Some(event) = event.0.as_object_mut() {
            for (flag, property) in [
                (EVENT_DRAFT, JSCalendarProperty::IsDraft),
                (EVENT_INVITE_SELF, JSCalendarProperty::MayInviteSelf),
                (EVENT_INVITE_OTHERS, JSCalendarProperty::MayInviteOthers),
                (EVENT_HIDE_ATTENDEES, JSCalendarProperty::HideAttendees),
            ] {
                if flags & flag != 0 {
                    event.insert(Key::Property(property), Value::Bool(true));
                }
            }
        }
        Ok(Some(event))
    }
}
