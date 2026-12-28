/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Disposal,
    cache::GroupwareCache,
    calendar::{
        ArchivedCalendarEvent, ArchivedCalendarEventContent, Calendar, CalendarEvent,
        CalendarEventContent, EVENT_DRAFT, SupportedComponent,
        alarm::{
            alerts::{DefaultAlerts, DefaultAlertsView, ICalendarDefaultAlerts},
            planner::EventAlarmPlanner,
        },
        attendee_view::{AttendeeView, VisibleAttendees},
        event::{
            delete::{CancelNotice, EventDelete},
            hidden_attendees::{HiddenAttendees, KnownParticipants},
            scheduling::{GuestView, ItipDispatch},
            stage::{Announcement, EventChange, EventSizeState, EventStage, Expansion, WriteQuota},
            validate::{EventUids, SubmittedCalendar},
        },
        identity::{CalendarAddresses, ICalendarOrigin, ParticipantIdentityAddresses},
        notification::{
            NotificationAudience, NotifiedCalendars,
            change::{ChangeNotifier, DirectChange, NotifiedEvent},
        },
        participants::AttendeeCount,
        privacy::{CachedEventPrivacy, EventViewer, ICalendarPrivacy, PrivacyDenied},
        rights::{EventAcl, EventChanges, SHARED_EVENT_FLAGS},
        user::{
            ICalendarUserData, ReachableComponents, UpdatedPolicy, UserDataError, UserDataSplit,
            UserDataUpdate, UserDataView,
        },
    },
    scheduling::ItipError,
    write::{StoredItem, WriteContext},
};
use calcard::icalendar::ICalendar;
use common::{CalendarComponents, DavName, GroupwareResources, Server};
use registry::schema::enums::{Permission, StorageQuota};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder, serialize::rkyv_deserialize},
};
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
    field::CalendarEventField,
};
use utils::map::bitmap::Bitmap;

pub struct EventWriter<'x> {
    pub ctx: WriteContext<'x>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ItipMode {
    Send,
    SendToChanged,
    #[default]
    Suppress,
}

impl ItipMode {
    pub fn sends(self) -> bool {
        self != ItipMode::Suppress
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum UidChange {
    #[default]
    Refuse,
    AllowUnscheduled,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SubmittedAttendees {
    #[default]
    All,
    Visible,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulingPrecondition {
    SameOrganizerInAllComponents,
    ValidOrganizer,
    AllowedAttendeeObjectChange,
    ValidSchedulingMessage,
    MaxAttendeesPerInstance,
}

#[derive(Debug)]
pub enum EventWriteError {
    NotFound,
    Forbidden,
    InvalidObject,
    UidChanged(Option<String>),
    UidConflict {
        document_id: u32,
        href: Option<String>,
    },
    UnsupportedComponent,
    ScheduleTagMismatch,
    UserData(UserDataError),
    TooManyAttendees(usize),
    TooManyRecipients,
    Scheduling(SchedulingPrecondition, ItipError),
    Refused(WriteRefusal),
    Store(trc::Error),
}

#[derive(Debug)]
pub enum WriteRefusal {
    SchedulingDenied(&'static str),
    UnreachableRecipient(String),
    OverQuota,
}

pub struct StoredEvent {
    document_id: u32,
    calendar_id: u32,
    event: Archive<ArchiveBytes>,
    content: Archive<ArchiveBytes>,
    releases_draft: bool,
}

pub struct NewEvent {
    calendar_id: u32,
    flags: u16,
}

pub struct EventCreate {
    pub name: String,
    pub ical: ICalendar,
    pub size: Option<usize>,
    pub itip: ItipMode,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AttendeeLimit {
    #[default]
    Enforced,
    Organized,
    Ignored,
}

#[derive(Default)]
pub struct CreateOptions<'y> {
    pub replaced: Option<ReplacedEvent>,
    pub skip: &'y [String],
    pub attendee_limit: AttendeeLimit,
}

#[derive(Default)]
pub struct UpdateOptions<'y> {
    pub if_schedule_tag: Option<u32>,
    pub uid_change: UidChange,
    pub attendees: SubmittedAttendees,
    pub attendee_limit: AttendeeLimit,
    pub dispatch: ItipDispatch<'y>,
}

#[derive(Default)]
pub struct DeleteOptions<'y> {
    pub if_schedule_tag: Option<u32>,
    pub itip: ItipMode,
    pub path: Option<String>,
    pub skip: &'y [String],
}

pub struct ReplacedEvent {
    pub deletion: EventDeletion,
    pub path: Option<String>,
}

struct Replacement {
    deletion: EventDeletion,
    delete_path: Option<String>,
    freed: Option<u32>,
    schedule_tag: Option<u32>,
}

pub struct EventDeletion {
    document_id: u32,
    calendar_id: u32,
    event: Archive<ArchiveBytes>,
    content: Option<Archive<ArchiveBytes>>,
    previous: Option<ICalendar>,
}

pub enum EventWrite {
    Unchanged,
    Written(WrittenEvent),
}

pub struct WrittenEvent {
    pub document_id: u32,
    pub etag: String,
    pub change_id: Option<u64>,
    pub schedule_tag: Option<u32>,
    pub is_announced: bool,
    pub serves_submitted: bool,
}

struct MergedEvent {
    change: EventChange,
    hidden_from: Option<CalendarAddresses>,
}

pub struct SupportedComponents(Bitmap<SupportedComponent>);

pub type EventWriteResult<T> = Result<T, EventWriteError>;

impl<'x> EventWriter<'x> {
    pub fn new(ctx: WriteContext<'x>) -> Self {
        EventWriter { ctx }
    }

    pub fn sends_itip(&self, mode: ItipMode) -> bool {
        mode.sends()
            && self.ctx.server.core.groupware.itip_enabled
            && !self.ctx.account_info.addresses().is_empty()
            && self
                .ctx
                .access_token
                .has_permission(Permission::CalendarSchedulingSend)
    }

    fn assert_cached_access(&self, document_id: u32, viewer: EventViewer) -> EventWriteResult<()> {
        self.ctx
            .resources
            .item_by_id(document_id)
            .and_then(|resource| resource.event_privacy())
            .map_or(Ok(()), |privacy| privacy.check_access(viewer))
            .map_err(EventWriteError::from)
    }

    pub async fn prepare_update(
        &self,
        calendar_id: u32,
        document_id: u32,
        ical: &ICalendar,
    ) -> EventWriteResult<StoredEvent> {
        let account_id = self.ctx.account_id;
        let is_owner = self.ctx.is_owner();
        if !is_owner
            && !self.ctx.resources.has_access_to_container(
                self.ctx.access_token,
                calendar_id,
                Bitmap::from_iter([
                    Acl::ModifyItems,
                    Acl::ModifyItemsOwn,
                    Acl::ModifyPrivateProperties,
                    Acl::ModifyRSVP,
                ]),
            )
        {
            return Err(EventWriteError::Forbidden);
        }
        let viewer = EventViewer::new(is_owner);
        self.assert_cached_access(document_id, viewer)?;
        if !ical.privacy().may_be_set_by(viewer) {
            return Err(EventWriteError::Forbidden);
        }

        let (event, content) = self
            .ctx
            .server
            .archive_and_field(
                account_id,
                Collection::CalendarEvent,
                document_id,
                CalendarEventField::Content.field(),
            )
            .await
            .caused_by(trc::location!())?;
        let stored = StoredEvent {
            document_id,
            calendar_id,
            event: event.ok_or(EventWriteError::NotFound)?,
            content: content.ok_or(EventWriteError::NotFound)?,
            releases_draft: false,
        };
        viewer.assert_access(Some(stored.event()?.inner.privacy()))?;
        Ok(stored)
    }

    pub fn edit_base(&self, stored: &StoredEvent) -> trc::Result<ICalendar> {
        let content = stored.content().caused_by(trc::location!())?.inner;
        if self.ctx.is_owner() {
            rkyv_deserialize(&content.data.event)
        } else {
            content.alerts_view(self.ctx.personal_id(Collection::Calendar))
        }
        .caused_by(trc::location!())
    }

    pub async fn update(
        &self,
        stored: StoredEvent,
        ical: ICalendar,
        if_schedule_tag: Option<u32>,
        itip: ItipMode,
    ) -> EventWriteResult<EventWrite> {
        let itip = if stored.is_draft()? {
            ItipMode::Suppress
        } else {
            itip
        };
        self.update_with(
            stored,
            ical,
            UpdateOptions {
                if_schedule_tag,
                attendees: SubmittedAttendees::Visible,
                dispatch: ItipDispatch::from(itip),
                ..Default::default()
            },
        )
        .await
    }

    pub async fn update_with(
        &self,
        stored: StoredEvent,
        ical: ICalendar,
        options: UpdateOptions<'_>,
    ) -> EventWriteResult<EventWrite> {
        let UpdateOptions {
            if_schedule_tag,
            uid_change,
            attendees,
            attendee_limit,
            mut dispatch,
        } = options;
        let server = self.ctx.server;
        let account_id = self.ctx.account_id;
        let document_id = stored.document_id;
        let ctx = self.ctx;
        let personal_id = ctx.personal_id(Collection::Calendar);
        let event = stored.event()?;
        let content = stored.content()?;

        if if_schedule_tag.is_some()
            && event.inner.schedule_tag.as_ref().map(|t| t.to_native()) != if_schedule_tag
        {
            return Err(EventWriteError::ScheduleTagMismatch);
        }

        let is_unchanged = if ctx.is_owner() {
            ical == content.inner.data.event
        } else {
            content
                .inner
                .is_alerts_view(personal_id, &ical)
                .caused_by(trc::location!())?
        };
        if is_unchanged && !stored.releases_draft {
            if attendees == SubmittedAttendees::Visible
                && self.has_hidden_attendees(event.inner, &ical).await?
            {
                return Err(EventWriteError::Forbidden);
            }
            if let ItipDispatch::Counter(counter) = dispatch {
                let mut batch = BatchBuilder::new();
                batch
                    .with_account_id(account_id)
                    .with_collection(Collection::CalendarEvent)
                    .with_document(document_id);
                counter.queue(&mut batch).caused_by(trc::location!())?;
                server
                    .commit_batch(batch)
                    .await
                    .caused_by(trc::location!())?;
            }
            return Ok(EventWrite::Unchanged);
        }

        let (uid, component) = ical.validate_object()?;
        let changed_uid = if event.inner.uid.as_str() != uid {
            if uid_change == UidChange::Refuse
                || dispatch.sends_itip()
                || event.inner.schedule_tag.is_some()
                || content.inner.data.event.has_participants()
            {
                return Err(EventWriteError::UidChanged(
                    self.ctx
                        .resources
                        .format_resource_path_by_parent(document_id, stored.calendar_id),
                ));
            }
            let calendar_ids = event.inner.calendar_ids().collect::<Vec<_>>();
            let viewer = EventViewer::of(self.ctx.access_token, account_id);
            for &calendar_id in &calendar_ids {
                self.ctx
                    .resources
                    .assert_unique_event_uid(calendar_id, uid, viewer, None)?;
            }
            Some((uid.to_string(), calendar_ids))
        } else {
            None
        };
        SupportedComponents::fetch(server, self.ctx.resources, account_id, stored.calendar_id)
            .await?
            .assert_supports(component)?;

        let mut new_event = event
            .deserialize::<CalendarEvent>()
            .caused_by(trc::location!())?;
        if stored.releases_draft {
            new_event.flags &= !EVENT_DRAFT;
        }
        let mut new_content = content
            .deserialize::<CalendarEventContent>()
            .caused_by(trc::location!())?;
        let mut stage = EventStage::new(ctx, WriteQuota::Tenant);
        let default_alerts = stage
            .alarms
            .content_alerts(personal_id, &new_content, event.inner.calendar_ids())
            .await?;
        let submitted = ical.clone();
        let merged = self
            .merge_submitted(
                event.inner,
                &mut new_content,
                ical,
                (attendees == SubmittedAttendees::Visible).then_some(&submitted),
                &default_alerts,
                stage.alarms.now(),
            )
            .await?;
        let Some(MergedEvent {
            mut change,
            hidden_from,
        }) = merged
        else {
            return Ok(EventWrite::Unchanged);
        };
        if let Some(previous) = &change.previous {
            self.assert_attendee_limit(
                attendee_limit,
                &new_content.data.event,
                Some(previous),
                || Ok(previous.max_attendees_per_component()),
            )?;
        }
        if hidden_from.is_some() {
            dispatch.filter_guests();
        }
        if stored.releases_draft && change.previous.is_none() {
            change = EventChange {
                previous: Some(new_content.data.event.clone()),
                expansion: Expansion::Rebuild,
                announcement: Announcement::IfChanged,
                size: EventSizeState::Outdated,
            };
        }
        let planned = stage
            .plan_update(
                document_id,
                StoredItem {
                    item: event,
                    content: content.inner,
                },
                new_event,
                new_content,
                change,
                dispatch,
            )
            .await?;

        let mut batch = ctx.quota_limited_batch();
        let view_default_alerts = if ctx.is_owner() && !default_alerts.is_enabled() {
            None
        } else {
            Some(
                stage
                    .alarms
                    .default_alerts
                    .resolve_for_ical_view(
                        server,
                        account_id,
                        personal_id,
                        &planned.content,
                        planned.event.calendar_ids(),
                    )
                    .await
                    .caused_by(trc::location!())?,
            )
        };
        let serves_submitted = self.serves_submitted(
            &planned.content,
            &submitted,
            view_default_alerts.as_ref(),
            hidden_from.as_ref(),
        );
        let schedule_tag = planned.event.schedule_tag;
        let is_announced = planned.messages.is_some();
        let notified = stage.notify_updated(planned, &mut batch).await?;
        let etag = stage.update(notified, &mut batch).await?;
        let change_id = match server.commit_batch(batch).await {
            Ok(assigned_ids) => assigned_ids.change_id(account_id, SyncCollection::Calendar),
            Err(err) => {
                return Err(match changed_uid {
                    Some((uid, calendar_ids)) => {
                        self.current_uid_conflict(err, &calendar_ids, &uid, Some(document_id), None)
                            .await
                    }
                    None => EventWriteError::Store(err.caused_by(trc::location!())),
                });
            }
        };

        Ok(EventWrite::Written(WrittenEvent {
            document_id,
            etag,
            change_id,
            schedule_tag,
            is_announced,
            serves_submitted,
        }))
    }

    fn assert_attendee_limit(
        &self,
        limit: AttendeeLimit,
        ical: &ICalendar,
        previous: Option<&ICalendar>,
        stored: impl FnOnce() -> trc::Result<usize>,
    ) -> EventWriteResult<()> {
        if limit == AttendeeLimit::Ignored {
            return Ok(());
        }
        let max_attendees = self
            .ctx
            .server
            .core
            .groupware
            .max_ical_attendees_per_instance;
        let attendees = ical.max_attendees_per_component();
        let addresses = self.ctx.account_info.addresses();
        if attendees > max_attendees
            && (limit == AttendeeLimit::Enforced
                || ical.is_origin(addresses)
                || previous.is_some_and(|previous| previous.is_origin(addresses)))
            && attendees > stored()?
        {
            Err(EventWriteError::TooManyAttendees(max_attendees))
        } else {
            Ok(())
        }
    }

    async fn merge_submitted(
        &self,
        event: &ArchivedCalendarEvent,
        content: &mut CalendarEventContent,
        mut ical: ICalendar,
        visible: Option<&ICalendar>,
        default_alerts: &DefaultAlerts,
        now: i64,
    ) -> EventWriteResult<Option<MergedEvent>> {
        let ctx = self.ctx;
        ical.strip_default_alerts(default_alerts);
        if ctx.is_owner() {
            if default_alerts.is_enabled() {
                ical.restore_hidden_alerts(&content.data.event, default_alerts);
            }
            ical.validate_user_data_changes(&content.data.event)
                .map_err(EventWriteError::UserData)?;
            return Ok(Some(MergedEvent {
                change: EventChange {
                    previous: Some(std::mem::replace(&mut content.data.event, ical)),
                    expansion: Expansion::Rebuild,
                    announcement: Announcement::IfChanged,
                    size: EventSizeState::Outdated,
                },
                hidden_from: None,
            }));
        }

        let personal_id = ctx.personal_id(Collection::Calendar);
        let alerts_view = || {
            let mut view = content.data.event.clone();
            view.apply_user_data(content.preferences(personal_id), UserDataView::AlertsOnly);
            view
        };
        let mut sharee_view = None;
        if default_alerts.is_enabled() {
            ical.restore_hidden_alerts(sharee_view.insert(alerts_view()), default_alerts);
        }
        let changes_shared_user_data = !ical.has_same_user_data(&content.data.event);
        if changes_shared_user_data {
            ical.validate_user_data_changes(&content.data.event)
                .map_err(EventWriteError::UserData)?;
        }

        let identities = self
            .ctx
            .server
            .account_identity_addresses(self.ctx.access_token.account_id())
            .await
            .caused_by(trc::location!())?;
        let ownership = identities.event_ownership(&content.data.event);
        let acl = EventAcl::for_calendars(
            self.ctx.resources,
            self.ctx.access_token,
            event.calendar_ids(),
        );
        let mut hidden_from = None;
        if !acl.may_write(ownership) {
            let event_flags = event.flags.to_native();
            let stored = &content.data.event;
            let mut view = sharee_view.unwrap_or_else(alerts_view);
            let mut hidden = None;
            if let Some(submitted) = visible
                && AttendeeView::is_restricted(event_flags, EventViewer::Sharee, &acl)
            {
                view.hide_attendees(&identities);
                hidden = Some(HiddenAttendees::new(stored, &view));
                view.drop_unreachable_components();
                if view == *submitted {
                    return Ok(None);
                }
                ical.drop_unknown_participant_ids(&view, &identities);
            }
            if changes_shared_user_data {
                return Err(EventWriteError::Forbidden);
            }
            let view_ownership = if hidden.is_some() {
                identities.event_ownership(&view)
            } else {
                ownership
            };
            let mut changes = if hidden.is_some() {
                EventChanges::from_restricted_view(view, ical.clone(), &identities)
            } else {
                EventChanges::between_calendars(view, ical.clone(), event_flags, &identities)
            }
            .map_err(|_| EventWriteError::Forbidden)?;
            changes.classify_recurrence_sets(stored, &ical);
            changes.classify_ownership(view_ownership, &ical);
            changes
                .assert_allowed(&acl, ownership, event_flags)
                .map_err(|_| EventWriteError::Forbidden)?;
            if let Some(hidden) = hidden {
                hidden
                    .restore(&mut ical, &changes)
                    .ok_or(EventWriteError::Forbidden)?;
                hidden_from = Some(identities);
            }
        }

        let stored_preferences = content.preferences(personal_id);
        let (preferences, split) = ical
            .split_user_data(
                &content.data.event,
                UserDataUpdate {
                    account_id: personal_id,
                    view: UserDataView::AlertsOnly,
                    previous: stored_preferences,
                    current: stored_preferences,
                    updated: UpdatedPolicy::Server(now),
                },
            )
            .map_err(EventWriteError::UserData)?;
        content.set_preferences(preferences);
        let change = if split == UserDataSplit::UserDataOnly {
            EventChange {
                previous: None,
                expansion: Expansion::Keep,
                announcement: Announcement::IfChanged,
                size: EventSizeState::Outdated,
            }
        } else {
            EventChange {
                previous: Some(std::mem::replace(&mut content.data.event, ical)),
                expansion: Expansion::Rebuild,
                announcement: Announcement::IfChanged,
                size: EventSizeState::Outdated,
            }
        };
        Ok(Some(MergedEvent {
            change,
            hidden_from,
        }))
    }

    async fn has_hidden_attendees(
        &self,
        event: &ArchivedCalendarEvent,
        ical: &ICalendar,
    ) -> trc::Result<bool> {
        let ctx = self.ctx;
        if ctx.is_owner() {
            return Ok(false);
        }
        let acl = EventAcl::for_calendars(ctx.resources, ctx.access_token, event.calendar_ids());
        if !AttendeeView::is_restricted(event.flags.to_native(), EventViewer::Sharee, &acl) {
            return Ok(false);
        }
        let identities = ctx
            .server
            .account_identity_addresses(ctx.access_token.account_id())
            .await
            .caused_by(trc::location!())?;
        if acl.may_write(identities.event_ownership(ical)) {
            return Ok(false);
        }
        let mut view = ical.clone();
        view.hide_attendees(&identities);
        Ok(view != *ical)
    }

    fn serves_submitted(
        &self,
        content: &CalendarEventContent,
        submitted: &ICalendar,
        default_alerts: Option<&DefaultAlerts>,
        hidden_from: Option<&CalendarAddresses>,
    ) -> bool {
        let ctx = self.ctx;
        let is_owner = ctx.is_owner();
        if is_owner && default_alerts.is_none() {
            return content.data.event.serves(submitted);
        }
        let mut view = content.data.event.clone();
        if !is_owner {
            view.apply_user_data(
                content.preferences(ctx.personal_id(Collection::Calendar)),
                UserDataView::AlertsOnly,
            );
        }
        if let Some(default_alerts) = default_alerts {
            view.apply_default_alerts(default_alerts, DefaultAlertsView::ICalendar);
        }
        if let Some(identities) = hidden_from {
            view.hide_attendees(identities);
        }
        view.serves(submitted)
    }

    pub async fn prepare_create(
        &self,
        calendar_id: u32,
        ical: &ICalendar,
    ) -> EventWriteResult<NewEvent> {
        let is_owner = self.ctx.is_owner();
        if !is_owner
            && !self.ctx.resources.has_access_to_container(
                self.ctx.access_token,
                calendar_id,
                Acl::AddItems,
            )
            && !(EventAcl::for_calendar(self.ctx.resources, self.ctx.access_token, calendar_id)
                .may_manage_own_items()
                && self
                    .ctx
                    .server
                    .account_identity_addresses(self.ctx.access_token.account_id())
                    .await
                    .caused_by(trc::location!())?
                    .event_ownership(ical)
                    .may_write_own())
        {
            return Err(EventWriteError::Forbidden);
        }
        if !ical.privacy().may_be_set_by(EventViewer::new(is_owner)) {
            return Err(EventWriteError::Forbidden);
        }
        ical.validate_user_data()
            .map_err(EventWriteError::UserData)?;
        Ok(NewEvent {
            calendar_id,
            flags: 0,
        })
    }

    pub fn create(
        &self,
        new: NewEvent,
        input: EventCreate,
    ) -> impl Future<Output = EventWriteResult<WrittenEvent>> + Send + '_ {
        self.create_with(new, input, CreateOptions::default())
    }

    pub async fn create_with(
        &self,
        new: NewEvent,
        input: EventCreate,
        options: CreateOptions<'_>,
    ) -> EventWriteResult<WrittenEvent> {
        let server = self.ctx.server;
        let account_id = self.ctx.account_id;
        let resources = self.ctx.resources;
        let calendar_id = new.calendar_id;
        let ctx = self.ctx;
        let replaced = options
            .replaced
            .map(|replaced| Replacement::new(replaced, calendar_id, &input.name))
            .transpose()?;
        let replaced_id = replaced
            .as_ref()
            .map(|replaced| replaced.deletion.document_id);
        let freed = replaced.as_ref().and_then(|replaced| replaced.freed);

        self.assert_attendee_limit(options.attendee_limit, &input.ical, None, || {
            replaced
                .as_ref()
                .map_or(Ok(0), |replaced| replaced.deletion.stored_attendees())
        })?;

        let (uid, component) = input.ical.validate_object()?;
        resources.assert_unique_event_uid(
            calendar_id,
            uid,
            EventViewer::of(self.ctx.access_token, account_id),
            replaced_id,
        )?;
        SupportedComponents::fetch(server, resources, account_id, calendar_id)
            .await?
            .assert_supports(component)?;
        server.assert_object_quota(
            self.ctx.account_info.account(),
            StorageQuota::MaxCalendarEvents,
            usize::from(freed.is_none()),
            || resources.resources.count(false),
        )?;

        let submitted = input.ical.clone();
        let mut content = CalendarEventContent::default();
        content.data.event = input.ical;
        if !ctx.is_owner() {
            let preferences = content
                .data
                .event
                .extract_user_data(ctx.personal_id(Collection::Calendar))
                .map_err(EventWriteError::UserData)?;
            content.data.event.apply_user_data(None, UserDataView::Full);
            if !preferences.is_empty() {
                content.preferences.push(preferences);
            }
        }

        let mut stage = EventStage::new(ctx, WriteQuota::Tenant);
        let mut planned = stage
            .plan_create(
                CalendarEvent {
                    names: vec![DavName {
                        name: input.name.clone(),
                        parent_id: calendar_id,
                    }],
                    size: input.size.map_or(0, |size| size as u32),
                    flags: new.flags,
                    ..Default::default()
                },
                content,
                EventSizeState::Outdated,
                freed.map_or(0, u64::from),
                ItipDispatch::Except {
                    mode: input.itip,
                    skip: options.skip,
                    guests: GuestView::Full,
                },
            )
            .await?;

        let mut batch = ctx.quota_limited_batch();
        let slot = batch.reserve_document_id(account_id, Collection::CalendarEvent);
        let serves_submitted = self.serves_submitted(&planned.content, &submitted, None, None);
        if let Some(replaced) = &replaced
            && planned.event.schedule_tag.is_none()
        {
            planned.event.schedule_tag = replaced.schedule_tag;
        }
        let schedule_tag = planned.event.schedule_tag;
        let is_announced = planned.messages.is_some();
        let notified = stage.notify_created(planned, slot, &mut batch).await?;
        if let Some(replaced) = replaced {
            Box::pin(self.destroy_into(
                replaced.deletion,
                replaced.delete_path,
                CancelNotice::Suppress,
                Disposal::Discard,
                &mut stage.notifier,
                &mut batch,
            ))
            .await?;
        }
        let etag = stage.insert(notified, slot, &mut batch)?;
        let assigned_ids = match server.commit_batch(batch).await {
            Ok(assigned_ids) => assigned_ids,
            Err(err) => {
                let (uid, _) = submitted.validate_object()?;
                return Err(self
                    .current_uid_conflict(err, &[calendar_id], uid, replaced_id, Some(&input.name))
                    .await);
            }
        };

        Ok(WrittenEvent {
            document_id: assigned_ids.slot(slot),
            etag,
            change_id: assigned_ids.change_id(account_id, SyncCollection::Calendar),
            schedule_tag,
            is_announced,
            serves_submitted,
        })
    }

    async fn current_uid_conflict(
        &self,
        err: trc::Error,
        calendar_ids: &[u32],
        uid: &str,
        replaced: Option<u32>,
        created_name: Option<&str>,
    ) -> EventWriteError {
        if err.is_assertion_failure()
            && let Ok(current) = self
                .ctx
                .server
                .fetch_current_groupware_resources(
                    self.ctx.access_token.account_id(),
                    self.ctx.account_id,
                    SyncCollection::Calendar,
                )
                .await
            && !created_name.is_some_and(|name| {
                calendar_ids.iter().any(|&calendar_id| {
                    current
                        .child_named(calendar_id, name)
                        .is_some_and(|child_id| Some(child_id) != replaced)
                })
            })
            && let Some(conflict) = calendar_ids.iter().find_map(|&calendar_id| {
                current
                    .assert_unique_event_uid(
                        calendar_id,
                        uid,
                        EventViewer::of(self.ctx.access_token, self.ctx.account_id),
                        replaced,
                    )
                    .err()
            })
        {
            conflict
        } else {
            EventWriteError::Store(err.caused_by(trc::location!()))
        }
    }

    pub async fn prepare_delete(
        &self,
        calendar_id: u32,
        document_id: u32,
    ) -> EventWriteResult<EventDeletion> {
        let server = self.ctx.server;
        let access_token = self.ctx.access_token;
        let account_id = self.ctx.account_id;
        let resources = self.ctx.resources;
        let is_owner = access_token.is_member(account_id);
        let viewer = EventViewer::new(is_owner);
        self.assert_cached_access(document_id, viewer)?;
        let may_remove_items = is_owner
            || resources.has_access_to_container(access_token, calendar_id, Acl::RemoveItems);
        if !may_remove_items
            && !EventAcl::for_calendar(resources, access_token, calendar_id).may_manage_own_items()
        {
            return Err(EventWriteError::Forbidden);
        }

        let event_ = server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                Collection::CalendarEvent,
                document_id,
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or(EventWriteError::NotFound)?;
        let event = event_
            .unarchive::<CalendarEvent>()
            .caused_by(trc::location!())?;
        viewer.assert_access(Some(event.privacy()))?;
        if AttendeeView::is_widened_by_removal(event, viewer, resources, access_token, calendar_id)
        {
            return Err(EventWriteError::Forbidden);
        }
        let event_flags = event.flags.to_native();
        let may_notify = NotifiedCalendars {
            access_token,
            account_id,
            calendars: resources,
            calendar_ids: &[calendar_id],
        }
        .may_have_viewers(NotificationAudience::of_event(event_flags));
        let content = if !may_remove_items || may_notify {
            server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                    account_id,
                    Collection::CalendarEvent,
                    document_id,
                    CalendarEventField::Content,
                ))
                .await
                .caused_by(trc::location!())?
        } else {
            None
        };
        let previous = content
            .as_ref()
            .map(|content| {
                content
                    .unarchive::<CalendarEventContent>()
                    .and_then(|content| rkyv_deserialize::<_, ICalendar>(&content.data.event))
            })
            .transpose()
            .caused_by(trc::location!())?;
        if !may_remove_items {
            let identities = server
                .account_identity_addresses(access_token.account_id())
                .await
                .caused_by(trc::location!())?;
            if !previous
                .as_ref()
                .is_some_and(|ical| identities.event_ownership(ical).may_write_own())
            {
                return Err(EventWriteError::Forbidden);
            }
        }

        Ok(EventDeletion {
            document_id,
            calendar_id,
            event: event_,
            content,
            previous,
        })
    }

    pub fn delete(
        &self,
        deletion: EventDeletion,
        if_schedule_tag: Option<u32>,
        itip: ItipMode,
        path: Option<String>,
    ) -> impl Future<Output = EventWriteResult<()>> + Send + '_ {
        self.delete_with(
            deletion,
            DeleteOptions {
                if_schedule_tag,
                itip,
                path,
                skip: &[],
            },
        )
    }

    pub async fn delete_with(
        &self,
        deletion: EventDeletion,
        options: DeleteOptions<'_>,
    ) -> EventWriteResult<()> {
        let DeleteOptions {
            if_schedule_tag,
            itip,
            path,
            skip,
        } = options;
        if if_schedule_tag.is_some()
            && deletion
                .event()?
                .inner
                .schedule_tag
                .as_ref()
                .map(|t| t.to_native())
                != if_schedule_tag
        {
            return Err(EventWriteError::ScheduleTagMismatch);
        }
        let mut batch = BatchBuilder::new();
        self.destroy_into(
            deletion,
            path,
            if self.sends_itip(itip) {
                CancelNotice::Send {
                    addresses: self.ctx.account_info.addresses(),
                    skip,
                }
            } else {
                CancelNotice::Suppress
            },
            Disposal::Archive,
            &mut ChangeNotifier::new(self.ctx.server, self.ctx.access_token, self.ctx.account_id)
                .with_calendars(self.ctx.resources),
            &mut batch,
        )
        .await?;
        self.ctx
            .server
            .commit_batch(batch)
            .await
            .caused_by(trc::location!())?;
        Ok(())
    }

    async fn destroy_into(
        &self,
        deletion: EventDeletion,
        delete_path: Option<String>,
        cancel: CancelNotice<'_>,
        disposal: Disposal,
        notifier: &mut ChangeNotifier<'_>,
        batch: &mut BatchBuilder,
    ) -> EventWriteResult<()> {
        let server = self.ctx.server;
        let account_id = self.ctx.account_id;
        let EventDeletion {
            document_id,
            calendar_id,
            event: event_,
            content,
            previous,
        } = deletion;
        let event = event_
            .to_unarchived::<CalendarEvent>()
            .caused_by(trc::location!())?;
        if let Some(previous) = previous {
            notifier
                .notify(
                    NotifiedEvent {
                        id: document_id.into(),
                        flags: event.inner.flags.to_native(),
                        calendar_ids: &[calendar_id],
                    },
                    DirectChange::Destroyed(previous),
                    batch,
                )
                .await?;
        }
        let changed_by = self.ctx.changed_by();
        EventDelete::new(server, changed_by, account_id, document_id, event)
            .with_content(content)
            .with_cancel(cancel)
            .with_disposal(disposal)
            .remove_from(
                &[calendar_id],
                delete_path,
                &mut EventAlarmPlanner::new(server, account_id),
                batch,
            )
            .await
            .caused_by(trc::location!())?;
        Ok(())
    }
}

impl StoredEvent {
    pub fn document_id(&self) -> u32 {
        self.document_id
    }

    pub fn event(&self) -> trc::Result<Archive<&ArchivedCalendarEvent>> {
        self.event.to_unarchived::<CalendarEvent>()
    }

    pub fn content(&self) -> trc::Result<Archive<&ArchivedCalendarEventContent>> {
        self.content.to_unarchived::<CalendarEventContent>()
    }

    pub fn is_draft(&self) -> trc::Result<bool> {
        self.event()
            .map(|event| event.inner.flags.to_native() & EVENT_DRAFT != 0)
    }

    pub fn release_draft(&mut self) {
        self.releases_draft = true;
    }
}

impl NewEvent {
    pub fn with_flags_of(mut self, event: &ArchivedCalendarEvent) -> Self {
        self.flags = event.flags.to_native() & SHARED_EVENT_FLAGS;
        self
    }
}

impl Replacement {
    fn new(replaced: ReplacedEvent, calendar_id: u32, name: &str) -> EventWriteResult<Self> {
        let ReplacedEvent { deletion, path } = replaced;
        let stored = deletion.event()?;
        let names = &stored.inner.names;
        let freed = (names.len() == 1).then(|| stored.inner.size.to_native());
        let renamed = names
            .iter()
            .any(|entry| entry.parent_id == calendar_id && entry.name.as_str() != name);
        let schedule_tag = stored
            .inner
            .schedule_tag
            .as_ref()
            .map(|tag| tag.to_native() + 1);
        Ok(Replacement {
            deletion,
            delete_path: path.filter(|_| renamed),
            freed,
            schedule_tag,
        })
    }
}

impl EventDeletion {
    pub fn event(&self) -> trc::Result<Archive<&ArchivedCalendarEvent>> {
        self.event.to_unarchived::<CalendarEvent>()
    }

    pub fn previous(&self) -> Option<&ICalendar> {
        self.previous.as_ref()
    }

    pub fn set_content(&mut self, content: Archive<ArchiveBytes>) {
        self.content = Some(content);
    }

    fn stored_attendees(&self) -> trc::Result<usize> {
        match &self.content {
            Some(content) => content
                .to_unarchived::<CalendarEventContent>()
                .map(|content| {
                    content
                        .inner
                        .unfiltered()
                        .event
                        .max_attendees_per_component()
                }),
            None => Ok(0),
        }
    }
}

impl SupportedComponents {
    const EVENTS: u64 = 1 << SupportedComponent::VEvent as u64;
    const TASKS: u64 = 1 << SupportedComponent::VTodo as u64;

    pub async fn fetch(
        server: &Server,
        resources: &GroupwareResources,
        account_id: u32,
        calendar_id: u32,
    ) -> trc::Result<Self> {
        let cached = resources
            .resources
            .find(calendar_id, true)
            .and_then(|calendar| Self::from_cached(calendar.calendar_components()));
        match cached {
            Some(supported) => Ok(supported),
            None => Self::fetch_stored(server, account_id, calendar_id).await,
        }
    }

    pub(crate) fn cached(supported_components: u64) -> CalendarComponents {
        match supported_components {
            0 => CalendarComponents::Any,
            Self::EVENTS => CalendarComponents::Events,
            Self::TASKS => CalendarComponents::Tasks,
            bits if bits == Self::EVENTS | Self::TASKS => CalendarComponents::EventsAndTasks,
            _ => CalendarComponents::Other,
        }
    }

    fn from_cached(components: CalendarComponents) -> Option<Self> {
        let bits = match components {
            CalendarComponents::Any => 0,
            CalendarComponents::Events => Self::EVENTS,
            CalendarComponents::Tasks => Self::TASKS,
            CalendarComponents::EventsAndTasks => Self::EVENTS | Self::TASKS,
            CalendarComponents::Other => return None,
        };
        Some(SupportedComponents(Bitmap::from(bits)))
    }

    async fn fetch_stored(server: &Server, account_id: u32, calendar_id: u32) -> trc::Result<Self> {
        server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                Collection::Calendar,
                calendar_id,
            ))
            .await
            .caused_by(trc::location!())?
            .map(|archive| {
                archive
                    .unarchive::<Calendar>()
                    .map(|calendar| calendar.supported_components.to_native())
            })
            .transpose()
            .caused_by(trc::location!())
            .map(|supported_components| {
                SupportedComponents(Bitmap::from(supported_components.unwrap_or_default()))
            })
    }

    pub fn is_restricted(&self) -> bool {
        !self.0.is_empty()
    }

    pub fn assert_supports(&self, component: SupportedComponent) -> EventWriteResult<()> {
        if component.is_storable() && (!self.is_restricted() || self.0.contains(component)) {
            Ok(())
        } else {
            Err(EventWriteError::UnsupportedComponent)
        }
    }
}

impl SchedulingPrecondition {
    pub fn of(err: &ItipError) -> Option<Self> {
        match err {
            ItipError::MultipleOrganizer => Some(Self::SameOrganizerInAllComponents),
            ItipError::OrganizerIsLocalAddress
            | ItipError::SenderIsNotParticipant(_)
            | ItipError::OrganizerMismatch => Some(Self::ValidOrganizer),
            ItipError::CannotModifyProperty(_)
            | ItipError::CannotModifyInstance
            | ItipError::CannotModifyAddress => Some(Self::AllowedAttendeeObjectChange),
            ItipError::MissingUid
            | ItipError::MultipleUid
            | ItipError::MultipleObjectTypes
            | ItipError::MultipleObjectInstances
            | ItipError::MissingMethod
            | ItipError::InvalidComponentType
            | ItipError::OutOfSequence
            | ItipError::UnknownParticipant(_)
            | ItipError::UnsupportedMethod(_) => Some(Self::ValidSchedulingMessage),
            ItipError::TooManyRecipients => Some(Self::MaxAttendeesPerInstance),
            _ => None,
        }
    }
}

impl From<PrivacyDenied> for EventWriteError {
    fn from(denied: PrivacyDenied) -> Self {
        match denied {
            PrivacyDenied::Forbidden => EventWriteError::Forbidden,
            PrivacyDenied::NotFound => EventWriteError::NotFound,
        }
    }
}

impl From<WriteRefusal> for EventWriteError {
    fn from(refusal: WriteRefusal) -> Self {
        EventWriteError::Refused(refusal)
    }
}

impl From<trc::Error> for EventWriteError {
    fn from(err: trc::Error) -> Self {
        EventWriteError::Store(err)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/groupware/src/calendar/event/writer/tests.rs"]
mod tests;
