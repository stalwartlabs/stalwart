/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    EVENT_METADATA_FLAGS, EventSet,
    destroy::LoadedEvent,
    instance::{EventUpdate, InstancePlan},
    patch::{EventPatch, EventWrite},
    personal::EventSplit,
    view::{BaseValues, EditedView, EventView},
};
use crate::{
    api::{
        metadata::{MetadataAccess, MetadataTarget},
        set::SetFailure,
    },
    blob::embedded::{EmbeddedExport, EventSize},
    calendar_event::{
        EventInstances,
        error::{EventRejection, WriteFailure},
        hidden::{OwnAdditions, VisibleOverrides},
        server_set::{EmbeddedBlobId, ImportedValues, ServerSetValues, TrackedValues},
        uid::{DuplicateCreate, UidRelease},
        validate::{InstanceMetadata, ParticipantsLimit, SupportedDates},
    },
};
use calcard::{
    icalendar::{ICalendar, object::ObjectKind},
    jscalendar::{JSCalendarDateTime, JSCalendarProperty, JSCalendarValue},
};
use common::storage::{dav::CachedUid, metadata::ContainerCleanup};
use groupware::{
    calendar::{
        ArchivedCalendarEvent, ArchivedCalendarEventContent, CalendarEvent, CalendarEventContent,
        EVENT_HIDE_ATTENDEES, EventPreferences,
        alarm::alerts::{DefaultAlerts, DefaultAlertsView, ICalendarDefaultAlerts},
        attendee_view::AttendeeView,
        event::{
            scheduling::GuestView,
            stage::{Announcement, EventChange, EventSizeState, Expansion},
            writer::ItipMode,
        },
        identity::{EventOwnership, ICalendarOrigin, StoredOwnerRoles},
        index::ICalendarObjectUid,
        privacy::ICalendarPrivacy,
        rights::{EventAcl, EventChanges},
        sequence::{ICalendarSequence, SCHEDULING_EVENT_FLAGS},
        user::{ICalendarUserData, UserDataView},
    },
    scheduling::itip::{ICalendarItip, OrganizedGuests},
    write::{StoredItem, WriteContext},
};
use jmap_proto::{error::set::SetError, method::set::SetResponse, object::calendar_event};
use jmap_tools::{JsonPointer, JsonPointerItem, Key, Value};
use std::mem;
use store::write::{Archive, now};
use trc::AddContext;
use types::{acl::Acl, blob::BlobId, collection::Collection, id::Id};

pub(super) struct EventEdit<'s> {
    document_id: u32,
    stored: Archive<&'s ArchivedCalendarEvent>,
    stored_content: Archive<&'s ArchivedCalendarEventContent>,
    event: CalendarEvent,
    pub(super) content: CalendarEventContent,
    pub(super) previous_preferences: Option<EventPreferences>,
    pub(super) was_origin: bool,
    ownership: EventOwnership,
    is_restricted: bool,
}

struct ClientEdit {
    previous: ICalendar,
    changes: EventChanges,
    hidden: Option<OwnAdditions>,
    ignored_guests: Option<EventSize>,
    base: Option<BaseValues>,
    default_alerts: DefaultAlerts,
    uid_releases: Vec<UidRelease>,
    updated_recurrence_ids: Option<Vec<i64>>,
}

struct SettledChange {
    previous: Option<ICalendar>,
    is_stored_event: bool,
    is_organizer_assigned: bool,
    is_origin: bool,
    updated: Option<i64>,
    dropped_overrides: Vec<i64>,
}

#[derive(Default)]
struct UpdatedValues {
    base: ServerSetValues,
    instances: Vec<(Id, ServerSetValues)>,
}

impl EventEdit<'_> {
    fn is_moved(&self) -> bool {
        let stored = self.stored.inner;
        self.event.added_calendar_ids(stored).next().is_some()
            || self.event.removed_calendar_ids(stored).next().is_some()
    }

    fn stored_flags(&self) -> u16 {
        self.stored.inner.flags.to_native()
    }

    fn changed_flags(&self) -> u16 {
        self.stored_flags() ^ self.event.flags
    }

    pub(super) fn changes_metadata(&self) -> bool {
        self.changed_flags() & EVENT_METADATA_FLAGS != 0 || self.is_moved()
    }
}

impl EventSet<'_> {
    pub(super) async fn update(
        &mut self,
        update: &mut EventUpdate<'_>,
        response: &mut SetResponse<calendar_event::CalendarEvent>,
    ) -> trc::Result<Option<DuplicateCreate>> {
        match self.update_event(update, response).await {
            Ok(Some(values)) => {
                update.succeed(response);
                if let Some(id) = update.base_id() {
                    response.add_server_set_properties(id, values.base);
                }
                for (id, values) in values.instances {
                    response.add_server_set_properties(id, values);
                }
            }
            Ok(None) => {}
            Err(WriteFailure::Duplicate(duplicate)) => return Ok(Some(duplicate)),
            Err(WriteFailure::Failed(SetFailure::Rejected(err))) => update.fail(response, err),
            Err(WriteFailure::Failed(SetFailure::Internal(err))) => return Err(err),
        }
        Ok(None)
    }

    async fn update_event(
        &mut self,
        update: &mut EventUpdate<'_>,
        response: &mut SetResponse<calendar_event::CalendarEvent>,
    ) -> Result<Option<UpdatedValues>, WriteFailure> {
        let WriteContext {
            server,
            access_token,
            resources,
            account_info,
            ..
        } = self.ctx;
        let document_id = update.document_id;
        let LoadedEvent {
            event: archive,
            content: checked_content,
        } = self.load_event(document_id).await?;
        let stored = archive
            .to_unarchived::<CalendarEvent>()
            .caused_by(trc::location!())?;
        let stored_event = stored.inner;
        self.assert_privacy(stored_event)?;
        if update.base_id().is_some() && self.privacy_conflicts.contains(document_id) {
            return Err(EventRejection::PrivacyConflict.into());
        }

        let patches = update.take_metadata();
        let metadata_access = if patches.is_some() && self.can_add.is_some() {
            MetadataAccess::from_container_acls(
                stored
                    .inner
                    .calendar_ids()
                    .map(|calendar_id| resources.container_acl(access_token, calendar_id)),
            )
        } else {
            MetadataAccess::FULL
        };
        if !metadata_access.may_read {
            return Err(SetError::not_found().into());
        }
        let patches = match patches {
            Some(patches) if update.is_empty_base_update() => {
                self.metadata
                    .write_metadata_only::<CalendarEvent, _>(
                        server,
                        patches,
                        metadata_access,
                        &stored,
                        document_id,
                        &mut self.batch,
                    )
                    .await??;
                return Ok(Some(UpdatedValues::default()));
            }
            patches => patches,
        };

        let content_archive = match checked_content {
            Some(content) => content,
            None => self
                .stored_content(document_id)
                .await?
                .ok_or_else(SetError::not_found)?,
        };
        let stored_content = content_archive
            .to_unarchived::<CalendarEventContent>()
            .caused_by(trc::location!())?;
        let content = stored_content
            .deserialize::<CalendarEventContent>()
            .caused_by(trc::location!())?;
        if update.has_instances() {
            match update.plan_instances(content.unfiltered(), response) {
                InstancePlan::Instances | InstancePlan::BaseEvent => {}
                InstancePlan::DestroyEvent(id) => {
                    self.will_destroy.push(id);
                    return Ok(None);
                }
                InstancePlan::DestroyOccurrences => {
                    let cleanup = ContainerCleanup::empty(Collection::CalendarEvent);
                    let loaded = LoadedEvent {
                        event: archive,
                        content: Some(content_archive),
                    };
                    self.destroy_event(document_id, Some(loaded), &cleanup)
                        .await?;
                    return Ok(Some(UpdatedValues::default()));
                }
                InstancePlan::Nothing => return Ok(None),
            }
        }

        let ownership = self.identities.event_ownership(&content.unfiltered().event);
        let mut edit = EventEdit {
            document_id,
            event: stored
                .deserialize::<CalendarEvent>()
                .caused_by(trc::location!())?,
            previous_preferences: if self.ctx.is_owner() {
                None
            } else {
                content.preferences(self.personal_id).cloned()
            },
            was_origin: content
                .unfiltered()
                .event
                .is_origin(account_info.addresses()),
            ownership,
            is_restricted: self.can_add.is_some()
                && !EventAcl::for_calendars(resources, access_token, stored.inner.calendar_ids())
                    .may_write(ownership),
            stored,
            stored_content,
            content,
        };
        let Some(mut client) = self.apply_client_edit(&mut edit, update, response).await? else {
            return Ok(None);
        };
        let mut change = self.settle_change(&mut edit, &mut client)?;
        self.assert_rights(&edit, &client.changes)?;
        edit.event.size = self.assert_size(
            &edit.content.unfiltered().event,
            client.ignored_guests.map_or(0, |guests| guests.bytes),
        )? as u32;
        self.assert_supported_by(
            &edit.content.unfiltered().event,
            edit.event.added_calendar_ids(stored_event),
        )
        .await?;
        let expansion = if change.is_stored_event && !edit.is_moved() {
            Expansion::Keep
        } else {
            Expansion::Rebuild
        };
        let announcement = if client.ignored_guests.is_some() {
            Announcement::Always
        } else {
            Announcement::IfChanged
        };
        let hides_participants = client.hidden.is_some();
        let dispatch = self.itip_dispatch(
            edit.event.flags,
            if hides_participants && client.changes.only_adds_participants() {
                ItipMode::SendToChanged
            } else {
                ItipMode::Send
            },
            if hides_participants {
                GuestView::Filtered
            } else {
                GuestView::Full
            },
        );
        let planned = self
            .stage
            .plan_update(
                document_id,
                StoredItem {
                    item: edit.stored,
                    content: edit.stored_content.inner,
                },
                edit.event,
                edit.content,
                EventChange {
                    previous: change.previous.take(),
                    expansion,
                    announcement,
                    size: EventSizeState::Current,
                },
                dispatch,
            )
            .await
            .map_err(|err| self.write_failure(err, hides_participants))?;
        let values =
            self.updated_values(document_id, &planned.content, update, &mut client, &change);
        let access = MetadataAccess {
            may_write_shared: metadata_access.may_write_shared
                && (patches.is_none() || self.may_write_metadata(&planned.event, stored_event)),
            ..metadata_access
        };
        let metadata = self
            .metadata
            .prepare(
                server,
                patches,
                access,
                MetadataTarget::Update { document_id },
            )
            .await??;

        let mut notified = self.stage.notify_updated(planned, &mut self.batch).await?;
        self.metadata.write_into(
            metadata,
            document_id,
            &mut notified.planned_mut().event,
            &mut self.batch,
        )?;
        for release in &client.uid_releases {
            release.write(&mut self.batch, self.ctx.account_id, &stored_event.uid);
        }
        self.stage.update(notified, &mut self.batch).await?;
        if let Some(recurrence_ids) = client.updated_recurrence_ids {
            self.uids
                .record_update(document_id, &stored_event.uid, recurrence_ids);
        }
        Ok(Some(values))
    }

    async fn apply_client_edit<'y>(
        &mut self,
        edit: &mut EventEdit<'_>,
        update: &mut EventUpdate<'y>,
        response: &mut SetResponse<calendar_event::CalendarEvent>,
    ) -> Result<Option<ClientEdit>, WriteFailure> {
        let WriteContext {
            server,
            access_token,
            account_id,
            resources,
            ..
        } = self.ctx;
        let document_id = edit.document_id;
        let stored_alerts = self
            .stage
            .alarms
            .content_alerts(self.personal_id, &edit.content, edit.event.calendar_ids())
            .await?;
        let mut visible = if self.ctx.is_owner() {
            edit.content.unfiltered().event.clone()
        } else {
            edit.content
                .unfiltered()
                .user_data_view(edit.previous_preferences.as_ref(), UserDataView::Full)
        };
        let previous = mem::take(&mut edit.content.unfiltered_mut().event);
        visible.apply_default_alerts(&stored_alerts, DefaultAlertsView::Merge);
        visible.detach_iana_timezones();

        let is_new_blob = |blob_id: &BlobId| !blob_id.is_embedded_in(account_id, document_id);
        let hides_participants =
            edit.is_restricted && edit.stored_flags() & EVENT_HIDE_ATTENDEES != 0;
        update.track_instance_values(&previous, is_new_blob);
        let mut view = EventView::new(
            visible,
            update,
            edit.was_origin,
            hides_participants.then_some(self.identities),
            is_new_blob,
        )?;
        if update.has_instances() {
            let metadata = InstanceMetadata {
                is_origin: edit.was_origin,
                flags: edit.event.flags,
                calendar_ids: &edit.event.names,
                use_default_alerts: edit
                    .content
                    .preferences(self.personal_id)
                    .is_some_and(|preferences| preferences.use_default_alerts()),
            };
            if !update.apply_instances(&mut view.group, &metadata, response) {
                return Ok(None);
            }
        }
        let changes_default_alerts = (EventPatch {
            cache: resources,
            personal_id: self.personal_id,
            write: EventWrite::Update,
            id: update.base_id(),
            is_origin: Some(edit.was_origin),
        })
        .apply(
            update.take_base_patch(),
            &mut edit.event,
            &mut edit.content,
            &mut view.group,
        )?;

        self.assert_calendars(edit)?;

        let EditedView {
            group,
            mut changes,
            hidden,
            with_ignored_guests,
            base,
        } = view.finish(
            edit.stored_flags(),
            edit.event.flags,
            self.identities,
            |changes| self.assert_rights(edit, changes),
        )?;
        if changes_default_alerts {
            changes.insert_per_user();
        }
        let exported = match with_ignored_guests {
            Some(with_ignored_guests) => server
                .export_checked_icalendar(access_token, group, with_ignored_guests)
                .await?
                .map(|(event, ignored_guests)| (event, Some(ignored_guests))),
            None => server
                .export_icalendar(access_token, group)
                .await?
                .map(|event| (event, None)),
        };
        let (event, ignored_guests) = match exported {
            Ok(exported) => exported,
            Err(_) if hidden.is_some() => return Err(EventRejection::Unconvertible.into()),
            Err(err) => return Err(err.into()),
        };
        edit.content.unfiltered_mut().event = event;
        let event = &edit.content.unfiltered().event;
        let previous_recurrence_ids = previous.instance_recurrence_ids();
        let recurrence_ids = event.instance_recurrence_ids();
        let changes_occurrences = recurrence_ids != previous_recurrence_ids;
        let takes_occurrence = changes_occurrences
            && (recurrence_ids.is_empty()
                || recurrence_ids
                    .iter()
                    .any(|recurrence_id| !previous_recurrence_ids.contains(recurrence_id)));
        let uid_releases = if takes_occurrence || edit.is_moved() {
            self.uids
                .extend(resources, previous.object_uid().map(CachedUid::cached_uid));
            self.assert_unique_uid(event, &edit.event.names, Some(document_id))
                .await?
        } else {
            if event.privacy() != previous.privacy() {
                self.uids
                    .extend(resources, previous.object_uid().map(CachedUid::cached_uid));
                self.check_replaced_events(event).await?;
            }
            Vec::new()
        };
        changes.classify_recurrence_sets(&previous, &edit.content.unfiltered().event);
        if edit.is_restricted && !changes.is_per_user_only() {
            changes.classify_ownership(edit.ownership, &edit.content.unfiltered().event);
        }
        if !edit
            .content
            .unfiltered()
            .event
            .privacy()
            .may_be_set_by(self.viewer())
        {
            return Err(EventRejection::PrivacyNotAllowed.into());
        }
        let default_alerts = self
            .stage
            .alarms
            .content_alerts(self.personal_id, &edit.content, edit.event.calendar_ids())
            .await?;
        let event = &mut edit.content.unfiltered_mut().event;
        for defaults in [&stored_alerts, &default_alerts] {
            event.strip_default_alerts(defaults);
        }
        event
            .validate_user_data_changes(&previous)
            .map_err(EventRejection::from)?;

        Ok(Some(ClientEdit {
            previous,
            changes,
            hidden,
            ignored_guests,
            base,
            default_alerts,
            uid_releases,
            updated_recurrence_ids: changes_occurrences.then_some(recurrence_ids),
        }))
    }

    fn assert_calendars(&self, edit: &EventEdit<'_>) -> Result<(), EventRejection> {
        let max = self.ctx.server.core.groupware.max_calendars_per_event;
        let stored = edit.stored.inner;
        if edit.event.names.len() > max && edit.event.names.len() > stored.names.len() {
            return Err(EventRejection::TooManyCalendars { max });
        }
        let may_manage =
            |calendar_id| edit.ownership.may_write_own() && self.may_manage_own_items(calendar_id);
        for calendar_id in edit.event.added_calendar_ids(stored) {
            if !self.ctx.resources.has_container_id(&calendar_id) {
                return Err(EventRejection::UnknownCalendar(calendar_id));
            }
            if !self.may_add_any(calendar_id) && !may_manage(calendar_id) {
                return Err(EventRejection::CalendarForbidden(calendar_id));
            }
        }
        if let Some(can_remove) = &self.can_remove
            && let Some(calendar_id) = edit
                .event
                .removed_calendar_ids(stored)
                .find(|calendar_id| !can_remove.contains(*calendar_id) && !may_manage(*calendar_id))
        {
            return Err(EventRejection::RemoveNotAllowed(calendar_id));
        }
        Ok(())
    }

    fn settle_change(
        &self,
        edit: &mut EventEdit<'_>,
        client: &mut ClientEdit,
    ) -> Result<SettledChange, EventRejection> {
        let addresses = self.ctx.account_info.addresses();
        let adds_hidden_guest = client.ignored_guests.is_some();
        let is_personal = client.changes.is_per_user_only();
        let is_converted = !is_personal
            && client
                .previous
                .convert_owner_roles(self.ctx.server.core.groupware.max_ical_instances);
        let EventSplit {
            previous,
            is_stored_event,
            updated,
            dropped_overrides,
        } = self.split_personal(
            edit,
            mem::take(&mut client.previous),
            is_personal,
            adds_hidden_guest,
        )?;
        let changes_metadata = edit.changes_metadata();
        let changes_scheduling_flags = edit.changed_flags() & SCHEDULING_EVENT_FLAGS != 0;
        let event = &mut edit.content.unfiltered_mut().event;
        let mut change = SettledChange {
            previous,
            is_stored_event: is_stored_event && !is_converted,
            is_organizer_assigned: false,
            is_origin: false,
            updated,
            dropped_overrides,
        };
        if let Some(previous) = &change.previous {
            let guests = if client.hidden.is_some() {
                OrganizedGuests::Filtered {
                    adds_hidden: adds_hidden_guest,
                }
            } else {
                OrganizedGuests::All
            };
            change.is_organizer_assigned = event.assign_organizer(addresses, guests);
            let has_scheduling_changes = event.has_scheduling_changes(previous);
            if self.ctx.is_owner()
                && !changes_metadata
                && !change.is_organizer_assigned
                && !has_scheduling_changes
                && event.has_same_sequences(previous)
            {
                change.previous = None;
            } else {
                if event.is_origin(addresses) {
                    if has_scheduling_changes || changes_scheduling_flags || adds_hidden_guest {
                        event.increment_sequence(previous);
                    }
                    event.set_dtstamp(now() as i64);
                }
                event.assert_participants_limit(
                    self.ctx
                        .server
                        .core
                        .groupware
                        .max_ical_attendees_per_instance,
                    Some(previous),
                    client
                        .ignored_guests
                        .map_or(0, |guests| guests.participants),
                )?;
                event.assert_supported_dates(Some(previous))?;
                match (event.object_uid(), previous.object_uid()) {
                    (uid, previous_uid) if uid == previous_uid => {}
                    (None, Some(_)) => return Err(EventRejection::UidRemoved),
                    _ => return Err(EventRejection::UidChanged),
                }
            }
        }
        change.is_origin = event.is_origin(addresses);
        if change.previous.is_none()
            && self.ctx.is_owner()
            && !client.changes.is_empty()
            && let Some(schedule_tag) = &mut edit.event.schedule_tag
        {
            *schedule_tag += 1;
        }
        if change.previous.is_none()
            && change.is_origin
            && self.ctx.is_owner()
            && !client.changes.is_empty()
        {
            let updated = now() as i64;
            edit.content.preferences_mut(self.personal_id).updated = updated;
            change.updated = Some(updated);
        }
        Ok(change)
    }

    fn assert_rights(
        &self,
        edit: &EventEdit<'_>,
        changes: &EventChanges,
    ) -> Result<(), EventRejection> {
        let WriteContext {
            access_token,
            resources,
            ..
        } = self.ctx;
        let stored = edit.stored.inner;
        if edit.is_restricted {
            let mut unchanged = edit.event.unchanged_calendar_ids(stored).peekable();
            let acl = if unchanged.peek().is_none() {
                EventAcl::for_calendars(
                    resources,
                    access_token,
                    edit.event.added_calendar_ids(stored),
                )
            } else {
                EventAcl::for_calendars(resources, access_token, unchanged)
            };
            changes
                .assert_allowed(&acl, edit.ownership, edit.stored_flags())
                .map_err(EventRejection::Rights)?;
        }
        if edit.is_moved()
            && AttendeeView::is_widened_by_refiling(
                edit.stored_flags(),
                self.viewer(),
                resources,
                access_token,
                stored.calendar_ids(),
                edit.event.calendar_ids(),
            )
        {
            return Err(EventRejection::RevealsParticipants);
        }
        Ok(())
    }

    fn updated_values(
        &self,
        document_id: u32,
        content: &CalendarEventContent,
        update: &mut EventUpdate<'_>,
        client: &mut ClientEdit,
        change: &SettledChange,
    ) -> UpdatedValues {
        let account_id = self.ctx.account_id;
        let data = content.unfiltered();
        let visible_to = client.hidden.is_some().then_some(self.identities);
        let hidden = client.hidden.unwrap_or_default();

        let mut values = UpdatedValues::default();
        if let Some(base) = client.base.take() {
            values.base = base
                .dates
                .with_component(data.event.main_object(ObjectKind::Scheduling))
                .with_origin(change.is_origin)
                .server_set(&base.client, Some(&base.before));
            let imported = ImportedValues {
                participants: change.is_organizer_assigned || hidden.base,
                blob_properties: &base.blob_properties,
                every_blob_property: false,
                visible_to,
            };
            if imported.is_requested() {
                values.base.extend(
                    imported
                        .values(&data.event, account_id, document_id)
                        .filter(|(property, _)| {
                            !hidden.overrides
                                || *property != JSCalendarProperty::RecurrenceOverrides
                        }),
                );
            }
            if let Some(identities) = visible_to.filter(|_| hidden.overrides) {
                let mut visible =
                    data.user_data_view(content.preferences(self.personal_id), UserDataView::Full);
                visible.apply_default_alerts(&client.default_alerts, DefaultAlertsView::Replace);
                values.base.push((
                    JSCalendarProperty::RecurrenceOverrides,
                    visible.into_visible_overrides(identities, account_id, document_id),
                ));
            }
            values
                .base
                .extend(change.dropped_overrides.iter().map(|recurrence_id| {
                    (
                        JSCalendarProperty::Pointer(JsonPointer::new(vec![
                            JsonPointerItem::Key(Key::Property(
                                JSCalendarProperty::RecurrenceOverrides,
                            )),
                            JsonPointerItem::Key(Key::Property(JSCalendarProperty::DateTime(
                                JSCalendarDateTime::new(*recurrence_id, true),
                            ))),
                        ])),
                        Value::Null,
                    )
                }));
            values.base.extend(change.updated.map(|updated| {
                (
                    JSCalendarProperty::Updated,
                    Value::Element(JSCalendarValue::DateTime(JSCalendarDateTime::new(
                        updated, false,
                    ))),
                )
            }));
        }

        for instance in update.instances_mut() {
            let Some(tracked) = instance.take_server_set() else {
                continue;
            };
            let mut instance_values = TrackedValues::default()
                .with_component(data.event.instance_component(tracked.recurrence_id))
                .server_set(&tracked.client, Some(&tracked.before));
            let imported = ImportedValues {
                participants: hidden.overrides,
                blob_properties: &tracked.blob_properties,
                every_blob_property: false,
                visible_to,
            };
            if imported.is_requested() {
                instance_values.extend(imported.instance_values(
                    data,
                    instance.recurrence_key,
                    account_id,
                    document_id,
                ));
            }
            values.instances.push((instance.id, instance_values));
        }
        values
    }

    fn may_write_metadata(&self, event: &CalendarEvent, stored: &ArchivedCalendarEvent) -> bool {
        self.can_add.is_none()
            || event.added_calendar_ids(stored).all(|calendar_id| {
                self.ctx
                    .resources
                    .container_acl(self.ctx.access_token, calendar_id)
                    .contains(Acl::ModifyMetadata)
            })
    }
}
