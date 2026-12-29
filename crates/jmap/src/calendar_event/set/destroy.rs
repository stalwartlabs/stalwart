/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{EventFailure, EventSet};
use crate::{
    api::set::RecordOutcome,
    calendar_event::{
        error::{EventRejection, WriteFailure},
        uid::{DestroyedIds, UidRelease},
    },
};
use calcard::{icalendar::ICalendar, jscalendar::JSCalendarProperty};
use common::{DavName, storage::metadata::ContainerCleanup};
use groupware::{
    calendar::{
        ArchivedCalendarEvent, CalendarEvent, CalendarEventContent, EVENT_HIDE_ATTENDEES,
        event::{
            delete::{CancelNotice, EventDelete},
            writer::WriteRefusal,
        },
        index::ICalendarObjectUid,
        notification::change::{DirectChange, NotifiedEvent},
        privacy::{CachedEventPrivacy, ICalendarPrivacy},
        rights::EventAcl,
    },
    scheduling::{itip::ICalendarItip, send_status::ItipSendStatus},
    write::WriteContext,
};
use jmap_proto::{error::set::SetError, method::set::SetResponse, object::calendar_event};
use std::mem;
use store::{
    ahash::AHashMap,
    write::{Archive, ArchiveBytes, serialize::rkyv_deserialize},
};
use trc::AddContext;
use types::{
    collection::{Collection, VanishedCollection},
    id::Id,
};

pub(super) struct LoadedEvent {
    pub(super) event: Archive<ArchiveBytes>,
    pub(super) content: Option<Archive<ArchiveBytes>>,
}

#[derive(Default)]
pub(in crate::calendar_event) struct DestroyChecks(AHashMap<u32, DestroyCheck>);

enum DestroyCheck {
    Missing,
    Allowed(Option<LoadedEvent>),
    Refused {
        refusal: SetError<JSCalendarProperty<Id>>,
        loaded: Option<LoadedEvent>,
    },
}

struct DestroyPlan {
    document_id: u32,
    flags: u16,
    calendar_ids: Vec<u32>,
    status: ItipSendStatus,
    notified_content: Option<ICalendar>,
}

impl DestroyChecks {
    pub(in crate::calendar_event) fn contains(&self, document_id: u32) -> bool {
        self.0.contains_key(&document_id)
    }

    pub(in crate::calendar_event) fn is_missing(&self, document_id: u32) -> bool {
        matches!(self.0.get(&document_id), Some(DestroyCheck::Missing))
    }

    pub(in crate::calendar_event) fn is_refused(&self, document_id: u32) -> bool {
        self.refusal(document_id).is_some()
    }

    pub(in crate::calendar_event) fn is_refused_unread(&self, document_id: u32) -> bool {
        matches!(
            self.0.get(&document_id),
            Some(DestroyCheck::Refused {
                loaded: Some(LoadedEvent { content: None, .. }),
                ..
            })
        )
    }

    pub(in crate::calendar_event) fn content(
        &self,
        document_id: u32,
    ) -> Option<&Archive<ArchiveBytes>> {
        match self.0.get(&document_id)? {
            DestroyCheck::Missing => None,
            DestroyCheck::Allowed(loaded) | DestroyCheck::Refused { loaded, .. } => {
                loaded.as_ref()?.content.as_ref()
            }
        }
    }

    fn refusal(&self, document_id: u32) -> Option<&SetError<JSCalendarProperty<Id>>> {
        match self.0.get(&document_id)? {
            DestroyCheck::Refused { refusal, .. } => Some(refusal),
            DestroyCheck::Missing | DestroyCheck::Allowed(_) => None,
        }
    }

    fn take_loaded(&mut self, document_id: u32) -> Option<Result<LoadedEvent, EventFailure>> {
        match self.0.get_mut(&document_id)? {
            DestroyCheck::Missing => Some(Err(SetError::not_found().into())),
            DestroyCheck::Allowed(loaded) | DestroyCheck::Refused { loaded, .. } => {
                loaded.take().map(Ok)
            }
        }
    }
}

impl DestroyPlan {
    fn notified(&self) -> NotifiedEvent<'_> {
        NotifiedEvent {
            id: self.document_id.into(),
            flags: self.flags,
            calendar_ids: &self.calendar_ids,
        }
    }
}

impl EventSet<'_> {
    pub(super) async fn destroy(
        &mut self,
        response: &mut SetResponse<calendar_event::CalendarEvent>,
    ) -> trc::Result<()> {
        let ids = mem::take(&mut self.will_destroy);
        let cleanup = self
            .ctx
            .server
            .preload_container_cleanup(
                self.ctx.changed_by(),
                self.ctx.account_id,
                Collection::CalendarEvent,
                &ids.iter()
                    .map(|id| id.document_id())
                    .filter(|&document_id| {
                        self.ctx
                            .resources
                            .item_by_id(document_id)
                            .is_some_and(|item| !item.metadata_kinds().is_empty())
                    })
                    .collect(),
            )
            .await
            .caused_by(trc::location!())?;
        for id in ids {
            let result = self.destroy_event(id.document_id(), None, &cleanup).await;
            response.record_destroy(id, result)?;
        }
        Ok(())
    }

    pub(super) async fn destroy_event(
        &mut self,
        document_id: u32,
        loaded: Option<LoadedEvent>,
        cleanup: &ContainerCleanup,
    ) -> Result<(), EventFailure> {
        let WriteContext {
            server,
            account_id,
            resources,
            account_info,
            ..
        } = self.ctx;
        if !resources.has_item_id(&document_id) {
            return Err(SetError::not_found().into());
        }
        if let Some(refusal) = self.destroy_checks.refusal(document_id) {
            return Err(refusal.clone().into());
        }
        let LoadedEvent {
            event: archive,
            mut content,
        } = match loaded {
            Some(loaded) => loaded,
            None => self.load_event(document_id).await?,
        };
        let event = archive
            .to_unarchived::<CalendarEvent>()
            .caused_by(trc::location!())?;
        let mut plan = self
            .plan_destroy(document_id, event.inner, &mut content)
            .await?;

        if let Some(reason) = plan.status.reason() {
            trc::event!(
                Calendar(trc::CalendarEvent::ItipMessageError),
                AccountId = account_id,
                DocumentId = document_id,
                Reason = reason,
            );
        }
        if let Some(previous) = plan.notified_content.take() {
            self.stage
                .notifier
                .notify(
                    plan.notified(),
                    DirectChange::Destroyed(previous),
                    &mut self.batch,
                )
                .await?;
        }
        EventDelete::new(
            server,
            self.ctx.changed_by(),
            account_id,
            document_id,
            event,
        )
        .with_content(content)
        .with_cancel(CancelNotice::new(plan.status.is_send(), account_info))
        .with_cleanup(cleanup)
        .remove(&mut self.stage.alarms, &mut self.batch)
        .await
        .caused_by(trc::location!())?;
        for path in resources.format_resource_paths_by_id(document_id) {
            self.batch
                .log_vanished_item(VanishedCollection::Calendar, path);
        }
        Ok(())
    }

    pub(super) async fn load_event(
        &mut self,
        document_id: u32,
    ) -> Result<LoadedEvent, EventFailure> {
        if let Some(loaded) = self.destroy_checks.take_loaded(document_id) {
            return loaded;
        }
        Ok(LoadedEvent {
            event: self
                .stored_event(document_id)
                .await?
                .ok_or_else(SetError::not_found)?,
            content: None,
        })
    }

    pub(super) async fn assert_unique_uid(
        &mut self,
        ical: &ICalendar,
        names: &[DavName],
        document_id: Option<u32>,
    ) -> Result<Vec<UidRelease>, WriteFailure> {
        self.check_replaced_events(ical).await?;
        self.uids
            .assert_is_unique(
                self.ctx.server,
                self.ctx.account_id,
                ical,
                names,
                document_id,
                self.destroyed_ids(),
            )
            .await?
            .map_err(Into::into)
    }

    pub(super) async fn check_replaced_events(
        &mut self,
        ical: &ICalendar,
    ) -> Result<(), EventFailure> {
        let may_refuse = !self.ctx.is_owner() || self.send_scheduling_messages;
        let Some(uid) = ical.object_uid().filter(|_| may_refuse) else {
            return Ok(());
        };
        for document_id in self.uids.unchecked_destroys(uid, self.destroyed_ids()) {
            let check = self.check_destroy(document_id).await?;
            self.destroy_checks.0.insert(document_id, check);
        }
        let privacy = ical.privacy();
        if self.uids.stored_ids(uid).any(|document_id| {
            self.destroy_checks.is_refused(document_id)
                && self
                    .ctx
                    .resources
                    .item_by_id(document_id)
                    .and_then(|resource| resource.event_privacy())
                    .is_some_and(|stored| stored != privacy)
        }) {
            return Err(EventRejection::PrivacyConflict.into());
        }
        Ok(())
    }

    async fn check_destroy(&mut self, document_id: u32) -> trc::Result<DestroyCheck> {
        let mut loaded = match self.load_event(document_id).await {
            Ok(loaded) => loaded,
            Err(EventFailure::Rejected(_)) => return Ok(DestroyCheck::Missing),
            Err(EventFailure::Internal(err)) => return Err(err),
        };
        let event = loaded
            .event
            .to_unarchived::<CalendarEvent>()
            .caused_by(trc::location!())?;
        let plan = self
            .plan_destroy(document_id, event.inner, &mut loaded.content)
            .await;
        match plan {
            Ok(_) => Ok(DestroyCheck::Allowed(Some(loaded))),
            Err(EventFailure::Rejected(refusal)) => Ok(DestroyCheck::Refused {
                refusal,
                loaded: Some(loaded),
            }),
            Err(EventFailure::Internal(err)) => Err(err),
        }
    }

    fn destroyed_ids(&self) -> DestroyedIds<'_> {
        DestroyedIds {
            events: &self.will_destroy,
            occurrences: &self.destroyed_occurrences,
            checks: &self.destroy_checks,
        }
    }

    async fn plan_destroy(
        &mut self,
        document_id: u32,
        event: &ArchivedCalendarEvent,
        content: &mut Option<Archive<ArchiveBytes>>,
    ) -> Result<DestroyPlan, EventFailure> {
        let WriteContext {
            server,
            access_token,
            account_info,
            ..
        } = self.ctx;
        self.assert_privacy(event)?;

        let mut plan = DestroyPlan {
            document_id,
            flags: event.flags.to_native(),
            calendar_ids: event.calendar_ids().collect(),
            status: if self.send_scheduling_messages {
                ItipSendStatus::resolve(server, access_token, account_info, event.event_range_end())
            } else {
                ItipSendStatus::NotRequested
            },
            notified_content: None,
        };
        let may_notify = self
            .stage
            .notifier
            .may_have_viewers(&plan.notified())
            .await?;
        let sends_cancel = plan.status.is_send() && event.schedule_tag.is_some();
        let needs_content = may_notify || sends_cancel || !self.ctx.is_owner();
        if content.is_none() && needs_content {
            *content = self.stored_content(document_id).await?;
        }
        let previous = content
            .as_ref()
            .filter(|_| needs_content)
            .map(|content| {
                content
                    .unarchive::<CalendarEventContent>()
                    .and_then(|content| {
                        rkyv_deserialize::<_, ICalendar>(&content.unfiltered().event)
                    })
            })
            .transpose()
            .caused_by(trc::location!())?;
        self.assert_removable(event, previous.as_ref())?;

        if let Some(reason) = plan.status.reason()
            && plan.status.is_denied()
        {
            return Err(EventRejection::SchedulingDenied(reason).into());
        }
        if sends_cancel
            && let Some(address) = previous
                .as_ref()
                .and_then(|previous| previous.unreachable_recipient(account_info.addresses()))
        {
            let hides_participants = !self.ctx.is_owner() && plan.flags & EVENT_HIDE_ATTENDEES != 0;
            return Err(self.write_failure(
                WriteRefusal::UnreachableRecipient(address.to_string()).into(),
                hides_participants,
            ));
        }

        plan.notified_content = previous.filter(|_| may_notify);
        Ok(plan)
    }

    fn assert_removable(
        &self,
        event: &ArchivedCalendarEvent,
        content: Option<&ICalendar>,
    ) -> Result<(), EventRejection> {
        let Some(can_remove) = &self.can_remove else {
            return Ok(());
        };
        let mut may_write_own = None;
        for calendar_id in event.calendar_ids() {
            let is_removable = can_remove.contains(calendar_id)
                || (EventAcl::for_calendar(self.ctx.resources, self.ctx.access_token, calendar_id)
                    .may_manage_own_items()
                    && *may_write_own.get_or_insert_with(|| {
                        content.is_some_and(|content| {
                            self.identities.event_ownership(content).may_write_own()
                        })
                    }));
            if !is_removable {
                return Err(EventRejection::RemoveNotAllowed(calendar_id));
            }
        }
        Ok(())
    }
}
