/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::push_history;
use super::{
    book::event_account,
    commit::{BookerDelivery, Commit, is_client_scheduled},
    notify::{Change, ChangeActor, NoticeContext},
    plan::secs,
};
use crate::{
    Scheduler,
    api::{ApiError, ApiResult},
    registry::{HookError, HookResult, SharedAccessCache, may_manage_bookings},
};
use common::{
    GroupwareResources,
    auth::{AccessToken, link_token::LinkToken},
};
use groupware::cache::GroupwareCache;
use registry::{
    schema::{
        enums::{BookingActor, BookingHistoryAction, BookingHostStatus, BookingStatus, Permission},
        prelude::Property,
        structs::{
            Booking, BookingCancellation, BookingHistoryEntry, BookingKind, BookingPage,
            BookingProfile,
        },
    },
    types::{datetime::UTCDateTime, list::List, map::Map},
};
use store::{
    rand::{RngExt, rng},
    write::now,
};
use types::{acl::Acl, collection::SyncCollection, id::Id};

const DELEGATE_RIGHTS: [Acl; 3] = [Acl::AddItems, Acl::ModifyItems, Acl::RemoveItems];

impl Scheduler<'_> {
    pub(crate) async fn prepare_host_booking(
        &self,
        access_token: &AccessToken,
        access: &mut SharedAccessCache<'_>,
        booking: &mut Booking,
        at: UTCDateTime,
    ) -> trc::Result<HookResult> {
        let Some(page_id) = booking.page_id else {
            return Ok(Err(HookError::InvalidProperty(
                Property::PageId,
                "Required",
            )));
        };
        let Some(page) = self.load::<BookingPage>(page_id).await? else {
            return Ok(Err(HookError::InvalidForeignKey(Property::PageId)));
        };
        let page = page.object;
        let caller = Id::from(access_token.account_id());
        let is_host = is_accepted_host(&page, caller);
        let Some(source) = self.actor_of(access_token, access, &page, is_host).await? else {
            return Ok(Err(HookError::Forbidden(None)));
        };

        let start = booking.start.timestamp();
        if booking.booker_name.trim().is_empty() {
            return Ok(Err(HookError::InvalidProperty(
                Property::BookerName,
                "Required",
            )));
        }
        if booking.booker_email.is_empty() {
            return Ok(Err(HookError::InvalidProperty(
                Property::BookerEmail,
                "Required",
            )));
        }
        if booking.end.timestamp() <= start {
            let Some(duration) = page.durations.values().next() else {
                return Ok(Err(HookError::InvalidProperty(Property::End, "Required")));
            };
            booking.end = UTCDateTime::from_timestamp(start + secs(duration.length.as_secs()));
        }
        if let Err(err) = assign_accounts(&page, caller, is_host, booking) {
            return Ok(Err(err));
        }

        let mut history = List::default();
        history.push(BookingHistoryEntry {
            at,
            actor: source,
            action: BookingHistoryAction::Created,
            account_id: Some(caller),
            note: None,
        });
        booking.account_id = page.account_id;
        booking.status = BookingStatus::Confirmed;
        booking.source = source;
        booking.private_link = None;
        booking.history = history;
        booking.generation = rng().random::<u64>() >> 1;
        booking.created_at = at;
        Ok(Ok(()))
    }

    pub(crate) async fn finish_host_booking(&self, id: Id) {
        if let Err(err) = self.finish_host_booking_inner(id).await {
            match err {
                ApiError::Server(err) => {
                    trc::error!(err.caused_by(trc::location!()));
                }
                err => {
                    trc::event!(
                        Scheduling(trc::SchedulingEvent::RequestRefused),
                        Id = id.id(),
                        Details = "Failed to commit host-created booking",
                        Reason = format!("{err:?}"),
                    );
                }
            }
        }
    }

    async fn finish_host_booking_inner(&self, id: Id) -> ApiResult<()> {
        let Some(existing) = self.load_fresh::<Booking>(id).await? else {
            return Ok(());
        };
        let Some(context) = self.task_context(&existing.object).await? else {
            return Err(ApiError::NotAvailable);
        };
        let page = &context.page;
        let event_account = event_account(
            &page.object,
            &existing.object.host_ids,
            &existing.object.resource_ids,
        );
        let booking = existing.object.clone();
        let notify_booker = booking.notify_booker;
        let confirmed = booking.status == BookingStatus::Confirmed;
        let lock = self.event_lock(&page.object, event_account).await?;
        let result = self
            .commit_booking(
                Commit {
                    page,
                    email_site: &context.email_site,
                    event_account,
                    booking,
                    existing: Some(existing),
                    delivery: BookerDelivery::Notice,
                },
                now(),
            )
            .await;
        if let Some(lock) = lock {
            lock.release().await;
        }
        let committed = result?;
        if confirmed {
            trc::event!(
                Scheduling(trc::SchedulingEvent::BookingConfirmed),
                AccountId = committed.booking.account_id.document_id(),
                Id = id.id(),
            );
        }
        self.schedule_booking_tasks(id, &committed.booking, &page.object, now())
            .await;
        let config = &self.core.groupware.scheduling.booking;
        let notice = NoticeContext {
            page: &page.object,
            profile: &context.profile.object,
            email_site: &context.email_site,
            booking: &committed.booking,
            tz: self.page_tz(&context.profile.object, &page.object).await?,
            from_local_part: &config.from_local_part,
            from_name: config.from_name.as_deref(),
        };
        if notify_booker {
            let manage = LinkToken::Manage {
                booking_id: id.id(),
                generation: committed.booking.generation,
            }
            .encode(self.link_cipher()?)
            .ok_or(ApiError::NotAvailable)?;
            self.notify_booked(&notice, id, Some(&manage), committed.booker_ics)
                .await;
        } else {
            self.notify_booked_hosts(&notice, id).await;
        }
        Ok(())
    }

    pub(crate) async fn prepare_host_change(
        &self,
        access_token: &AccessToken,
        access: &mut SharedAccessCache<'_>,
        old: &Booking,
        booking: &mut Booking,
        at: UTCDateTime,
    ) -> trc::Result<HookResult> {
        booking.notify_booker = old.notify_booker;
        if booking.page_id != old.page_id {
            return Ok(Err(HookError::InvalidProperty(
                Property::PageId,
                "Cannot be changed",
            )));
        }
        let Some(page) = (match old.page_id {
            Some(page_id) => self.load::<BookingPage>(page_id).await?,
            None => None,
        }) else {
            return Ok(Err(HookError::Forbidden(None)));
        };
        let page = page.object;
        let caller = Id::from(access_token.account_id());
        let is_host = old.host_ids.contains(&caller);
        let Some(actor) = self.actor_of(access_token, access, &page, is_host).await? else {
            return Ok(Err(HookError::Forbidden(None)));
        };

        let moved = booking.start != old.start || booking.end != old.end;
        let reassigned =
            booking.host_ids != old.host_ids || booking.resource_ids != old.resource_ids;
        let action = match (old.status, booking.status) {
            (from, to) if from == to => None,
            (BookingStatus::AwaitingApproval, BookingStatus::Confirmed) => {
                Some(BookingHistoryAction::Approved)
            }
            (BookingStatus::AwaitingApproval, BookingStatus::Declined) => {
                Some(BookingHistoryAction::Declined)
            }
            (BookingStatus::Confirmed, BookingStatus::RescheduleRequested) => {
                Some(BookingHistoryAction::RescheduleRequested)
            }
            (
                BookingStatus::AwaitingApproval
                | BookingStatus::Confirmed
                | BookingStatus::RescheduleRequested,
                BookingStatus::Cancelled,
            ) => Some(BookingHistoryAction::Cancelled),
            _ => {
                return Ok(Err(HookError::InvalidProperty(
                    Property::Status,
                    "Invalid status transition",
                )));
            }
        };
        if action.is_some() && old.end <= at {
            return Ok(Err(HookError::InvalidProperty(
                Property::Status,
                "The booking has already ended",
            )));
        }
        if (moved || reassigned)
            && (!is_active(booking.status)
                || action == Some(BookingHistoryAction::RescheduleRequested))
        {
            return Ok(Err(HookError::InvalidProperty(
                if moved {
                    Property::Start
                } else {
                    Property::HostIds
                },
                "Booking cannot be changed in this status",
            )));
        }
        if moved {
            if booking.start != old.start && booking.end == old.end {
                booking.end = UTCDateTime::from_timestamp(
                    booking.start.timestamp() + old.end.timestamp() - old.start.timestamp(),
                );
            } else if booking.end <= booking.start {
                return Ok(Err(HookError::InvalidProperty(
                    Property::End,
                    "End must be after start",
                )));
            }
        }
        if reassigned && let Err(err) = validate_accounts(&page, booking) {
            return Ok(Err(err));
        }

        let entry = |action| BookingHistoryEntry {
            at,
            actor,
            action,
            account_id: Some(caller),
            note: None,
        };
        if let Some(action) = action {
            push_history(&mut booking.history, entry(action));
        }
        match action {
            Some(BookingHistoryAction::Cancelled) => {
                booking.cancellation = Some(BookingCancellation {
                    at,
                    by: actor,
                    reason: None,
                    message: booking.host_message.clone(),
                });
            }
            Some(BookingHistoryAction::RescheduleRequested) => {}
            _ if booking.status == BookingStatus::RescheduleRequested && moved => {
                booking.status = BookingStatus::Confirmed;
                booking.suggested_times = List::default();
            }
            _ => {}
        }
        if moved {
            booking.previous_start = Some(old.start);
            push_history(
                &mut booking.history,
                entry(BookingHistoryAction::Rescheduled),
            );
        }
        if reassigned {
            push_history(
                &mut booking.history,
                entry(BookingHistoryAction::Reassigned),
            );
        }
        if booking.booker_email != old.booker_email {
            booking.generation = rng().random::<u64>() >> 1;
        }
        booking.purge_at = self.purge_at(&page, booking);
        Ok(Ok(()))
    }

    pub(crate) async fn finish_host_change(&self, id: Id, old: &Booking, new: &Booking) {
        if let Err(err) = Box::pin(self.finish_host_change_inner(id, old, new)).await {
            match err {
                ApiError::Server(err) => {
                    trc::error!(err.caused_by(trc::location!()));
                }
                err => {
                    trc::event!(
                        Scheduling(trc::SchedulingEvent::RequestRefused),
                        Id = id.id(),
                        Details = "Failed to apply host booking change",
                        Reason = format!("{err:?}"),
                    );
                }
            }
        }
    }

    async fn finish_host_change_inner(
        &self,
        id: Id,
        old: &Booking,
        new: &Booking,
    ) -> ApiResult<()> {
        let moved = new.start != old.start || new.end != old.end;
        let reassigned = new.host_ids != old.host_ids || new.resource_ids != old.resource_ids;
        let change = match (old.status, new.status) {
            (from, to) if from == to && !is_active(to) => return Ok(()),
            (BookingStatus::AwaitingApproval, BookingStatus::Confirmed) => None,
            (_, BookingStatus::Declined) => Some(Change::Declined),
            (_, BookingStatus::Cancelled) => Some(Change::Cancelled),
            (BookingStatus::Confirmed, BookingStatus::RescheduleRequested) => {
                Some(Change::RescheduleRequested)
            }
            (_, status)
                if is_active(status) && (moved || reassigned || event_changed(old, new)) =>
            {
                moved.then_some(Change::Rescheduled {
                    previous_start: old.start.timestamp(),
                })
            }
            _ => return Ok(()),
        };
        if old.status == BookingStatus::AwaitingApproval && new.status == BookingStatus::Confirmed {
            trc::event!(
                Scheduling(trc::SchedulingEvent::BookingConfirmed),
                AccountId = new.account_id.document_id(),
                Id = id.id(),
            );
        } else {
            trc::event!(
                Scheduling(trc::SchedulingEvent::BookingChanged),
                AccountId = new.account_id.document_id(),
                Id = id.id(),
            );
        }
        let Some(context) = self.task_context(new).await? else {
            return Err(ApiError::NotAvailable);
        };
        let page = &context.page;
        let now = now();
        let delivery = if change.is_some() || old.status == BookingStatus::AwaitingApproval {
            BookerDelivery::Notice
        } else {
            BookerDelivery::Itip
        };
        let mut booker_ics = None;
        let mut cancel_ics = None;
        let updated = match change {
            Some(Change::Declined | Change::Cancelled) => {
                cancel_ics = self
                    .cancel_ics(&page.object, &context.email_site, old)
                    .await;
                self.detach_event(page, &context.email_site, old, id, delivery)
                    .await;
                self.end_room(page.id, old, id, now as i64).await;
                new.clone()
            }
            Some(Change::RescheduleRequested) => new.clone(),
            _ => {
                let Some(existing) = self.load_fresh::<Booking>(id).await? else {
                    return Ok(());
                };
                let event_account = event_account(
                    &page.object,
                    &existing.object.host_ids,
                    &existing.object.resource_ids,
                );
                let relocated = existing.object.event_id.is_some()
                    && ((moved && matches!(page.object.kind, BookingKind::Group(_)))
                        || existing
                            .object
                            .event_account_id
                            .is_none_or(|account| account.document_id() != event_account));
                let mut booking = existing.object.clone();
                if relocated {
                    booking.calendar_id = None;
                    booking.event_id = None;
                    booking.event_account_id = None;
                    booking.event_etag = None;
                    booking.event_uid = None;
                }
                let room_changed = booking.location != old.location
                    || (moved && matches!(page.object.kind, BookingKind::Group(_)));
                if room_changed {
                    booking.conference = None;
                }
                let renewed = if moved && !room_changed {
                    self.renew_timed_room(
                        &page.object,
                        &mut booking,
                        id,
                        event_account,
                        &context.email_site.base_url,
                    )
                    .await?
                } else {
                    None
                };
                let lock = match self.event_lock(&page.object, event_account).await {
                    Ok(lock) => lock,
                    Err(err) => {
                        if let Some(renewed) = &renewed {
                            self.discard_room(&renewed.room).await;
                        }
                        return Err(err.into());
                    }
                };
                let result = self
                    .commit_booking(
                        Commit {
                            page,
                            email_site: &context.email_site,
                            event_account,
                            booking,
                            existing: Some(existing),
                            delivery,
                        },
                        now,
                    )
                    .await;
                if let Some(lock) = lock {
                    lock.release().await;
                }
                let committed = match result {
                    Ok(committed) => committed,
                    Err(err) => {
                        if let Some(renewed) = &renewed {
                            self.discard_room(&renewed.room).await;
                        }
                        return Err(err);
                    }
                };
                match renewed {
                    Some(renewed) => renewed.replaced.spawn(self.0),
                    None if room_changed && old.conference.is_some() => {
                        self.end_room(page.id, old, id, now as i64).await;
                    }
                    None => {}
                }
                if relocated {
                    if delivery.is_notice() && is_client_scheduled(&page.object) {
                        cancel_ics = self
                            .cancel_ics(&page.object, &context.email_site, old)
                            .await;
                    }
                    self.detach_event(page, &context.email_site, old, id, BookerDelivery::Itip)
                        .await;
                }
                booker_ics = committed.booker_ics;
                committed.booking
            }
        };
        if !matches!(change, Some(Change::Declined | Change::Cancelled)) {
            self.schedule_booking_tasks(id, &updated, &page.object, now)
                .await;
        }
        let manage = LinkToken::Manage {
            booking_id: id.id(),
            generation: updated.generation,
        }
        .encode(self.link_cipher()?);
        let config = &self.core.groupware.scheduling.booking;
        let notice = NoticeContext {
            page: &page.object,
            profile: &context.profile.object,
            email_site: &context.email_site,
            booking: &updated,
            tz: self.page_tz(&context.profile.object, &page.object).await?,
            from_local_part: &config.from_local_part,
            from_name: config.from_name.as_deref(),
        };
        match change {
            None if old.status == BookingStatus::AwaitingApproval => {
                self.notify_booked(&notice, id, manage.as_deref(), booker_ics)
                    .await;
            }
            None => {}
            Some(change) => {
                let mut ics = Vec::with_capacity(2);
                if let (Change::Rescheduled { .. }, Some(request)) = (change, booker_ics.as_deref())
                {
                    ics.push(("REQUEST", request));
                }
                if let Some(cancel) = cancel_ics.as_deref() {
                    ics.push(("CANCEL", cancel));
                }
                let actor = new
                    .history
                    .0
                    .last()
                    .and_then(|(_, entry)| entry.account_id)
                    .map_or(ChangeActor::System, |account_id| {
                        ChangeActor::Account(account_id.document_id())
                    });
                self.notify_change(&notice, change, actor, manage.as_deref(), &ics)
                    .await;
            }
        }
        Ok(())
    }

    async fn actor_of(
        &self,
        access_token: &AccessToken,
        access: &mut SharedAccessCache<'_>,
        page: &BookingPage,
        is_host: bool,
    ) -> trc::Result<Option<BookingActor>> {
        let owner = page.account_id.document_id();
        Ok(
            if is_host || access_token.member_ids().any(|id| id == owner) {
                Some(BookingActor::Host)
            } else if access_token.has_permission(Permission::Impersonate) {
                Some(BookingActor::Admin)
            } else if access.manages(self.0, page.account_id).await? {
                Some(BookingActor::Host)
            } else {
                None
            },
        )
    }

    pub(crate) async fn is_calendar_delegate(
        &self,
        access_token: &AccessToken,
        owner: Id,
    ) -> trc::Result<bool> {
        if !may_manage_bookings(access_token, owner.document_id()) {
            return Ok(false);
        }
        let profile = self.profile_of_account(owner).await?;
        self.is_calendar_delegate_of(
            access_token,
            owner,
            profile.as_ref().map(|profile| &profile.object),
        )
        .await
    }

    pub(crate) async fn is_calendar_delegate_of(
        &self,
        access_token: &AccessToken,
        owner: Id,
        profile: Option<&BookingProfile>,
    ) -> trc::Result<bool> {
        let account_id = owner.document_id();
        if !may_manage_bookings(access_token, account_id) {
            return Ok(false);
        }
        let configured = match profile {
            Some(profile) if !profile.calendar_delegation => return Ok(false),
            Some(profile) => profile.calendar_id,
            None => None,
        };
        let resources = self
            .0
            .fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::Calendar,
            )
            .await?;
        let calendar_id = match configured
            .map(|id| id.document_id())
            .filter(|id| resources.has_container_id(id))
        {
            Some(calendar_id) => calendar_id,
            None => match self.0.default_calendar_id(account_id).await? {
                Some(calendar_id) => calendar_id,
                None => return Ok(false),
            },
        };
        Ok(holds_delegate_rights(&resources, access_token, calendar_id))
    }

    pub(crate) async fn may_target_calendar(
        &self,
        access_token: &AccessToken,
        owner: Id,
        calendar_id: Id,
    ) -> trc::Result<bool> {
        let resources = self
            .0
            .fetch_groupware_resources(
                access_token.account_id(),
                owner.document_id(),
                SyncCollection::Calendar,
            )
            .await?;
        Ok(holds_delegate_rights(
            &resources,
            access_token,
            calendar_id.document_id(),
        ))
    }

    pub(crate) async fn has_calendar(&self, owner: Id, calendar_id: Id) -> trc::Result<bool> {
        let owner = owner.document_id();
        Ok(self
            .0
            .fetch_groupware_resources(owner, owner, SyncCollection::Calendar)
            .await?
            .has_container_id(&calendar_id.document_id()))
    }
}

fn holds_delegate_rights(
    resources: &GroupwareResources,
    access_token: &AccessToken,
    calendar_id: u32,
) -> bool {
    let grants = resources.container_acl(access_token, calendar_id);
    DELEGATE_RIGHTS.iter().all(|acl| grants.contains(*acl))
}

pub(crate) fn is_accepted_host(page: &BookingPage, account_id: Id) -> bool {
    page.hosts
        .values()
        .any(|host| host.account_id == account_id && host.status == BookingHostStatus::Accepted)
}

fn assign_accounts(
    page: &BookingPage,
    caller: Id,
    is_host: bool,
    booking: &mut Booking,
) -> Result<(), HookError> {
    if let BookingKind::Resource(_) = page.kind {
        if booking.resource_ids.is_empty() {
            let Some(resource) = page.resource_ids.iter().next() else {
                return Err(HookError::InvalidProperty(
                    Property::ResourceIds,
                    "Required",
                ));
            };
            booking.resource_ids = Map::new(vec![*resource]);
        } else if booking.resource_ids.len() != 1
            || !booking
                .resource_ids
                .iter()
                .all(|resource| page.resource_ids.contains(resource))
        {
            return Err(HookError::InvalidProperty(
                Property::ResourceIds,
                "Not a resource of the page",
            ));
        }
        booking.host_ids = Map::new(vec![page.account_id]);
        return Ok(());
    }
    if !booking.host_ids.is_empty() {
        return validate_accounts(page, booking);
    }
    booking.resource_ids = Map::default();
    let mut hosts = if let BookingKind::RoundRobin(_) = page.kind {
        if is_host {
            vec![caller]
        } else {
            page.hosts
                .values()
                .find(|host| host.status == BookingHostStatus::Accepted)
                .map(|host| host.account_id)
                .into_iter()
                .collect()
        }
    } else {
        page.hosts
            .values()
            .filter(|host| host.status == BookingHostStatus::Accepted)
            .map(|host| host.account_id)
            .collect::<Vec<_>>()
    };
    hosts.sort_unstable();
    hosts.dedup();
    if hosts.is_empty() {
        hosts.push(page.account_id);
    }
    booking.host_ids = Map::new(hosts);
    Ok(())
}

fn validate_accounts(page: &BookingPage, booking: &mut Booking) -> Result<(), HookError> {
    if let BookingKind::Resource(_) = page.kind {
        return if booking.host_ids.len() == 1
            && booking.host_ids.contains(&page.account_id)
            && booking.resource_ids.len() == 1
            && booking
                .resource_ids
                .iter()
                .all(|resource| page.resource_ids.contains(resource))
        {
            Ok(())
        } else {
            Err(HookError::InvalidProperty(
                Property::ResourceIds,
                "Not a resource of the page",
            ))
        };
    }
    booking.resource_ids = Map::default();
    if !booking.host_ids.is_empty()
        && booking
            .host_ids
            .iter()
            .all(|id| *id == page.account_id || is_accepted_host(page, *id))
    {
        Ok(())
    } else {
        Err(HookError::InvalidProperty(
            Property::HostIds,
            "Not a host of the page",
        ))
    }
}

fn is_active(status: BookingStatus) -> bool {
    matches!(
        status,
        BookingStatus::AwaitingApproval
            | BookingStatus::Confirmed
            | BookingStatus::RescheduleRequested
    )
}

fn event_changed(old: &Booking, new: &Booking) -> bool {
    old.booker_name != new.booker_name
        || old.booker_email != new.booker_email
        || old.booker_phone != new.booker_phone
        || old.guests != new.guests
        || old.location != new.location
        || old.answers != new.answers
        || old.note != new.note
}
