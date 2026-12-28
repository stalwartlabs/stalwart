/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Scheduler,
    booking::{
        host::is_accepted_host,
        lease::BookingLease,
        page::location_key,
        template::{check_locked, needs_sync},
    },
    objects::Loaded,
    poll::{
        PollRefusal,
        hooks::{INVITE_LIMIT, ResponseCheck},
        voted_status,
    },
    publish::{FEED_EXTENSION, FEED_PATH},
    resolve::{LINK_ID_LEN, Site, is_link_id},
    video::{conference_provider, location_provider},
};
use ahash::AHashSet;
use common::{
    Server,
    auth::{
        AccessToken,
        link_token::{LinkToken, PrivateLinkClaim},
    },
};
use groupware::calendar::{
    event::writer::ItipMode,
    working_hours::{ResolveTz, WorkingHoursHandler},
};
use registry::{
    schema::{
        enums::{
            BookingAudience, BookingHostStatus, BookingStatus, Permission, PollActivityAction,
            PollParticipation, PollResponseStatus, PollStatus, StorageQuota,
        },
        prelude::{Object, ObjectInner, ObjectType, Property},
        structs::{
            Booking, BookingPage, BookingProfile, CalendarLink, Poll, PollOrganizerChange,
            PollResponse, SchedulingRights,
        },
    },
    types::{datetime::UTCDateTime, id::ObjectId, index::composite_u64, map::Map},
};
use store::{
    rand::{RngExt, distr::Alphanumeric, rng},
    registry::{
        RegistryFilter, RegistryFilterOp, RegistryFilterValue, RegistryObjectCounter,
        RegistryQuery,
        write::{RegistryWrite, RegistryWriteResult},
    },
    write::now,
};
use trc::AddContext;
use types::{collection::Collection, id::Id};
use utils::{map::vec_map::VecMap, sanitize_envelope_address};

#[cfg(stalwart_tests)]
use std::sync::atomic::{AtomicU64, Ordering};

pub const UNAVAILABLE_PROVIDER: &str =
    "This video provider is disabled or not available to the account";
const UNWRITABLE_CALENDAR: &str =
    "The target calendar must allow adding, changing and removing events";
const RESOURCE_OWNER: &str =
    "Booking pages belong to users and groups; book resources through resourceIds";
const INVALID_EMAIL: &str = "Invalid email address";
pub(crate) const UNKNOWN_SCHEDULE: &str = "No schedule with this name in the booking profile";
pub const UNKNOWN_CALENDAR: &str = "No calendar with this id in the account";
const MAX_PRIVATE_LINK_NAME: usize = 64;
#[cfg(not(stalwart_tests))]
const PURGE_BATCH: usize = 256;
#[cfg(stalwart_tests)]
const PURGE_BATCH: usize = 4;
#[cfg(stalwart_tests)]
pub static PURGE_REFUSED: AtomicU64 = AtomicU64::new(u64::MAX);

#[derive(Debug)]
pub enum HookError {
    Forbidden(Option<Property>),
    Blocked(&'static str),
    InvalidProperty(Property, &'static str),
    Refused(&'static str, PollRefusal),
    Duplicate(Property, Id),
    InvalidItem(Property, u32, Property, &'static str),
    InvalidForeignKey(Property),
    OverQuota,
}

pub type HookResult = Result<(), HookError>;

pub fn reminded_count(object: &ObjectInner) -> Option<u64> {
    let ObjectInner::Poll(poll) = object else {
        return None;
    };
    poll.activity
        .values()
        .last()
        .filter(|entry| entry.action == PollActivityAction::Reminded)
        .and_then(|entry| entry.note.as_deref()?.parse().ok())
}

pub fn is_scheduling_object(inner: &ObjectInner) -> bool {
    matches!(
        inner,
        ObjectInner::BookingPage(_)
            | ObjectInner::Booking(_)
            | ObjectInner::Poll(_)
            | ObjectInner::PollResponse(_)
            | ObjectInner::CalendarLink(_)
    )
}

pub const SCHEDULING_TYPES: &[ObjectType] = &[
    ObjectType::BookingProfile,
    ObjectType::BookingPage,
    ObjectType::Booking,
    ObjectType::Poll,
    ObjectType::PollResponse,
    ObjectType::CalendarLink,
];

pub fn is_scheduling_type(object_type: ObjectType) -> bool {
    matches!(
        object_type,
        ObjectType::BookingPage
            | ObjectType::Booking
            | ObjectType::Poll
            | ObjectType::PollResponse
            | ObjectType::CalendarLink
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SharedAccess {
    None,
    Read,
    HostReply,
    Write,
    Destroy,
}

impl SharedAccess {
    pub fn rights(self, object: &ObjectInner) -> Option<SchedulingRights> {
        let may_reply = match object {
            ObjectInner::BookingPage(_) => self >= SharedAccess::HostReply,
            ObjectInner::Booking(_) | ObjectInner::Poll(_) | ObjectInner::PollResponse(_) => false,
            _ => return None,
        };
        Some(SchedulingRights {
            may_update: self >= SharedAccess::Write,
            may_destroy: self == SharedAccess::Destroy,
            may_reply,
        })
    }
}

pub struct SharedAccessCache<'x> {
    access_token: &'x AccessToken,
    managed: VecMap<Id, bool>,
    page_hosts: VecMap<Id, bool>,
    polls: VecMap<Id, Option<PollRef>>,
}

struct PollRef {
    is_co_host: bool,
    domain_id: u32,
    link_id: String,
}

impl<'x> SharedAccessCache<'x> {
    pub fn new(access_token: &'x AccessToken) -> Self {
        SharedAccessCache {
            access_token,
            managed: VecMap::new(),
            page_hosts: VecMap::new(),
            polls: VecMap::new(),
        }
    }

    pub async fn shared_access(
        &mut self,
        server: &Server,
        object: &ObjectInner,
    ) -> trc::Result<SharedAccess> {
        let caller = Id::from(self.access_token.account_id());
        Ok(match object {
            _ if object
                .account_id()
                .is_some_and(|owner| self.access_token.is_member(owner.document_id())) =>
            {
                SharedAccess::Destroy
            }
            ObjectInner::BookingPage(page) => self.page_access(server, page).await?,
            ObjectInner::Booking(booking) if self.manages(server, booking.account_id).await? => {
                SharedAccess::Destroy
            }
            ObjectInner::Booking(booking) if booking.host_ids.contains(&caller) => {
                SharedAccess::Write
            }
            ObjectInner::Poll(poll) if poll.co_host_ids.contains(&caller) => SharedAccess::Write,
            ObjectInner::PollResponse(response)
                if self.is_co_host(server, response.poll_id).await? =>
            {
                SharedAccess::Destroy
            }
            _ => SharedAccess::None,
        })
    }

    pub async fn profile_access(
        &mut self,
        server: &Server,
        owner: Id,
    ) -> trc::Result<SharedAccess> {
        Ok(if self.access_token.is_member(owner.document_id()) {
            SharedAccess::Write
        } else if self.hosts_own_page(server, owner).await? {
            SharedAccess::Read
        } else {
            SharedAccess::None
        })
    }

    async fn page_access(
        &mut self,
        server: &Server,
        page: &BookingPage,
    ) -> trc::Result<SharedAccess> {
        let caller = Id::from(self.access_token.account_id());
        Ok(
            if self.access_token.is_member(page.account_id.document_id())
                || self.manages(server, page.account_id).await?
            {
                SharedAccess::Destroy
            } else if page.host_ids.contains(&caller) {
                SharedAccess::HostReply
            } else {
                SharedAccess::None
            },
        )
    }

    pub async fn manages(&mut self, server: &Server, owner: Id) -> trc::Result<bool> {
        if let Some(manages) = self.managed.get(&owner) {
            return Ok(*manages);
        }
        let manages = Scheduler(server)
            .is_calendar_delegate(self.access_token, owner)
            .await?;
        self.managed.append(owner, manages);
        Ok(manages)
    }

    pub async fn manages_profile(
        &mut self,
        server: &Server,
        owner: Id,
        profile: Option<&BookingProfile>,
    ) -> trc::Result<bool> {
        if let Some(manages) = self.managed.get(&owner) {
            return Ok(*manages);
        }
        let manages = Scheduler(server)
            .is_calendar_delegate_of(self.access_token, owner, profile)
            .await?;
        self.managed.append(owner, manages);
        Ok(manages)
    }

    async fn hosts_own_page(&mut self, server: &Server, host: Id) -> trc::Result<bool> {
        if let Some(is_host) = self.page_hosts.get(&host) {
            return Ok(*is_host);
        }
        let scheduler = Scheduler(server);
        let mut is_host = false;
        for page_id in server
            .registry()
            .query::<Vec<Id>>(
                RegistryQuery::new(ObjectType::BookingPage)
                    .with_account(self.access_token.account_id())
                    .equal(Property::HostIds, host.id()),
            )
            .await?
        {
            if scheduler
                .load::<BookingPage>(page_id)
                .await?
                .is_some_and(|page| is_accepted_host(&page.object, host))
            {
                is_host = true;
                break;
            }
        }
        self.page_hosts.append(host, is_host);
        Ok(is_host)
    }

    async fn is_co_host(&mut self, server: &Server, poll_id: Id) -> trc::Result<bool> {
        Ok(self
            .poll(server, poll_id)
            .await?
            .is_some_and(|poll| poll.is_co_host))
    }

    async fn poll(&mut self, server: &Server, poll_id: Id) -> trc::Result<Option<&PollRef>> {
        if !self.polls.contains_key(&poll_id) {
            let caller = Id::from(self.access_token.account_id());
            let poll = Scheduler(server)
                .load::<Poll>(poll_id)
                .await?
                .map(|poll| PollRef {
                    is_co_host: poll.object.co_host_ids.contains(&caller),
                    domain_id: poll.object.domain_id.document_id(),
                    link_id: poll.object.link_id,
                });
            self.polls.append(poll_id, poll);
        }
        Ok(self.polls.get(&poll_id).and_then(Option::as_ref))
    }
}

pub async fn shared_scopes(
    server: &Server,
    access_token: &AccessToken,
    object_type: ObjectType,
    account_id: u32,
) -> trc::Result<Vec<RegistryFilter>> {
    if account_id != access_token.account_id() {
        return if access_token.is_member(account_id)
            || (admits_calendar_delegate(object_type, RegistryMethod::Query)
                && Scheduler(server)
                    .is_calendar_delegate(access_token, Id::from(account_id))
                    .await?)
        {
            Ok(vec![RegistryFilter::equal(
                Property::AccountId,
                account_id,
                false,
            )])
        } else {
            Err(trc::JmapEvent::Forbidden
                .into_err()
                .details("Booking delegation is not available for this account"))
        };
    }
    let mut scopes = vec![RegistryFilter::equal(
        Property::AccountId,
        account_id,
        false,
    )];
    match object_type {
        ObjectType::BookingPage | ObjectType::Booking => {
            scopes.push(RegistryFilter::equal(Property::HostIds, account_id, false));
        }
        ObjectType::Poll => {
            scopes.push(RegistryFilter::equal(
                Property::CoHostIds,
                account_id,
                false,
            ));
        }
        ObjectType::PollResponse => {
            for poll_id in server
                .registry()
                .query::<Vec<Id>>(
                    RegistryQuery::new(ObjectType::Poll).equal(Property::CoHostIds, account_id),
                )
                .await?
            {
                scopes.push(RegistryFilter::equal(Property::PollId, poll_id.id(), false));
            }
        }
        _ => {}
    }
    Ok(scopes)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RegistryMethod {
    Get,
    Query,
    Set,
}

pub fn admits_calendar_delegate(object_type: ObjectType, method: RegistryMethod) -> bool {
    match object_type {
        ObjectType::BookingPage | ObjectType::Booking => true,
        ObjectType::BookingSlot => method != RegistryMethod::Set,
        _ => false,
    }
}

pub fn defers_to_object_access(object_type: ObjectType, method: RegistryMethod) -> bool {
    object_type == ObjectType::BookingProfile && method == RegistryMethod::Get
}

pub fn may_manage_bookings(access_token: &AccessToken, account_id: u32) -> bool {
    !access_token.is_member(account_id)
        && !access_token.is_read_only(account_id)
        && (access_token.has_access(account_id, Collection::Calendar)
            || access_token.has_access(account_id, Collection::CalendarEvent))
}

pub struct PrincipalReferences<'x> {
    access_token: &'x AccessToken,
    pages: Option<Vec<Id>>,
    polls: Option<Vec<Id>>,
}

impl<'x> PrincipalReferences<'x> {
    pub fn new(access_token: &'x AccessToken) -> Self {
        PrincipalReferences {
            access_token,
            pages: None,
            polls: None,
        }
    }

    pub async fn contains(&mut self, server: &Server, principal_id: u32) -> trc::Result<bool> {
        let caller = u64::from(self.access_token.account_id());
        let principal_id = u64::from(principal_id);
        let pages = match self.pages.take() {
            Some(pages) => pages,
            None => {
                let mut pages =
                    ids_where(server, ObjectType::BookingPage, Property::AccountId, caller).await?;
                pages.extend(
                    ids_where(server, ObjectType::BookingPage, Property::HostIds, caller).await?,
                );
                for &owner in self.access_token.secondary_ids() {
                    if self.access_token.is_member(owner)
                        || Scheduler(server)
                            .is_calendar_delegate(self.access_token, Id::from(owner))
                            .await?
                    {
                        pages.extend(
                            ids_where(
                                server,
                                ObjectType::BookingPage,
                                Property::AccountId,
                                u64::from(owner),
                            )
                            .await?,
                        );
                    }
                }
                sorted(pages)
            }
        };
        if references(
            server,
            ObjectType::BookingPage,
            self.pages.insert(pages),
            &[
                Property::HostIds,
                Property::ResourceIds,
                Property::AccountId,
            ],
            principal_id,
        )
        .await?
        {
            return Ok(true);
        }

        let polls = match self.polls.take() {
            Some(polls) => polls,
            None => {
                let mut polls =
                    ids_where(server, ObjectType::Poll, Property::AccountId, caller).await?;
                polls.extend(
                    ids_where(server, ObjectType::Poll, Property::CoHostIds, caller).await?,
                );
                sorted(polls)
            }
        };
        references(
            server,
            ObjectType::Poll,
            self.polls.insert(polls),
            &[Property::CoHostIds, Property::AccountId],
            principal_id,
        )
        .await
    }
}

async fn references(
    server: &Server,
    object_type: ObjectType,
    scope: &[Id],
    properties: &[Property],
    principal_id: u64,
) -> trc::Result<bool> {
    if scope.is_empty() {
        return Ok(false);
    }
    for property in properties {
        if ids_where(server, object_type, *property, principal_id)
            .await?
            .iter()
            .any(|id| scope.binary_search(id).is_ok())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn ids_where(
    server: &Server,
    object_type: ObjectType,
    property: Property,
    value: u64,
) -> trc::Result<Vec<Id>> {
    server
        .registry()
        .query::<Vec<Id>>(RegistryQuery::new(object_type).equal(property, value))
        .await
}

fn sorted(mut ids: Vec<Id>) -> Vec<Id> {
    ids.sort_unstable();
    ids.dedup();
    ids
}

pub async fn sort_scoped(
    server: &Server,
    object_type: ObjectType,
    property: Property,
    scopes: &[RegistryFilter],
    matches: &[Id],
    ascending: bool,
) -> trc::Result<Option<Vec<Id>>> {
    if object_type != ObjectType::Booking || property != Property::Start {
        return Ok(None);
    } else if matches.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let mut indexes = Vec::with_capacity(scopes.len());
    for scope in scopes {
        let index = match (scope.property, scope.op, &scope.value) {
            (Property::AccountId, RegistryFilterOp::Equal, RegistryFilterValue::U64(id)) => {
                (Property::BookingAccountStart, *id)
            }
            (Property::HostIds, RegistryFilterOp::Equal, RegistryFilterValue::U64(id)) => {
                (Property::BookingHostStart, *id)
            }
            _ => return Ok(None),
        };
        indexes.push(index);
    }
    let mut entries = Vec::with_capacity(matches.len());
    for (index, prefix) in indexes {
        server
            .registry()
            .index_entries(
                ObjectType::Booking,
                index,
                &composite_u64(prefix, 0),
                &composite_u64(prefix, u64::MAX),
                |value, id| {
                    if matches.binary_search(&id).is_ok()
                        && let Some(start) = value
                            .split_first_chunk::<8>()
                            .and_then(|(_, start)| start.first_chunk::<8>())
                    {
                        entries.push((u64::from_be_bytes(*start), id));
                    }
                },
            )
            .await?;
    }
    entries.sort_unstable();
    entries.dedup();
    if !ascending {
        entries.reverse();
    }
    let mut sorted = Vec::with_capacity(matches.len());
    sorted.extend(entries.into_iter().map(|(_, id)| id));
    if sorted.len() < matches.len() {
        let found = sorted.iter().copied().collect::<AHashSet<_>>();
        sorted.extend(matches.iter().filter(|id| !found.contains(id)));
    }
    Ok(Some(sorted))
}

fn host_reply(access_token: &AccessToken, page: &mut BookingPage, old: &BookingPage) -> HookResult {
    let Some(reply) = page.host_reply.take() else {
        return Err(HookError::Forbidden(None));
    };
    if *page != *old {
        return Err(HookError::Forbidden(None));
    }
    let caller = Id::from(access_token.account_id());
    match page
        .hosts
        .values_mut()
        .find(|host| host.account_id == caller)
    {
        Some(host) => {
            host.status = reply;
            Ok(())
        }
        None => Err(HookError::Forbidden(Some(Property::HostReply))),
    }
}

pub(crate) fn adds_hidden_principal<'x>(
    server: &Server,
    access_token: &AccessToken,
    owner: Id,
    ids: impl Iterator<Item = &'x Id>,
    previous: Option<&Map<Id>>,
) -> bool {
    !server.core.groupware.allow_directory_query
        && !access_token.has_permission(Permission::SysAccountQuery)
        && ids
            .filter(|id| **id != owner && previous.is_none_or(|previous| !previous.contains(id)))
            .any(|id| !access_token.has_account_access(id.document_id()))
}

pub async fn calendar_exists(server: &Server, owner: Id, calendar_id: Id) -> trc::Result<bool> {
    Scheduler(server).has_calendar(owner, calendar_id).await
}

pub(crate) async fn in_owner_tenant(
    server: &Server,
    owner: Id,
    ids: impl Iterator<Item = &Id>,
) -> trc::Result<bool> {
    let tenant = account_tenant(server, owner).await?;
    for id in ids {
        let other = account_tenant(server, *id).await?;
        if other.is_none() || other != tenant {
            return Ok(false);
        }
    }
    Ok(true)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AccountKind {
    Resource,
    Principal,
}

async fn accounts_are(
    server: &Server,
    ids: impl IntoIterator<Item = &Id>,
    kind: AccountKind,
) -> trc::Result<bool> {
    for id in ids {
        if server
            .try_account(id.document_id())
            .await?
            .is_none_or(|account| {
                account.resource_kind().is_some() != (kind == AccountKind::Resource)
            })
        {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn account_tenant(server: &Server, id: Id) -> trc::Result<Option<Option<u32>>> {
    let Some(account) = server.try_account(id.document_id()).await? else {
        return Ok(None);
    };
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    let tenant = account.id_tenant;
    // SPDX-SnippetEnd
    #[cfg(not(feature = "enterprise"))]
    let tenant = {
        let _ = account;
        None
    };
    Ok(Some(tenant))
}

pub async fn prepare_object(
    server: &Server,
    access_token: &AccessToken,
    access: &mut SharedAccessCache<'_>,
    account_id: u32,
    object: &mut ObjectInner,
    old: Option<(Id, &ObjectInner)>,
) -> trc::Result<HookResult> {
    let now = UTCDateTime::now();
    let (id, old) = old.unzip();
    match (object, old) {
        (ObjectInner::BookingPage(page), old) => {
            let old = match old {
                Some(ObjectInner::BookingPage(old)) => Some(old.as_ref()),
                _ => None,
            };
            if old.is_none()
                && !access_token.is_member(page.account_id.document_id())
                && !access.manages(server, page.account_id).await?
            {
                return Ok(Err(HookError::Forbidden(None)));
            }
            if let Some(target) = page.availability.target_calendar_id
                && old.is_none_or(|old| old.availability.target_calendar_id != Some(target))
            {
                let scheduler = Scheduler(server);
                let refusal = if access_token.is_member(page.account_id.document_id()) {
                    (!scheduler.has_calendar(page.account_id, target).await?)
                        .then_some(UNKNOWN_CALENDAR)
                } else {
                    (!scheduler
                        .may_target_calendar(access_token, page.account_id, target)
                        .await?)
                        .then_some(UNWRITABLE_CALENDAR)
                };
                if let Some(refusal) = refusal {
                    return Ok(Err(HookError::InvalidProperty(
                        Property::Availability,
                        refusal,
                    )));
                }
            }
            if old.is_none()
                && !accounts_are(server, [&page.account_id], AccountKind::Principal).await?
            {
                return Ok(Err(HookError::InvalidProperty(
                    Property::AccountId,
                    RESOURCE_OWNER,
                )));
            }
            if let Some(old) = old
                && access.page_access(server, old).await? == SharedAccess::HostReply
            {
                return Ok(host_reply(access_token, page, old));
            }
            let max_questions = server.core.groupware.scheduling.booking.max_questions;
            if let Err(err) = prepare_page(access_token, page, old, now, max_questions) {
                return Ok(Err(err));
            }
            if let Some(old) = old
                && let Err(err) = check_locked(page, old)
            {
                return Ok(Err(err));
            }
            for (property, ids, previous) in [
                (
                    Property::Hosts,
                    &page.host_ids,
                    old.map(|old| &old.host_ids),
                ),
                (
                    Property::ResourceIds,
                    &page.resource_ids,
                    old.map(|old| &old.resource_ids),
                ),
                (
                    Property::AssignedAccountIds,
                    &page.assigned_account_ids,
                    old.map(|old| &old.assigned_account_ids),
                ),
            ] {
                if previous != Some(ids)
                    && (adds_hidden_principal(
                        server,
                        access_token,
                        page.account_id,
                        ids.iter(),
                        previous,
                    ) || !in_owner_tenant(server, page.account_id, ids.iter()).await?
                        || !accounts_are(
                            server,
                            ids.iter(),
                            if property == Property::ResourceIds {
                                AccountKind::Resource
                            } else {
                                AccountKind::Principal
                            },
                        )
                        .await?)
                {
                    return Ok(Err(HookError::InvalidForeignKey(property)));
                }
            }
            for provider_id in page.locations.values().filter_map(location_provider) {
                if old.is_none_or(|old| {
                    !old.locations
                        .values()
                        .filter_map(location_provider)
                        .any(|existing| existing == provider_id)
                }) && !Scheduler(server)
                    .provider_usable(provider_id, page.account_id.document_id())
                    .await?
                {
                    return Ok(Err(HookError::InvalidProperty(
                        Property::Locations,
                        UNAVAILABLE_PROVIDER,
                    )));
                }
            }
            if old.is_none_or(|old| old.availability.schedule != page.availability.schedule)
                && !has_schedule(
                    server,
                    page.account_id,
                    page.availability.schedule.as_deref(),
                )
                .await?
            {
                return Ok(Err(HookError::InvalidProperty(
                    Property::Availability,
                    UNKNOWN_SCHEDULE,
                )));
            }
            for (index, host) in page.hosts.0.iter() {
                if old
                    .and_then(|old| {
                        old.hosts
                            .values()
                            .find(|existing| existing.account_id == host.account_id)
                    })
                    .is_none_or(|previous| previous.schedule != host.schedule)
                    && !has_schedule(server, host.account_id, host.schedule.as_deref()).await?
                {
                    return Ok(Err(HookError::InvalidItem(
                        Property::Hosts,
                        *index,
                        Property::Schedule,
                        UNKNOWN_SCHEDULE,
                    )));
                }
            }
            if old.is_none()
                && !within_quota(
                    server,
                    page.account_id.document_id(),
                    ObjectType::BookingPage,
                    StorageQuota::MaxBookingPages,
                )
                .await?
            {
                return Ok(Err(HookError::OverQuota));
            }
            Ok(Ok(()))
        }
        (ObjectInner::Poll(poll), old) => {
            let old = match old {
                Some(ObjectInner::Poll(old)) => Some(old.as_ref()),
                _ => None,
            };
            if old.is_none() && !server.core.groupware.scheduling.poll.enable {
                return Ok(Err(HookError::Forbidden(None)));
            }
            if old.is_none_or(|old| old.co_host_ids != poll.co_host_ids)
                && (adds_hidden_principal(
                    server,
                    access_token,
                    poll.account_id,
                    poll.co_host_ids.iter(),
                    old.map(|old| &old.co_host_ids),
                ) || !in_owner_tenant(server, poll.account_id, poll.co_host_ids.iter()).await?)
            {
                return Ok(Err(HookError::InvalidForeignKey(Property::CoHostIds)));
            }
            if let Some(provider_id) = poll.conference.as_ref().and_then(conference_provider)
                && old.is_none_or(|old| {
                    old.conference.as_ref().and_then(conference_provider) != Some(provider_id)
                })
                && !Scheduler(server)
                    .provider_usable(provider_id, poll.account_id.document_id())
                    .await?
            {
                return Ok(Err(HookError::InvalidProperty(
                    Property::Conference,
                    UNAVAILABLE_PROVIDER,
                )));
            }
            if old.is_none()
                && !within_quota(
                    server,
                    poll.account_id.document_id(),
                    ObjectType::Poll,
                    StorageQuota::MaxPolls,
                )
                .await?
            {
                return Ok(Err(HookError::OverQuota));
            }
            let old = id.zip(old);
            prepare_poll(server, access_token, account_id, poll, old, now).await
        }
        (ObjectInner::Booking(booking), None) => {
            Box::pin(Scheduler(server).prepare_host_booking(access_token, access, booking, now))
                .await
        }
        (ObjectInner::Booking(booking), Some(ObjectInner::Booking(old))) => {
            Box::pin(Scheduler(server).prepare_host_change(access_token, access, old, booking, now))
                .await
        }
        (ObjectInner::PollResponse(response), old) => {
            if let Some(ObjectInner::PollResponse(old)) = old
                && old.poll_id != response.poll_id
            {
                return Ok(Err(HookError::InvalidProperty(
                    Property::PollId,
                    "The poll of a response cannot change",
                )));
            }
            let Some(poll) = server
                .registry()
                .get(ObjectId::new(ObjectType::Poll, response.poll_id))
                .await?
            else {
                return Ok(Err(HookError::InvalidForeignKey(Property::PollId)));
            };
            if access.shared_access(server, &poll.inner).await? < SharedAccess::Write {
                return Ok(Err(HookError::Forbidden(Some(Property::PollId))));
            }
            let ObjectInner::Poll(poll) = &poll.inner else {
                return Ok(Err(HookError::InvalidForeignKey(Property::PollId)));
            };
            response.account_id = poll.account_id;
            let old = match old {
                Some(ObjectInner::PollResponse(old)) => Some(old),
                _ => None,
            };
            if response.holds && old.is_none_or(|old| !old.holds) {
                return Ok(Err(HookError::InvalidProperty(
                    Property::Holds,
                    "Only the participant can turn on tentative holds",
                )));
            }
            if let Some(email) = response.email.as_mut()
                && old.is_none_or(|old| old.email.as_ref() != Some(email))
            {
                let Some(normalized) = sanitize_envelope_address(email.trim()) else {
                    return Ok(Err(HookError::InvalidProperty(
                        Property::Email,
                        INVALID_EMAIL,
                    )));
                };
                *email = normalized;
            }
            if let Some(old) = old {
                if old.email != response.email {
                    if response.email.is_some() && !server.core.groupware.scheduling.poll.enable {
                        return Ok(Err(HookError::Forbidden(Some(Property::Email))));
                    }
                    if let Some(email) = response.email.as_deref()
                        && let Some(existing) = Scheduler(server)
                            .find_response(response.poll_id, Property::Email, email, id)
                            .await?
                    {
                        return Ok(Err(HookError::Duplicate(Property::Email, existing)));
                    }
                    if let Some(email) = response.email.as_deref()
                        && !Box::pin(Scheduler(server).charge_invitations(
                            poll.account_id,
                            1,
                            std::iter::once(email),
                        ))
                        .await?
                    {
                        return Ok(Err(HookError::Refused(
                            INVITE_LIMIT,
                            PollRefusal::InviteLimit,
                        )));
                    }
                    response.generation = rng().random::<u64>() >> 1;
                    response.pending_email = None;
                    response.verified_at = None;
                    if response.principal_id.take().is_some() {
                        response.holds = false;
                        response.held_events = Default::default();
                    }
                }
                if old.status != PollResponseStatus::Pending
                    && (old.votes != response.votes || old.availability != response.availability)
                    && let Some(status) = voted_status(response)
                {
                    response.status = status;
                    response.responded_at.get_or_insert(now);
                    response.updated_at = Some(now);
                    response.organizer_change = Some(PollOrganizerChange {
                        at: now,
                        account_id: Id::from(access_token.account_id()),
                        message: None,
                    });
                }
                return Ok(Ok(()));
            }
            if !server.core.groupware.scheduling.poll.enable {
                return Ok(Err(HookError::Forbidden(None)));
            }
            if adds_hidden_principal(
                server,
                access_token,
                poll.account_id,
                response.principal_id.iter(),
                None,
            ) || !in_owner_tenant(server, poll.account_id, response.principal_id.iter()).await?
            {
                return Ok(Err(HookError::InvalidForeignKey(Property::PrincipalId)));
            }
            let owner = poll.account_id.document_id();
            if !access_token.has_permission(Permission::CalendarPollInvite)
                || (owner != access_token.account_id()
                    && !Scheduler(server).may_invite(owner).await?)
            {
                return Ok(Err(HookError::Forbidden(None)));
            }
            if let Some((property, existing)) =
                Scheduler(server).existing_invitee(response, None).await?
            {
                return Ok(Err(HookError::Duplicate(property, existing)));
            }
            Ok(
                match Box::pin(Scheduler(server).prepare_response_create(poll, response)).await? {
                    ResponseCheck::Ok => Ok(()),
                    ResponseCheck::Invalid(property, reason) => {
                        Err(HookError::InvalidProperty(property, reason))
                    }
                    ResponseCheck::OverQuota => Err(HookError::OverQuota),
                },
            )
        }
        (ObjectInner::CalendarLink(link), old) => {
            let old = match old {
                Some(ObjectInner::CalendarLink(old)) => Some(old.as_ref()),
                _ => None,
            };
            Scheduler(server)
                .prepare_link(access_token, link, old, now)
                .await
        }
        _ => Ok(Ok(())),
    }
}

async fn has_schedule(server: &Server, account_id: Id, name: Option<&str>) -> trc::Result<bool> {
    let Some(name) = name else {
        return Ok(true);
    };
    Ok(Scheduler(server)
        .profile_of_account(account_id)
        .await?
        .is_some_and(|profile| profile.object.schedules.get(name).is_some()))
}

pub(crate) async fn within_quota(
    server: &Server,
    account_id: u32,
    object_type: ObjectType,
    quota: StorageQuota,
) -> trc::Result<bool> {
    let Some(max) = server.object_quota_limit(&*server.account(account_id).await?, quota) else {
        return Ok(true);
    };
    let used = server
        .registry()
        .query::<RegistryObjectCounter>(RegistryQuery::new(object_type).with_account(account_id))
        .await?
        .0;
    Ok(used < max)
}

fn prepare_page(
    access_token: &AccessToken,
    page: &mut BookingPage,
    old: Option<&BookingPage>,
    now: UTCDateTime,
    max_questions: usize,
) -> HookResult {
    let questions = page.form.questions.len();
    if questions > max_questions && old.is_none_or(|old| old.form.questions.len() < questions) {
        return Err(HookError::InvalidProperty(
            Property::Questions,
            "Too many questions for the server limit",
        ));
    }
    if has_duplicate(
        page.form
            .questions
            .values()
            .map(|question| question.key.as_str()),
    ) {
        return Err(HookError::InvalidProperty(
            Property::Questions,
            "Two questions use the same key; each question needs a unique key",
        ));
    }
    if has_duplicate(page.locations.values().map(location_key)) {
        return Err(HookError::InvalidProperty(
            Property::Locations,
            "Two locations use the same name; each location needs a unique name",
        ));
    }
    if has_duplicate(
        page.reminders
            .values()
            .map(|reminder| reminder.key.as_str()),
    ) {
        return Err(HookError::InvalidProperty(
            Property::Reminders,
            "Two reminders use the same key; each reminder needs a unique key",
        ));
    }
    page.slug.make_ascii_lowercase();
    if !is_valid_slug(&page.slug) {
        return Err(HookError::InvalidProperty(
            Property::Slug,
            "Slugs may contain lowercase letters, digits and dashes only",
        ));
    }
    let template_changed = old.is_none_or(|old| {
        old.is_template != page.is_template || old.assigned_account_ids != page.assigned_account_ids
    });
    if template_changed
        && (page.is_template || !page.assigned_account_ids.is_empty())
        && !access_token.has_permission(Permission::CalendarBookingManageTemplates)
    {
        return Err(HookError::Forbidden(Some(Property::IsTemplate)));
    }
    let publishes = page.enable && page.audience == BookingAudience::Anyone;
    if publishes
        && old.is_none_or(|old| !(old.enable && old.audience == BookingAudience::Anyone))
        && !access_token.has_permission(Permission::CalendarBookingPublish)
    {
        return Err(HookError::Forbidden(Some(Property::Enable)));
    }

    let owner_id = page.account_id;
    if let Some(reply) = page.host_reply.take() {
        let caller = Id::from(access_token.account_id());
        let Some(host) = page
            .hosts
            .values_mut()
            .find(|host| host.account_id == caller)
        else {
            return Err(HookError::Forbidden(Some(Property::HostReply)));
        };
        host.status = reply;
    }
    for host in page.hosts.values_mut() {
        let previous = old.and_then(|old| {
            old.hosts
                .values()
                .find(|existing| existing.account_id == host.account_id)
        });
        match previous {
            Some(previous) if host.status != previous.status => {
                let caller = Id::from(access_token.account_id());
                if host.account_id != caller {
                    host.status = previous.status;
                }
            }
            Some(_) => {}
            None => {
                host.status = if host.account_id == owner_id
                    || host.account_id == Id::from(access_token.account_id())
                {
                    BookingHostStatus::Accepted
                } else {
                    BookingHostStatus::Pending
                };
            }
        }
    }
    let host_ids = page.host_ids.inner_mut();
    host_ids.clear();
    host_ids.extend(page.hosts.values().map(|host| host.account_id));
    host_ids.sort_unstable();
    host_ids.dedup();

    for (name, link) in page.private_links.iter_mut() {
        if name.is_empty() || name.len() > MAX_PRIVATE_LINK_NAME {
            return Err(HookError::InvalidProperty(
                Property::PrivateLinks,
                "Private link names must be 1 to 64 bytes long",
            ));
        }
        match old.and_then(|old| old.private_links.get(name.as_str())) {
            Some(existing) => {
                link.created_at = existing.created_at;
                link.uses = existing.uses;
                link.generation = existing.generation;
            }
            None => {
                link.created_at = now;
                link.uses = 0;
                link.generation = u64::from(rng().random::<u32>());
            }
        }
        link.url = None;
    }

    match old {
        None => page.created_at = now,
        Some(old) => page.created_at = old.created_at,
    }
    Ok(())
}

async fn prepare_poll(
    server: &Server,
    access_token: &AccessToken,
    account_id: u32,
    poll: &mut Poll,
    previous: Option<(Id, &Poll)>,
    now: UTCDateTime,
) -> trc::Result<HookResult> {
    let old = previous.map(|(_, old)| old);
    if let Some(slug) = &mut poll.slug {
        slug.make_ascii_lowercase();
        if !is_valid_slug(slug) || slug == "u" || is_link_id(slug) {
            return Ok(Err(HookError::InvalidProperty(
                Property::Slug,
                "Slugs may contain lowercase letters, digits and dashes only",
            )));
        }
    }
    if poll.participation == PollParticipation::OpenLink
        && old.is_none_or(|old| old.participation != PollParticipation::OpenLink)
        && !access_token.has_permission(Permission::CalendarPollPublicLink)
    {
        return Ok(Err(HookError::Forbidden(Some(Property::Participation))));
    }
    match old {
        None => {
            let Some(domain_id) = server.account(account_id).await?.domain_id() else {
                return Ok(Err(HookError::InvalidProperty(
                    Property::DomainId,
                    "The account has no email domain",
                )));
            };
            poll.domain_id = Id::from(domain_id);
            poll.link_id = new_link_id();
            poll.created_at = now;
            if poll.status != PollStatus::Open {
                return Ok(Err(HookError::InvalidProperty(
                    Property::Status,
                    "New polls must be open",
                )));
            }
        }
        Some(old) => {
            poll.domain_id = old.domain_id;
            poll.link_id = old.link_id.clone();
            poll.created_at = old.created_at;
            if poll.status != old.status && poll.status_message == old.status_message {
                poll.status_message = None;
            }
        }
    }
    Ok(Scheduler(server)
        .prepare_poll_change(previous, poll, Some(account_id), now.timestamp())
        .await?
        .map_err(|fault| match fault.refusal {
            Some(refusal) => HookError::Refused(fault.description, refusal),
            None => HookError::InvalidProperty(fault.property, fault.description),
        }))
}

pub async fn after_create(server: &Server, id: Id, object: &ObjectInner) {
    match object {
        ObjectInner::Booking(booking) => {
            trc::event!(
                Scheduling(trc::SchedulingEvent::BookingCreated),
                AccountId = booking.account_id.document_id(),
                Id = id.id(),
            );
            Box::pin(Scheduler(server).finish_host_booking(id)).await;
        }
        ObjectInner::BookingPage(page) => {
            if page.is_template {
                Box::pin(Scheduler(server).sync_template(id, Some(page))).await;
            } else if page.enable {
                Box::pin(Scheduler(server).ensure_profile(page.account_id)).await;
            }
        }
        ObjectInner::Poll(poll) => {
            Box::pin(Scheduler(server).after_poll_create(id, poll)).await;
        }
        ObjectInner::PollResponse(response) => {
            Box::pin(Scheduler(server).after_response_create(id, response)).await;
        }
        _ => {}
    }
}

pub async fn prepare_destroy(
    server: &Server,
    id: Id,
    object: &ObjectInner,
) -> trc::Result<HookResult> {
    if let ObjectInner::BookingPage(page) = object
        && !page.is_template
        && Box::pin(Scheduler(server).has_upcoming_bookings(id)).await?
    {
        return Ok(Err(HookError::Blocked(
            "Booking pages with upcoming bookings cannot be deleted until those bookings are cancelled; turn the page off to stop new bookings",
        )));
    }
    if let ObjectInner::Poll(poll) = object
        && poll.status == PollStatus::Scheduled
    {
        return Ok(Err(HookError::InvalidProperty(
            Property::Status,
            "Scheduled polls must be cancelled before they can be deleted",
        )));
    }
    if let ObjectInner::PollResponse(response) = object
        && let Some(poll) = server
            .registry()
            .get(ObjectId::new(ObjectType::Poll, response.poll_id))
            .await?
        && let ObjectInner::Poll(poll) = &poll.inner
        && !matches!(poll.status, PollStatus::Open | PollStatus::Closed)
    {
        return Ok(Err(HookError::InvalidProperty(
            Property::Status,
            "Responses can only be removed while the poll is open or closed",
        )));
    }
    Ok(Ok(()))
}

pub async fn after_destroy(server: &Server, id: Id, object: &ObjectInner) {
    match object {
        ObjectInner::BookingPage(page) if page.is_template => {
            Box::pin(Scheduler(server).sync_template(id, None)).await;
        }
        ObjectInner::Poll(poll) => {
            trc::event!(
                Scheduling(trc::SchedulingEvent::PollChanged),
                AccountId = poll.account_id.document_id(),
                Id = id.id(),
                Details = "deleted",
            );
            if let Err(err) = Box::pin(Scheduler(server).delete_poll_responses(id)).await {
                trc::error!(err.id(id.id()).caused_by(trc::location!()));
            }
        }
        ObjectInner::PollResponse(response) => {
            Box::pin(Scheduler(server).after_response_destroy(id, response)).await;
        }
        _ => {}
    }
}

pub async fn refresh(server: &Server, id: Id, object: &mut Object) -> trc::Result<()> {
    let Object {
        inner: ObjectInner::Booking(booking),
        revision,
    } = object
    else {
        return Ok(());
    };
    if booking.page_id.is_none() || booking.event_id.is_none() {
        return Ok(());
    }
    if !matches!(
        booking.status,
        BookingStatus::Confirmed
            | BookingStatus::RescheduleRequested
            | BookingStatus::AwaitingApproval
    ) {
        return Ok(());
    }
    let booking: &mut Booking = booking;
    let reconciled = Scheduler(server)
        .reconcile_booking(
            Loaded {
                id,
                revision: *revision,
                object: std::mem::take(booking),
            },
            None,
            now(),
            BookingLease::Acquire,
        )
        .await?;
    *booking = reconciled.object;
    *revision = reconciled.revision;
    Ok(())
}

pub async fn after_update(server: &Server, id: Id, old: &ObjectInner, new: &ObjectInner) {
    match (old, new) {
        (ObjectInner::Booking(old), ObjectInner::Booking(new)) => {
            Box::pin(Scheduler(server).finish_host_change(id, old, new)).await;
        }
        (ObjectInner::BookingPage(old), ObjectInner::BookingPage(new)) => {
            if (old.is_template || new.is_template) && needs_sync(old, new) {
                Box::pin(Scheduler(server).sync_template(id, Some(new))).await;
            }
            if !new.is_template && new.enable && (!old.enable || old.is_template) {
                Box::pin(Scheduler(server).ensure_profile(new.account_id)).await;
            }
        }
        (ObjectInner::Poll(old), ObjectInner::Poll(new)) => {
            Box::pin(Scheduler(server).after_poll_update(id, old, new)).await;
        }
        (ObjectInner::PollResponse(old), ObjectInner::PollResponse(new)) => {
            Box::pin(Scheduler(server).after_response_update(old, new)).await;
        }
        _ => {}
    }
}

pub async fn purge_expired(server: &Server) -> trc::Result<()> {
    let now = now();
    for object_type in [ObjectType::Booking, ObjectType::Poll] {
        let mut skipped = 0u64;
        loop {
            let ids = server
                .registry()
                .query::<Vec<Id>>(
                    RegistryQuery::new(object_type)
                        .less_than(Property::PurgeAt, now)
                        .with_index_start(skipped)
                        .with_limit(PURGE_BATCH),
                )
                .await?;
            let fetched = ids.len();
            for id in ids {
                if object_type == ObjectType::Poll
                    && let Err(err) = Box::pin(Scheduler(server).delete_poll_responses(id)).await
                {
                    trc::error!(err.id(id.id()).caused_by(trc::location!()));
                }
                if !purge_object(server, ObjectId::new(object_type, id)).await? {
                    skipped += 1;
                }
            }
            if fetched < PURGE_BATCH {
                break;
            }
        }
    }
    Ok(())
}

pub async fn purge_account(server: &Server, account_id: u32) -> trc::Result<()> {
    let account = Id::from(account_id);
    let registry = server.registry();
    let now = now() as i64;
    for object_id in registry
        .linked_objects(ObjectId::new(ObjectType::Account, account))
        .await?
    {
        if !is_scheduling_type(object_id.object()) {
            continue;
        }
        let Some(object) = registry.get(object_id).await? else {
            continue;
        };
        let result = if object.inner.account_id() == Some(account) {
            if let ObjectInner::PollResponse(response) = &object.inner
                && !response.held_events.is_empty()
            {
                Box::pin(Scheduler(server).drop_holds(response)).await;
            }
            if let ObjectInner::Booking(booking) = &object.inner {
                Box::pin(drop_foreign_event(server, account, booking, now)).await;
            }
            registry
                .write(RegistryWrite::Delete {
                    object_id,
                    object: Some(&object),
                    allowed_orphan_types: SCHEDULING_TYPES,
                })
                .await
        } else {
            let mut updated = object.clone();
            if !strip_account(&mut updated.inner, account) {
                continue;
            }
            registry
                .write(RegistryWrite::update(object_id.id(), &updated, &object))
                .await
        };
        match result {
            Ok(RegistryWriteResult::Success(_)) => {
                if let ObjectInner::BookingPage(page) = &object.inner
                    && page.is_template
                    && page.account_id == account
                {
                    Box::pin(Scheduler(server).sync_template(object_id.id(), None)).await;
                }
            }
            Ok(result) => {
                trc::event!(
                    Scheduling(trc::SchedulingEvent::RequestRefused),
                    AccountId = account_id,
                    Id = object_id.id().id(),
                    Details = "Failed to remove deleted account from scheduling object",
                    Reason = result.to_string(),
                );
            }
            Err(err) => {
                trc::error!(err.caused_by(trc::location!()).account_id(account_id));
            }
        }
    }
    match registry
        .write(RegistryWrite::Delete {
            object_id: ObjectId::new(ObjectType::BookingProfile, account),
            object: None,
            allowed_orphan_types: SCHEDULING_TYPES,
        })
        .await
    {
        Ok(RegistryWriteResult::Success(_) | RegistryWriteResult::NotFound { .. }) => {}
        Ok(result) => {
            trc::event!(
                Scheduling(trc::SchedulingEvent::RequestRefused),
                AccountId = account_id,
                Details = "Failed to remove the booking profile of a deleted account",
                Reason = result.to_string(),
            );
        }
        Err(err) => {
            trc::error!(err.caused_by(trc::location!()).account_id(account_id));
        }
    }
    Ok(())
}

async fn drop_foreign_event(server: &Server, account: Id, booking: &Booking, now: i64) {
    if !matches!(
        booking.status,
        BookingStatus::Confirmed
            | BookingStatus::RescheduleRequested
            | BookingStatus::AwaitingApproval
    ) || booking.end.timestamp() <= now
    {
        return;
    }
    let (Some(event_account), Some(calendar_id), Some(event_id)) = (
        booking.event_account_id,
        booking.calendar_id,
        booking.event_id,
    ) else {
        return;
    };
    if event_account == account {
        return;
    }
    if let Err(err) = Scheduler(server)
        .delete_event(
            event_account.document_id(),
            calendar_id.document_id(),
            event_id.document_id(),
            if booking.status == BookingStatus::AwaitingApproval {
                ItipMode::Suppress
            } else {
                ItipMode::Send
            },
            &[],
        )
        .await
    {
        trc::error!(
            err.caused_by(trc::location!())
                .account_id(account.document_id())
        );
    }
}

fn strip_account(inner: &mut ObjectInner, account: Id) -> bool {
    let mut changed = false;
    let mut strip = |ids: &mut Map<Id>| {
        let ids = ids.inner_mut();
        let len = ids.len();
        ids.retain(|id| *id != account);
        changed |= ids.len() != len;
    };
    match inner {
        ObjectInner::BookingPage(page) => {
            strip(&mut page.host_ids);
            strip(&mut page.resource_ids);
            strip(&mut page.assigned_account_ids);
            let hosts = &mut page.hosts.inner_mut().inner;
            let len = hosts.len();
            hosts.retain(|host| host.value.account_id != account);
            changed |= hosts.len() != len;
        }
        ObjectInner::Booking(booking) => {
            strip(&mut booking.host_ids);
            strip(&mut booking.resource_ids);
        }
        ObjectInner::Poll(poll) => strip(&mut poll.co_host_ids),
        ObjectInner::PollResponse(response) if response.principal_id == Some(account) => {
            response.principal_id = None;
            changed = true;
        }
        _ => {}
    }
    changed
}

async fn purge_object(server: &Server, object_id: ObjectId) -> trc::Result<bool> {
    #[cfg(stalwart_tests)]
    if object_id.id().id() == PURGE_REFUSED.load(Ordering::Relaxed) {
        return Ok(false);
    }
    let Some(object) = server.registry().get(object_id).await? else {
        return Ok(false);
    };
    match server
        .registry()
        .write(RegistryWrite::delete_object(object_id, &object))
        .await
    {
        Ok(RegistryWriteResult::Success(_)) => Ok(true),
        Ok(result) => {
            trc::event!(
                Scheduling(trc::SchedulingEvent::RequestRefused),
                Id = object_id.id().id(),
                Details = "Failed to purge expired scheduling object",
                Reason = result.to_string(),
            );
            Ok(false)
        }
        Err(err) => {
            trc::error!(err.caused_by(trc::location!()));
            Ok(false)
        }
    }
}

pub struct SchedulingCaches<'x> {
    pub sites: SiteCache,
    pub zones: ZoneCache,
    pub access: SharedAccessCache<'x>,
}

impl<'x> SchedulingCaches<'x> {
    pub fn new(access_token: &'x AccessToken) -> Self {
        SchedulingCaches {
            sites: SiteCache::default(),
            zones: ZoneCache::default(),
            access: SharedAccessCache::new(access_token),
        }
    }
}

#[derive(Default)]
pub struct SiteCache {
    sites: VecMap<u32, Option<(String, Site)>>,
    profiles: VecMap<Id, Option<(u32, String)>>,
}

impl SiteCache {
    pub async fn poll_url(&mut self, server: &Server, poll: &Poll) -> trc::Result<Option<String>> {
        Ok(
            cached_site(&mut self.sites, server, poll.domain_id.document_id())
                .await?
                .map(|(base_url, site)| site.poll_url(base_url, poll)),
        )
    }

    async fn response_url(
        &mut self,
        server: &Server,
        id: Id,
        response: &PollResponse,
        access: &mut SharedAccessCache<'_>,
    ) -> trc::Result<Option<String>> {
        let Some(poll) = access.poll(server, response.poll_id).await? else {
            return Ok(None);
        };
        let Some(token) = Scheduler(server).edit_token(response.poll_id, id, response.generation)
        else {
            return Ok(None);
        };
        Ok(cached_site(&mut self.sites, server, poll.domain_id)
            .await?
            .map(|(base_url, _)| format!("{base_url}/poll/{}#t={token}", poll.link_id)))
    }

    pub async fn link_url(
        &mut self,
        server: &Server,
        id: Id,
        link: &CalendarLink,
    ) -> trc::Result<String> {
        let domain_id = server
            .try_account(link.account_id.document_id())
            .await?
            .and_then(|account| account.domain_id());
        let site = match domain_id {
            Some(domain_id) => cached_site(&mut self.sites, server, domain_id).await?,
            None => None,
        };
        let base_url = site.map_or(
            server.core.groupware.scheduling.public_url.as_str(),
            |(base_url, _)| base_url.as_str(),
        );
        Ok(format!(
            "{base_url}{FEED_PATH}{id}-{}{FEED_EXTENSION}",
            link.secret
        ))
    }

    pub async fn profile_url(
        &mut self,
        server: &Server,
        profile: &BookingProfile,
    ) -> trc::Result<Option<String>> {
        let Some(slug) = profile.slug.as_deref() else {
            return Ok(None);
        };
        Ok(
            cached_site(&mut self.sites, server, profile.domain_id.document_id())
                .await?
                .map(|(base_url, site)| format!("{base_url}{}", site.profile_path(slug))),
        )
    }

    pub async fn page_url(
        &mut self,
        server: &Server,
        page: &BookingPage,
    ) -> trc::Result<Option<String>> {
        if !self.profiles.contains_key(&page.account_id) {
            let profile = Scheduler(server)
                .profile_of_account(page.account_id)
                .await?
                .and_then(|profile| {
                    profile
                        .object
                        .slug
                        .map(|slug| (profile.object.domain_id.document_id(), slug))
                });
            self.profiles.append(page.account_id, profile);
        }
        let Some((domain_id, profile_slug)) =
            self.profiles.get(&page.account_id).and_then(Option::as_ref)
        else {
            return Ok(None);
        };
        Ok(cached_site(&mut self.sites, server, *domain_id)
            .await?
            .map(|(base_url, site)| {
                format!("{base_url}{}", site.page_path(profile_slug, &page.slug))
            }))
    }
}

#[derive(Default)]
pub struct ZoneCache {
    accounts: VecMap<Id, Option<&'static str>>,
    pages: VecMap<Id, Option<&'static str>>,
    profiles: VecMap<Id, Option<BookingProfile>>,
}

impl ZoneCache {
    pub async fn poll_zone(
        &mut self,
        server: &Server,
        poll: &Poll,
    ) -> trc::Result<Option<&'static str>> {
        match poll.time_zone {
            Some(zone) => Ok(zone.resolve_tz().iana_name()),
            None => self.account_zone(server, poll.account_id).await,
        }
    }

    pub async fn page_zone(
        &mut self,
        server: &Server,
        id: Id,
        page: &BookingPage,
    ) -> trc::Result<Option<&'static str>> {
        if let Some(zone) = self.pages.get(&id) {
            return Ok(*zone);
        }
        let zone = self.resolve_page_zone(server, page).await?;
        self.pages.append(id, zone);
        Ok(zone)
    }

    pub async fn booking_zone(
        &mut self,
        server: &Server,
        booking: &Booking,
    ) -> trc::Result<Option<&'static str>> {
        let Some(page_id) = booking.page_id else {
            return self.account_zone(server, booking.account_id).await;
        };
        if let Some(zone) = self.pages.get(&page_id) {
            return Ok(*zone);
        }
        let zone = match Scheduler(server).load::<BookingPage>(page_id).await? {
            Some(page) => self.resolve_page_zone(server, &page.object).await?,
            None => self.account_zone(server, booking.account_id).await?,
        };
        self.pages.append(page_id, zone);
        Ok(zone)
    }

    pub async fn schedule_names(
        &mut self,
        server: &Server,
        owner: Id,
    ) -> trc::Result<impl Iterator<Item = &str>> {
        Ok(self
            .profile(server, owner)
            .await?
            .into_iter()
            .flat_map(|profile| profile.schedules.keys().map(String::as_str)))
    }

    async fn profile(
        &mut self,
        server: &Server,
        owner: Id,
    ) -> trc::Result<Option<&BookingProfile>> {
        if !self.profiles.contains_key(&owner) {
            let profile = Scheduler(server)
                .profile_of_account(owner)
                .await?
                .map(|profile| profile.object);
            self.profiles.append(owner, profile);
        }
        Ok(self.profiles.get(&owner).and_then(Option::as_ref))
    }

    async fn resolve_page_zone(
        &mut self,
        server: &Server,
        page: &BookingPage,
    ) -> trc::Result<Option<&'static str>> {
        let scheduler = Scheduler(server);
        match self.profile(server, page.account_id).await? {
            Some(profile) => scheduler
                .page_tz(profile, page)
                .await
                .map(|tz| tz.iana_name()),
            None => self.account_zone(server, page.account_id).await,
        }
    }

    async fn account_zone(
        &mut self,
        server: &Server,
        account_id: Id,
    ) -> trc::Result<Option<&'static str>> {
        if let Some(zone) = self.accounts.get(&account_id) {
            return Ok(*zone);
        }
        let zone = server
            .account_time_zone(account_id.document_id())
            .await
            .caused_by(trc::location!())?
            .resolve_tz()
            .iana_name();
        self.accounts.append(account_id, zone);
        Ok(zone)
    }
}

async fn cached_site<'x>(
    sites: &'x mut VecMap<u32, Option<(String, Site)>>,
    server: &Server,
    domain_id: u32,
) -> trc::Result<Option<&'x (String, Site)>> {
    if !sites.contains_key(&domain_id) {
        let site = Scheduler(server).email_site(domain_id).await?;
        sites.append(domain_id, site);
    }
    Ok(sites.get(&domain_id).and_then(Option::as_ref))
}

pub async fn fill_urls(
    server: &Server,
    id: Id,
    inner: &mut ObjectInner,
    sites: &mut SiteCache,
    access: &mut SharedAccessCache<'_>,
) -> trc::Result<()> {
    let Some(cipher) = server.core.groupware.scheduling.link_cipher.as_ref() else {
        return Ok(());
    };
    let page = match inner {
        ObjectInner::BookingPage(page) => page,
        ObjectInner::PollResponse(response) => {
            response.url = sites.response_url(server, id, response, access).await?;
            return Ok(());
        }
        _ => return Ok(()),
    };
    if page.private_links.is_empty() {
        return Ok(());
    }
    let Some(page_url) = sites.page_url(server, page).await? else {
        return Ok(());
    };
    for (name, link) in page.private_links.iter_mut() {
        link.url = LinkToken::PrivateLink(PrivateLinkClaim {
            page_id: id.id(),
            name: name.clone(),
            created_at: u64::try_from(link.created_at.timestamp()).unwrap_or_default(),
            generation: link.generation,
        })
        .encode(cipher)
        .map(|token| format!("{page_url}#l={token}"));
    }
    Ok(())
}

pub fn new_link_id() -> String {
    rng()
        .sample_iter(Alphanumeric)
        .map(|ch| char::from(ch.to_ascii_lowercase()))
        .take(LINK_ID_LEN)
        .collect()
}

fn has_duplicate<'x>(keys: impl Iterator<Item = &'x str>) -> bool {
    let mut seen: Vec<&str> = Vec::with_capacity(keys.size_hint().0);
    for key in keys {
        if seen.contains(&key) {
            return true;
        }
        seen.push(key);
    }
    false
}

pub(crate) fn is_valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && !slug.starts_with('-')
        && !slug.ends_with('-')
        && slug
            .bytes()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == b'-')
}
