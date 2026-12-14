/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Scheduler,
    registry::{HookError, UNKNOWN_CALENDAR, UNKNOWN_SCHEDULE, is_valid_slug},
};
use common::Server;
use registry::{
    schema::{
        prelude::{Object, ObjectInner, ObjectType, Property},
        structs::BookingProfile,
    },
    types::datetime::UTCDateTime,
};
use std::fmt::Write;
use store::{
    rand::{RngExt, rng},
    registry::{
        RegistryQuery,
        write::{RegistryWrite, RegistryWriteResult},
    },
};
use trc::AddContext;
use types::id::Id;

const MAX_PREVIOUS_SLUGS: usize = 5;
const MAX_SLUG_LEN: usize = 64;
const MIN_SLUG_LEN: usize = 2;
const SLUG_SUFFIX_MIN: u32 = 1000;
const SLUG_SUFFIX_MAX: u32 = 10000;
const SLUG_SUFFIX_LEN: usize = 5;
const SLUG_ATTEMPTS: usize = 5;
const FALLBACK_SLUG: &str = "booking";
const MAX_SCHEDULE_NAME_LEN: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountProfile {
    pub profile: BookingProfile,
    pub revision: Option<u64>,
}

#[derive(Debug)]
pub enum ProfileWriteError {
    Hook(HookError),
    Write(RegistryWriteResult),
}

enum SlugSource {
    Requested,
    Default(String),
}

pub async fn account_profile(server: &Server, owner: Id) -> trc::Result<Option<AccountProfile>> {
    if let Some(stored) = Scheduler(server).profile_of_account(owner).await? {
        return Ok(Some(AccountProfile {
            profile: stored.object,
            revision: Some(stored.revision),
        }));
    }
    Ok(server
        .try_account(owner.document_id())
        .await
        .caused_by(trc::location!())?
        .filter(|account| account.resource_kind().is_none())
        .and_then(|account| account.domain_id())
        .map(|domain_id| AccountProfile {
            profile: BookingProfile {
                domain_id: Id::from(domain_id),
                ..Default::default()
            },
            revision: None,
        }))
}

pub async fn write_profile(
    server: &Server,
    owner: Id,
    mut profile: BookingProfile,
    current: AccountProfile,
) -> trc::Result<Result<BookingProfile, ProfileWriteError>> {
    let old = current.revision.map(|_| &current.profile);
    profile.domain_id = current.profile.domain_id;
    let now = UTCDateTime::now();
    let source = match prepare_profile(server, owner, &mut profile, old, now).await? {
        Ok(source) => source,
        Err(err) => return Ok(Err(ProfileWriteError::Hook(err))),
    };
    let old_object = current
        .revision
        .map(|revision| Object::with_revision(current.profile.into(), revision));
    Scheduler(server)
        .store_profile(owner, profile, old_object.as_ref(), source, now)
        .await
}

async fn prepare_profile(
    server: &Server,
    owner: Id,
    profile: &mut BookingProfile,
    old: Option<&BookingProfile>,
    now: UTCDateTime,
) -> trc::Result<Result<SlugSource, HookError>> {
    if profile
        .schedules
        .keys()
        .any(|name| !is_valid_schedule_name(name))
    {
        return Ok(Err(HookError::InvalidProperty(
            Property::Schedules,
            "Schedule names must be 1 to 64 characters, without control characters or surrounding spaces",
        )));
    }
    if profile
        .default_schedule
        .as_deref()
        .is_some_and(|name| profile.schedules.get(name).is_none())
    {
        return Ok(Err(HookError::InvalidProperty(
            Property::DefaultSchedule,
            UNKNOWN_SCHEDULE,
        )));
    }
    if let Some(calendar_id) = profile.calendar_id
        && old.is_none_or(|old| old.calendar_id != Some(calendar_id))
        && !Scheduler(server).has_calendar(owner, calendar_id).await?
    {
        return Ok(Err(HookError::InvalidProperty(
            Property::CalendarId,
            UNKNOWN_CALENDAR,
        )));
    }
    let old_slug = old.and_then(|old| old.slug.as_deref());
    let source = match (profile.slug.as_mut(), old_slug) {
        (Some(slug), _) => {
            slug.make_ascii_lowercase();
            if !is_valid_slug(slug) || matches!(slug.as_str(), "m" | "v") {
                return Ok(Err(HookError::InvalidProperty(
                    Property::Slug,
                    "Slugs may contain lowercase letters, digits and dashes only",
                )));
            }
            SlugSource::Requested
        }
        (None, Some(_)) => {
            return Ok(Err(HookError::InvalidProperty(
                Property::Slug,
                "The link name cannot be removed",
            )));
        }
        (None, None) => SlugSource::Default(default_slug_base(server, owner).await?),
    };
    if let Some(old) = old
        && let (Some(old_slug), Some(slug)) = (old.slug.as_ref(), profile.slug.as_ref())
        && old_slug != slug
    {
        let grace = i64::try_from(server.core.groupware.scheduling.booking.slug_grace_period)
            .unwrap_or(i64::MAX);
        let previous = profile.previous_slugs.inner_mut();
        if old
            .slug_changed_at
            .is_none_or(|changed| changed.timestamp().saturating_add(grace) <= now.timestamp())
        {
            previous.clear();
        }
        previous.retain(|previous| previous != slug && previous != old_slug);
        previous.push(old_slug.clone());
        if previous.len() > MAX_PREVIOUS_SLUGS {
            previous.remove(0);
        }
        profile.slug_changed_at = Some(now);
    }
    if let (SlugSource::Requested, Some(slug)) = (&source, profile.slug.as_deref())
        && old_slug != Some(slug)
        && slug_redirects_elsewhere(server, owner, profile.domain_id, slug, now).await?
    {
        return Ok(Err(HookError::InvalidProperty(
            Property::Slug,
            "This slug still redirects to another profile",
        )));
    }
    Ok(Ok(source))
}

impl Scheduler<'_> {
    pub(crate) async fn ensure_profile(&self, owner: Id) {
        if let Err(err) = self.ensure_profile_inner(owner).await
            && !matches!(
                account_profile(self.0, owner).await,
                Ok(Some(AccountProfile {
                    revision: Some(_),
                    ..
                }))
            )
        {
            trc::error!(
                err.account_id(owner.document_id())
                    .details("Failed to create the booking profile")
                    .caused_by(trc::location!())
            );
        }
    }

    async fn ensure_profile_inner(&self, owner: Id) -> trc::Result<()> {
        let Some(current) = account_profile(self.0, owner).await? else {
            return Ok(());
        };
        if current.revision.is_some() {
            return Ok(());
        }
        let profile = BookingProfile {
            enable: true,
            ..current.profile
        };
        let base = default_slug_base(self.0, owner).await?;
        match self
            .store_profile(
                owner,
                profile,
                None,
                SlugSource::Default(base),
                UTCDateTime::now(),
            )
            .await?
        {
            Ok(_) => Ok(()),
            Err(ProfileWriteError::Write(result)) => {
                Err(trc::EventType::Registry(trc::RegistryEvent::WriteError)
                    .into_err()
                    .reason(result)
                    .caused_by(trc::location!()))
            }
            Err(ProfileWriteError::Hook(_)) => {
                Err(trc::EventType::Registry(trc::RegistryEvent::WriteError)
                    .into_err()
                    .details("No free link name for the booking profile")
                    .caused_by(trc::location!()))
            }
        }
    }

    async fn store_profile(
        &self,
        owner: Id,
        profile: BookingProfile,
        old_object: Option<&Object>,
        source: SlugSource,
        now: UTCDateTime,
    ) -> trc::Result<Result<BookingProfile, ProfileWriteError>> {
        let mut object = Object::new(profile.into());
        let attempts = match source {
            SlugSource::Requested => 1,
            SlugSource::Default(_) => SLUG_ATTEMPTS,
        };
        for attempt in 0..attempts {
            if let (SlugSource::Default(base), ObjectInner::BookingProfile(profile)) =
                (&source, &mut object.inner)
            {
                let slug = default_slug(base, attempt);
                if slug_redirects_elsewhere(self.0, owner, profile.domain_id, &slug, now).await? {
                    continue;
                }
                profile.slug = Some(slug);
            }
            let write = match old_object {
                Some(old_object) => RegistryWrite::Update {
                    object: &object,
                    id: owner,
                    old_object,
                },
                None => RegistryWrite::Insert {
                    object: &object,
                    id: Some(owner),
                },
            };
            match self
                .registry()
                .write(write)
                .await
                .caused_by(trc::location!())?
            {
                RegistryWriteResult::Success(_) => {
                    return Ok(Ok(BookingProfile::from(object)));
                }
                RegistryWriteResult::PrimaryKeyConflict {
                    property: Property::BookingSlug,
                    ..
                } if attempt + 1 < attempts => {}
                result => return Ok(Err(ProfileWriteError::Write(result))),
            }
        }
        Ok(Err(ProfileWriteError::Hook(HookError::InvalidProperty(
            Property::Slug,
            "No free link name is available; choose one",
        ))))
    }
}

async fn default_slug_base(server: &Server, owner: Id) -> trc::Result<String> {
    let account = server
        .try_account(owner.document_id())
        .await
        .caused_by(trc::location!())?;
    Ok(slug_base(
        account
            .as_deref()
            .and_then(|account| account.addresses.first())
            .map_or("", |address| address.local_part.as_str()),
    ))
}

fn slug_base(local_part: &str) -> String {
    let max_len = MAX_SLUG_LEN - SLUG_SUFFIX_LEN;
    let mut slug = String::with_capacity(local_part.len().min(max_len));
    for ch in local_part.bytes() {
        if slug.len() >= max_len {
            break;
        }
        let ch = ch.to_ascii_lowercase();
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            slug.push(char::from(ch));
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        slug.push_str(FALLBACK_SLUG);
    }
    slug
}

fn is_valid_schedule_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_SCHEDULE_NAME_LEN
        && name.trim() == name
        && !name.chars().any(char::is_control)
}

fn default_slug(base: &str, attempt: usize) -> String {
    if attempt == 0 && base.len() >= MIN_SLUG_LEN {
        return base.to_string();
    }
    let mut slug = String::with_capacity(base.len() + SLUG_SUFFIX_LEN);
    let _ = write!(
        slug,
        "{base}-{}",
        rng().random_range(SLUG_SUFFIX_MIN..SLUG_SUFFIX_MAX)
    );
    slug
}

async fn slug_redirects_elsewhere(
    server: &Server,
    owner: Id,
    domain_id: Id,
    slug: &str,
    now: UTCDateTime,
) -> trc::Result<bool> {
    let ids = server
        .registry()
        .query::<Vec<Id>>(
            RegistryQuery::new(ObjectType::BookingProfile)
                .equal(Property::PreviousSlugs, slug)
                .equal(Property::DomainId, domain_id.id()),
        )
        .await?;
    let grace = i64::try_from(server.core.groupware.scheduling.booking.slug_grace_period)
        .unwrap_or(i64::MAX);
    for id in ids {
        if id != owner
            && let Some(other) = Scheduler(server).load::<BookingProfile>(id).await?
            && other
                .object
                .previous_slugs
                .iter()
                .any(|previous| previous == slug)
            && other
                .object
                .slug_changed_at
                .is_some_and(|changed| changed.timestamp().saturating_add(grace) > now.timestamp())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/scheduling/src/booking/profile/tests.rs"]
mod tests;
