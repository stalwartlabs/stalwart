/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{
    mapping::{RegistryGetResponse, RegistrySetResponse},
    set::{map_scheduling_hook, map_write_error},
};
use jmap_proto::error::set::SetError;
use jmap_tools::{JsonPointer, JsonPointerItem, Key, Map};
use registry::{
    jmap::{IntoValue, JmapValue, JsonPointerPatch, RegistryJsonPatch},
    schema::{prelude::Property, structs::BookingProfile},
    types::datetime::UTCDateTime,
};
use scheduling::{
    booking::profile::{ProfileWriteError, account_profile, write_profile},
    registry::{SharedAccess, SharedAccessCache, SiteCache, may_manage_bookings},
};
use types::id::Id;

pub(crate) async fn booking_profile_get(
    mut get: RegistryGetResponse<'_>,
) -> trc::Result<RegistryGetResponse<'_>> {
    let server = get.server;
    let account = Id::from(get.account_id);
    let ids = get.ids.take().unwrap_or_else(|| vec![Id::singleton()]);
    let mut access = SharedAccessCache::new(get.access_token);
    let mut sites = SiteCache::default();
    let grace = i64::try_from(server.core.groupware.scheduling.booking.slug_grace_period)
        .unwrap_or(i64::MAX);
    let now = UTCDateTime::now().timestamp();
    for id in ids {
        if !id.is_singleton() {
            get.not_found(id);
            continue;
        }
        let shared = access.profile_access(server, account).await?;
        if shared == SharedAccess::None && !may_manage_bookings(get.access_token, get.account_id) {
            get.not_found(id);
            continue;
        }
        let Some(current) = account_profile(server, account).await? else {
            get.not_found(id);
            continue;
        };
        if shared == SharedAccess::None {
            if access
                .manages_profile(
                    server,
                    account,
                    current.revision.is_some().then_some(&current.profile),
                )
                .await?
            {
                let names = schedule_names(&current.profile);
                let mut record = Map::with_capacity(1);
                record.insert_unchecked(Property::ScheduleNames, JmapValue::Array(names));
                get.insert(id, JmapValue::Object(record));
            } else {
                get.not_found(id);
            }
            continue;
        }
        let url = if get.properties.is_empty() || get.properties.contains(&Property::Url) {
            sites.profile_url(server, &current.profile).await?
        } else {
            None
        };
        let schedule_names = if get.properties.contains(&Property::ScheduleNames) {
            schedule_names(&current.profile)
        } else {
            Vec::new()
        };
        let redirects_until = current
            .profile
            .slug_changed_at
            .filter(|_| !current.profile.previous_slugs.is_empty())
            .map(|changed| UTCDateTime::from_timestamp(changed.timestamp().saturating_add(grace)))
            .filter(|until| until.timestamp() > now);
        let mut value = current.profile.into_value();
        if let JmapValue::Object(obj) = &mut value {
            if let Some(url) = url {
                obj.insert_unchecked(Property::Url, JmapValue::Str(url.into()));
            }
            if get.properties.contains(&Property::ScheduleNames) {
                obj.insert_unchecked(Property::ScheduleNames, JmapValue::Array(schedule_names));
            }
            obj.insert_unchecked(
                Property::SlugRedirectsUntil,
                redirects_until.map_or(JmapValue::Null, IntoValue::into_value),
            );
        }
        get.insert(id, value);
    }
    Ok(get)
}

pub(crate) async fn booking_profile_set(
    mut set: RegistrySetResponse<'_>,
) -> trc::Result<RegistrySetResponse<'_>> {
    set.fail_all_create("The booking profile cannot be created; update it instead");
    set.fail_all_destroy(
        "The booking profile cannot be deleted; set enable to false to unpublish it",
    );
    let server = set.server;
    let account = Id::from(set.account_id);
    'outer: for (id, value) in set.update.drain(..) {
        let Some(current) = account_profile(server, account).await? else {
            set.response.not_updated.append(id, SetError::not_found());
            continue;
        };

        let mut profile = current.profile.clone();
        for (key, value) in value.into_expanded_object() {
            let ptr = match &key {
                Key::Property(property) => {
                    JsonPointer::new(vec![JsonPointerItem::Key(Key::Property(*property))])
                }
                Key::Borrowed(other) => JsonPointer::parse(other),
                Key::Owned(other) => JsonPointer::parse(other),
            };
            if let Err(err) = profile.patch(JsonPointerPatch::new(&ptr).with_create(false), value) {
                set.response.not_updated.append(id, err.into());
                continue 'outer;
            }
        }
        if profile == current.profile {
            set.response.updated.append(id, None);
            continue;
        }

        let is_first_save = current.revision.is_none();
        match write_profile(server, account, profile, current).await? {
            Ok(saved) => {
                let changes = if is_first_save {
                    let mut changes = Map::with_capacity(1);
                    changes.insert_unchecked(
                        Property::Slug,
                        saved
                            .slug
                            .map_or(JmapValue::Null, |slug| JmapValue::Str(slug.into())),
                    );
                    Some(JmapValue::Object(changes))
                } else {
                    None
                };
                set.response.updated.append(id, changes);
            }
            Err(ProfileWriteError::Hook(err)) => {
                if let Err(err) = map_scheduling_hook(Err(err)) {
                    set.response.not_updated.append(id, err);
                }
            }
            Err(ProfileWriteError::Write(result)) => {
                set.response.not_updated.append(id, map_write_error(result));
            }
        }
    }
    Ok(set)
}

fn schedule_names(profile: &BookingProfile) -> Vec<JmapValue<'static>> {
    profile
        .schedules
        .keys()
        .map(|name| JmapValue::Str(name.clone().into()))
        .collect()
}
