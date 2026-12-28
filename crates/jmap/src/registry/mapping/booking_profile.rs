/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::set::{RecordOutcome, SetFailure},
    registry::{
        error::IntoWritten,
        mapping::{RegistryGetResponse, RegistrySetResponse},
        patch::{PatchObject, PatchOptions},
    },
};
use common::Server;
use jmap_proto::error::set::SetError;
use jmap_tools::Map;
use registry::{
    jmap::{IntoValue, JmapValue},
    schema::{prelude::Property, structs::BookingProfile},
    types::datetime::UTCDateTime,
};
use scheduling::{
    booking::profile::{ProfileWriteError, account_profile, write_profile},
    registry::{SharedAccess, SharedAccessCache, SiteCache, may_manage_bookings},
};
use std::mem;
use types::id::Id;

trait ProfileOwner: Sync + Send {
    fn update_booking_profile(
        &self,
        account_id: Id,
        value: JmapValue<'_>,
    ) -> impl Future<Output = Result<Option<JmapValue<'static>>, SetFailure<Property>>> + Send;
}

trait ScheduleNames {
    fn schedule_names(&self) -> JmapValue<'static>;
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn booking_profile(mut self) -> trc::Result<Self> {
        if self.wants_singleton() {
            match self.profile_value().await? {
                Some(profile) => self.insert(Id::singleton(), profile),
                None => self.not_found(Id::singleton()),
            }
        }
        Ok(self)
    }

    async fn profile_value(&self) -> trc::Result<Option<JmapValue<'static>>> {
        let server = self.server;
        let account = Id::from(self.account_id);
        let mut access = SharedAccessCache::new(self.access_token);
        let mut sites = SiteCache::default();
        let grace = i64::try_from(server.core.groupware.scheduling.booking.slug_grace_period)
            .unwrap_or(i64::MAX);
        let now = UTCDateTime::now().timestamp();
        let shared = access.profile_access(server, account).await?;
        if shared == SharedAccess::None && !may_manage_bookings(self.access_token, self.account_id)
        {
            return Ok(None);
        }
        let Some(current) = account_profile(server, account).await? else {
            return Ok(None);
        };
        if shared == SharedAccess::None {
            let is_manager = access
                .manages_profile(
                    server,
                    account,
                    current.revision.is_some().then_some(&current.profile),
                )
                .await?;
            return Ok(is_manager.then(|| {
                let mut record = Map::with_capacity(1);
                record.insert_unchecked(Property::ScheduleNames, current.profile.schedule_names());
                JmapValue::Object(record)
            }));
        }
        let url = if self.wants(Property::Url) {
            sites.profile_url(server, &current.profile).await?
        } else {
            None
        };
        let schedule_names = self
            .properties
            .contains(&Property::ScheduleNames)
            .then(|| current.profile.schedule_names());
        let redirects_until = current
            .profile
            .slug_changed_at
            .filter(|_| !current.profile.previous_slugs.is_empty())
            .map(|changed| UTCDateTime::from_timestamp(changed.timestamp().saturating_add(grace)))
            .filter(|until| until.timestamp() > now);
        let mut value = current.profile.into_value();
        if let JmapValue::Object(object) = &mut value {
            if let Some(url) = url {
                object.insert_unchecked(Property::Url, JmapValue::Str(url.into()));
            }
            if let Some(schedule_names) = schedule_names {
                object.insert_unchecked(Property::ScheduleNames, schedule_names);
            }
            object.insert_unchecked(
                Property::SlugRedirectsUntil,
                redirects_until.map_or(JmapValue::Null, IntoValue::into_value),
            );
        }
        Ok(Some(value))
    }
}

impl RegistrySetResponse<'_> {
    pub(crate) async fn booking_profile(mut self) -> trc::Result<Self> {
        self.fail_all_create("The booking profile cannot be created; update it instead");
        self.fail_all_destroy(
            "The booking profile cannot be deleted; set enable to false to unpublish it",
        );
        for (id, value) in mem::take(&mut self.update) {
            let result = self
                .server
                .update_booking_profile(Id::from(self.account_id), value)
                .await;
            self.response.record_update(id, result)?;
        }
        Ok(self)
    }
}

impl ProfileOwner for Server {
    async fn update_booking_profile(
        &self,
        account_id: Id,
        value: JmapValue<'_>,
    ) -> Result<Option<JmapValue<'static>>, SetFailure<Property>> {
        let current = account_profile(self, account_id)
            .await?
            .ok_or_else(SetError::not_found)?;
        let mut profile = current.profile.clone();
        profile.update_from(value, PatchOptions::default())?;
        if profile == current.profile {
            return Ok(None);
        }

        let is_first_save = current.revision.is_none();
        match write_profile(self, account_id, profile, current).await? {
            Ok(saved) if is_first_save => {
                let mut changes = Map::with_capacity(1);
                changes.insert_unchecked(
                    Property::Slug,
                    saved
                        .slug
                        .map_or(JmapValue::Null, |slug| JmapValue::Str(slug.into())),
                );
                Ok(Some(JmapValue::Object(changes)))
            }
            Ok(_) => Ok(None),
            Err(ProfileWriteError::Hook(err)) => Err(err.into()),
            Err(ProfileWriteError::Write(result)) => {
                result.into_written()?;
                Ok(None)
            }
        }
    }
}

impl ScheduleNames for BookingProfile {
    fn schedule_names(&self) -> JmapValue<'static> {
        JmapValue::Array(
            self.schedules
                .keys()
                .map(|name| JmapValue::Str(name.clone().into()))
                .collect(),
        )
    }
}
