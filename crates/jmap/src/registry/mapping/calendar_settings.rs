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
        patch::PatchObject,
    },
};
use common::Server;
use groupware::calendar::working_hours::{WorkingHoursHandler, WorkingSchedule};
use jmap_proto::error::set::SetError;
use registry::{
    jmap::{IntoValue, JmapValue},
    schema::prelude::Property,
};
use scheduling::{
    registry::{UNAVAILABLE_PROVIDER, UNKNOWN_CALENDAR, calendar_exists},
    video::provider_usable,
};
use std::mem;
use trc::AddContext;
use types::id::Id;

const SETTINGS: &[Property] = &[
    Property::WorkingHours,
    Property::DefaultVideoProviderId,
    Property::PollDefaults,
];

trait CalendarSettingsOwner: Sync + Send {
    fn has_calendar_settings(
        &self,
        account_id: u32,
    ) -> impl Future<Output = trc::Result<bool>> + Send;

    fn update_calendar_settings(
        &self,
        account_id: u32,
        value: JmapValue<'_>,
    ) -> impl Future<Output = Result<(), SetFailure<Property>>> + Send;
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn calendar_settings(mut self) -> trc::Result<Self> {
        if !self.server.has_calendar_settings(self.account_id).await? {
            return Ok(self.not_found_any());
        }
        if self.wants_singleton() {
            let settings = self
                .server
                .calendar_settings(self.account_id)
                .await
                .caused_by(trc::location!())?
                .settings;
            self.insert(Id::singleton(), settings.into_value());
        }
        Ok(self)
    }
}

impl RegistrySetResponse<'_> {
    pub(crate) async fn calendar_settings(mut self) -> trc::Result<Self> {
        self.fail_all_create("Calendar settings cannot be created");
        self.fail_all_destroy("Calendar settings cannot be deleted");
        if self.update.is_empty() {
            return Ok(self);
        }
        if !self.server.has_calendar_settings(self.account_id).await? {
            self.fail_all(SetError::not_found());
            return Ok(self);
        }

        for (id, value) in mem::take(&mut self.update) {
            let result = self
                .server
                .update_calendar_settings(self.account_id, value)
                .await;
            self.response.record_update(id, result.map(|_| None))?;
        }

        Ok(self)
    }
}

impl CalendarSettingsOwner for Server {
    async fn has_calendar_settings(&self, account_id: u32) -> trc::Result<bool> {
        Ok(self
            .try_account(account_id)
            .await
            .caused_by(trc::location!())?
            .is_some_and(|account| !account.is_group_account()))
    }

    async fn update_calendar_settings(
        &self,
        account_id: u32,
        value: JmapValue<'_>,
    ) -> Result<(), SetFailure<Property>> {
        let current = self
            .calendar_settings(account_id)
            .await
            .caused_by(trc::location!())?;
        let mut settings = current.settings.clone();
        settings.update_only(value, SETTINGS)?;
        if settings == current.settings {
            return Ok(());
        }

        if settings.default_video_provider_id != current.settings.default_video_provider_id
            && let Some(provider_id) = settings.default_video_provider_id
            && !provider_usable(self, provider_id, account_id).await?
        {
            return Err(SetError::invalid_property(
                Property::DefaultVideoProviderId,
                UNAVAILABLE_PROVIDER,
            )
            .into());
        }
        if let Some(calendar_id) = settings.poll_defaults.calendar_id
            && current.settings.poll_defaults.calendar_id != Some(calendar_id)
            && !calendar_exists(self, Id::from(account_id), calendar_id).await?
        {
            return Err(
                SetError::invalid_property(Property::PollDefaults, UNKNOWN_CALENDAR).into(),
            );
        }
        if settings.working_hours != current.settings.working_hours
            && let Err(err) = WorkingSchedule::parse(&settings.working_hours, None)
        {
            return Err(SetError::invalid_property(Property::WorkingHours, err.to_string()).into());
        }

        self.write_calendar_settings(account_id, settings, current)
            .await?
            .into_written()?;
        Ok(())
    }
}
