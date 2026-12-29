/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{CalendarFailure, CalendarWriter};
use groupware::calendar::Calendar;
use jmap_proto::{error::set::SetError, object::calendar::CalendarProperty};
use store::{
    ValueKey,
    ahash::AHashSet,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::collection::Collection;

#[derive(Debug, Default)]
pub(super) struct RequestDefaultAlerts {
    updated_calendars: AHashSet<u32>,
    alert_ids: AHashSet<String>,
}

impl RequestDefaultAlerts {
    pub(super) fn accept(
        &mut self,
        document_id: Option<u32>,
        calendar: &Calendar,
        personal_id: u32,
    ) {
        if let Some(document_id) = document_id {
            self.updated_calendars.insert(document_id);
        }
        self.alert_ids.extend(
            calendar
                .preferences
                .iter()
                .filter(|preferences| preferences.account_id == personal_id)
                .flat_map(|preferences| preferences.default_alerts.iter())
                .map(|alert| alert.id.clone()),
        );
    }
}

impl CalendarWriter<'_> {
    pub(super) async fn assert_unique_default_alerts(
        &self,
        document_id: Option<u32>,
        calendar: &Calendar,
    ) -> Result<(), CalendarFailure> {
        let alerts = &calendar.preferences(self.personal_id).default_alerts;
        let mut alert_ids = AHashSet::with_capacity(alerts.len());
        if !alerts.iter().all(|alert| {
            alert_ids.insert(alert.id.as_str()) && !self.alerts.alert_ids.contains(&alert.id)
        }) {
            return Err(DuplicateAlertId.into());
        }
        if alert_ids.is_empty() {
            return Ok(());
        }

        for other_id in self.cache.document_ids(true).filter(|other_id| {
            Some(*other_id) != document_id
                && !self.alerts.updated_calendars.contains(other_id)
                && self
                    .cache
                    .container_resource_by_id(*other_id)
                    .is_some_and(|calendar| {
                        calendar
                            .personal_calendar_preferences(self.personal_id)
                            .is_some()
                    })
        }) {
            let Some(other) = self
                .server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                    self.account_id,
                    Collection::Calendar,
                    other_id,
                ))
                .await
                .caused_by(trc::location!())?
            else {
                continue;
            };
            if other
                .unarchive::<Calendar>()
                .caused_by(trc::location!())?
                .personal_preferences(self.personal_id)
                .is_some_and(|preferences| {
                    preferences
                        .default_alerts
                        .iter()
                        .any(|alert| alert_ids.contains(alert.id.as_str()))
                })
            {
                return Err(DuplicateAlertId.into());
            }
        }

        Ok(())
    }
}

struct DuplicateAlertId;

impl From<DuplicateAlertId> for CalendarFailure {
    fn from(_: DuplicateAlertId) -> Self {
        SetError::invalid_properties()
            .with_properties([
                CalendarProperty::DefaultAlertsWithTime,
                CalendarProperty::DefaultAlertsWithoutTime,
            ])
            .with_description(
                "Default alert ids must be unique across all calendars in the account.",
            )
            .into()
    }
}
