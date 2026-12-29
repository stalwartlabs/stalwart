/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use calcard::jscalendar::JSCalendarDateTime;
use common::{
    Server,
    auth::AccessToken,
    cache::http_auth::RevocationEpoch,
    ipc::{CalendarAlert, PushNotification, ViewerStateChange},
};
use jmap_proto::{response::status::PushObject, types::state::State};
use std::{future::Future, mem, net::IpAddr};
use types::{
    id::Id,
    type_state::{DataType, StateChange},
};
use utils::map::{bitmap::Bitmap, vec_map::VecMap};

pub(crate) enum PushEvent {
    StateChange(StateChange),
    CalendarAlert(CalendarAlert),
}

#[derive(Default)]
pub(crate) struct ChangedStates(VecMap<Id, VecMap<DataType, State>>);

pub(crate) trait IntoPushObject {
    fn into_push_object(self) -> PushObject;
}

pub(crate) trait PushAccess: Sync + Send {
    fn renew_push_access(
        &self,
        access_token: &AccessToken,
        epoch: &mut RevocationEpoch,
        remote_ip: IpAddr,
    ) -> impl Future<Output = trc::Result<Option<AccessToken>>> + Send;
}

impl From<PushNotification> for PushEvent {
    fn from(notification: PushNotification) -> Self {
        match notification {
            PushNotification::StateChange(change)
            | PushNotification::ViewerStateChange(ViewerStateChange { change, .. }) => {
                PushEvent::StateChange(change)
            }
            PushNotification::EmailPush(email_push) => {
                PushEvent::StateChange(email_push.to_state_change())
            }
            PushNotification::CalendarAlert(alert) => PushEvent::CalendarAlert(alert),
        }
    }
}

impl ChangedStates {
    pub fn insert(&mut self, change: StateChange, allowed_types: &Bitmap<DataType>) {
        let mut types = change.types;
        types.intersection(allowed_types);
        if !types.is_empty() {
            let states = self.0.get_mut_or_insert(change.account_id.into());
            for data_type in types {
                states.set(data_type, State::Exact(change.change_id));
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn take(&mut self) -> Option<PushObject> {
        (!self.is_empty()).then(|| PushObject::StateChange {
            changed: mem::take(&mut self.0),
        })
    }
}

impl IntoPushObject for CalendarAlert {
    fn into_push_object(self) -> PushObject {
        PushObject::CalendarAlert {
            account_id: self.event_account_id.into(),
            calendar_event_id: self.event_id.into(),
            uid: self.uid,
            recurrence_id: self
                .recurrence_id
                .map(|timestamp| JSCalendarDateTime::new(timestamp, true).to_rfc3339()),
            alert_id: self.alert_id,
        }
    }
}

impl PushAccess for Server {
    async fn renew_push_access(
        &self,
        access_token: &AccessToken,
        epoch: &mut RevocationEpoch,
        remote_ip: IpAddr,
    ) -> trc::Result<Option<AccessToken>> {
        if access_token.grant_id().is_some() {
            let current = self.inner.cache.grant_revocations.epoch();
            if current != *epoch {
                let renewed = self.renew_access_token(access_token, remote_ip).await?;
                *epoch = current;
                return Ok(Some(renewed));
            }
        }
        self.refresh_access_token(access_token, remote_ip).await
    }
}
