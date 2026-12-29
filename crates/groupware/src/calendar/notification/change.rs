/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    calendar::{
        CalendarEventContent, CalendarEventNotification, CalendarEventNotificationContent,
        ChangedBy as EventChangedBy, EVENT_DRAFT, EVENT_NOTIFICATION_IS_CHANGE,
        EVENT_NOTIFICATION_IS_DESTROY, EVENT_NOTIFICATION_IS_DIRECT, EVENT_NOTIFICATION_IS_DRAFT,
        notification::{
            AccountViewers, CalendarNotificationViewers, NotificationAudience, NotifiedCalendars,
            hidden::{ChangeAudience, HiddenChange, VersionFlags},
            quota::NotificationQuota,
        },
        privacy::ICalendarPrivacy,
    },
    write::ItemWrite,
};
use calcard::icalendar::ICalendar;
use common::{GroupwareResources, Server, auth::AccessToken};
use std::sync::Arc;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder, PendingId, serialize::rkyv_deserialize},
};
use trc::AddContext;
use types::{collection::Collection, field::CalendarEventField};

#[derive(Debug, Clone, Copy)]
pub struct NotifiedEvent<'c> {
    pub id: PendingId,
    pub flags: u16,
    pub calendar_ids: &'c [u32],
}

#[derive(Debug, Clone, Copy)]
pub struct Refiling<'c> {
    pub previous_flags: u16,
    pub left: &'c [u32],
    pub entered: &'c [u32],
}

pub enum DirectChange {
    Created(ICalendar),
    Updated {
        previous: ICalendar,
        previous_flags: u16,
        current: ICalendar,
    },
    Destroyed(ICalendar),
}

pub struct ChangeNotifier<'x> {
    server: &'x Server,
    access_token: &'x AccessToken,
    account_id: u32,
    calendars: AccountCalendars<'x>,
    quota: NotificationQuota,
}

enum AccountCalendars<'x> {
    Given(&'x GroupwareResources),
    Pending,
    Fetched(Option<Arc<GroupwareResources>>),
}

impl NotifiedEvent<'_> {
    fn draft_flag(&self) -> u16 {
        if self.flags & EVENT_DRAFT != 0 {
            EVENT_NOTIFICATION_IS_DRAFT
        } else {
            0
        }
    }

    fn may_have_viewers(
        &self,
        access_token: &AccessToken,
        account_id: u32,
        calendars: &GroupwareResources,
    ) -> bool {
        NotifiedCalendars {
            access_token,
            account_id,
            calendars,
            calendar_ids: self.calendar_ids,
        }
        .may_have_viewers(NotificationAudience::of_event(self.flags))
    }
}

impl DirectChange {
    fn is_public(&self) -> bool {
        match self {
            DirectChange::Created(event) | DirectChange::Destroyed(event) => {
                event.privacy().is_public()
            }
            DirectChange::Updated {
                previous, current, ..
            } => previous.privacy().is_public() && current.privacy().is_public(),
        }
    }

    fn flags(&self, event: &NotifiedEvent<'_>) -> u16 {
        match self {
            DirectChange::Created(_) => event.draft_flag(),
            DirectChange::Updated { .. } => EVENT_NOTIFICATION_IS_CHANGE | event.draft_flag(),
            DirectChange::Destroyed(_) => EVENT_NOTIFICATION_IS_DESTROY,
        }
    }

    fn version_flags(&self, event: &NotifiedEvent<'_>) -> VersionFlags {
        match self {
            DirectChange::Created(_) => VersionFlags {
                previous: 0,
                current: event.flags,
            },
            DirectChange::Updated { previous_flags, .. } => VersionFlags {
                previous: *previous_flags,
                current: event.flags,
            },
            DirectChange::Destroyed(_) => VersionFlags {
                previous: event.flags,
                current: 0,
            },
        }
    }

    fn into_content(self) -> CalendarEventNotificationContent {
        let (previous, current) = match self {
            DirectChange::Created(current) => (None, Some(current)),
            DirectChange::Updated {
                previous, current, ..
            } => (Some(previous), Some(current)),
            DirectChange::Destroyed(previous) => (Some(previous), None),
        };
        CalendarEventNotificationContent::Direct { previous, current }
    }
}

impl AccountCalendars<'_> {
    async fn get(
        &mut self,
        server: &Server,
        access_token: &AccessToken,
        account_id: u32,
    ) -> trc::Result<Option<&GroupwareResources>> {
        if let AccountCalendars::Pending = self {
            *self = AccountCalendars::Fetched(
                server
                    .calendars_if_any(access_token, account_id)
                    .await
                    .caused_by(trc::location!())?,
            );
        }
        Ok(match self {
            AccountCalendars::Given(calendars) => Some(calendars),
            AccountCalendars::Fetched(calendars) => calendars.as_deref(),
            AccountCalendars::Pending => None,
        })
    }
}

impl<'x> ChangeNotifier<'x> {
    pub fn new(server: &'x Server, access_token: &'x AccessToken, account_id: u32) -> Self {
        ChangeNotifier {
            server,
            access_token,
            account_id,
            calendars: AccountCalendars::Pending,
            quota: NotificationQuota::new(account_id),
        }
    }

    pub fn with_calendars(mut self, calendars: &'x GroupwareResources) -> Self {
        self.calendars = AccountCalendars::Given(calendars);
        self
    }

    pub async fn created(
        &mut self,
        event: NotifiedEvent<'_>,
        current: &ICalendar,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        if self.may_have_viewers(&event).await? {
            self.notify(event, DirectChange::Created(current.clone()), batch)
                .await
        } else {
            Ok(())
        }
    }

    pub async fn refiled(
        &mut self,
        event: NotifiedEvent<'_>,
        refiling: Refiling<'_>,
        previous: &ICalendar,
        current: &ICalendar,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let left = NotifiedEvent {
            flags: refiling.previous_flags,
            calendar_ids: refiling.left,
            ..event
        };
        if !left.calendar_ids.is_empty() && self.may_have_viewers(&left).await? {
            self.notify(left, DirectChange::Destroyed(previous.clone()), batch)
                .await?;
        }
        let entered = NotifiedEvent {
            calendar_ids: refiling.entered,
            ..event
        };
        if !entered.calendar_ids.is_empty() {
            self.created(entered, current, batch).await?;
        }
        Ok(())
    }

    pub async fn added(
        &mut self,
        event: NotifiedEvent<'_>,
        content: &mut Option<Archive<ArchiveBytes>>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        match self.stored(&event, content).await? {
            Some(current) => {
                self.notify(event, DirectChange::Created(current), batch)
                    .await
            }
            None => Ok(()),
        }
    }

    pub async fn removed(
        &mut self,
        event: NotifiedEvent<'_>,
        content: &mut Option<Archive<ArchiveBytes>>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        match self.stored(&event, content).await? {
            Some(previous) => {
                self.notify(event, DirectChange::Destroyed(previous), batch)
                    .await
            }
            None => Ok(()),
        }
    }

    pub async fn notify(
        &mut self,
        event: NotifiedEvent<'_>,
        change: DirectChange,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let server = self.server;
        let account_id = self.account_id;
        let audience = NotificationAudience::of_event(event.flags).with_privacy(change.is_public());
        let account_viewers = AccountViewers::of(
            server
                .account(account_id)
                .await
                .caused_by(trc::location!())?
                .as_ref(),
        );
        let Some(calendars) = self
            .calendars
            .get(server, self.access_token, account_id)
            .await?
        else {
            return Ok(());
        };
        let notified = NotifiedCalendars {
            access_token: self.access_token,
            account_id,
            calendars,
            calendar_ids: event.calendar_ids,
        };
        if !notified.has_viewers(audience, account_viewers) {
            return Ok(());
        }
        let version_flags = change.version_flags(&event);
        let ChangeAudience {
            audience,
            unaffected,
        } = match &change {
            DirectChange::Updated {
                previous, current, ..
            } if audience == NotificationAudience::Readers && version_flags.may_hide_changes() => {
                let audience = HiddenChange {
                    server,
                    readers: notified.readers(),
                    limited_viewers: notified.limited_viewers(),
                    previous,
                    current,
                }
                .audience()
                .await?;
                if !notified.has_viewers(audience.audience, account_viewers) {
                    return Ok(());
                }
                audience
            }
            _ => audience.into(),
        };

        let flags = change.flags(&event)
            | audience.flags()
            | version_flags.notification_flags()
            | EVENT_NOTIFICATION_IS_DIRECT;
        let content = change.into_content();
        if !self
            .quota
            .reserve(server, content.stored_size(), batch)
            .await
            .caused_by(trc::location!())?
        {
            return Ok(());
        }

        let (event_id, pending_event_id) = match event.id {
            PendingId::Assigned(event_id) => (Some(event_id), None),
            PendingId::Slot(slot) => (None, Some(slot)),
        };
        let document_id =
            batch.reserve_document_id(account_id, Collection::CalendarEventNotification);
        CalendarEventNotification {
            event_id,
            changed_by: EventChangedBy::PrincipalId(self.access_token.account_id()),
            calendar_ids: event.calendar_ids.to_vec(),
            dismissed_by: unaffected,
            flags,
            ..Default::default()
        }
        .insert(
            content,
            ItemWrite::new(
                server
                    .charged_to(self.access_token.changed_by(), account_id)
                    .await
                    .caused_by(trc::location!())?,
                account_id,
                document_id,
            )
            .with_parent_slot(pending_event_id),
            batch,
        )
        .caused_by(trc::location!())?;

        Ok(())
    }

    pub async fn may_have_viewers(&mut self, event: &NotifiedEvent<'_>) -> trc::Result<bool> {
        let access_token = self.access_token;
        let account_id = self.account_id;
        self.calendars
            .get(self.server, access_token, account_id)
            .await
            .map(|calendars| {
                calendars.is_some_and(|calendars| {
                    event.may_have_viewers(access_token, account_id, calendars)
                })
            })
    }

    async fn stored(
        &mut self,
        event: &NotifiedEvent<'_>,
        content: &mut Option<Archive<ArchiveBytes>>,
    ) -> trc::Result<Option<ICalendar>> {
        let PendingId::Assigned(document_id) = event.id else {
            return Ok(None);
        };
        if !self.may_have_viewers(event).await? {
            return Ok(None);
        }
        if content.is_none() {
            *content = self
                .server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                    self.account_id,
                    Collection::CalendarEvent,
                    document_id,
                    CalendarEventField::Content,
                ))
                .await
                .caused_by(trc::location!())?;
        }
        content
            .as_ref()
            .map(|content| {
                content
                    .unarchive::<CalendarEventContent>()
                    .and_then(|content| rkyv_deserialize::<_, ICalendar>(&content.data.event))
            })
            .transpose()
            .caused_by(trc::location!())
    }
}
