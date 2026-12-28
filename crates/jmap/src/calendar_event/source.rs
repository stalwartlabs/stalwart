/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    CalendarSyntheticId, EventValue, JSCalendarEntries,
    error::EventRejection,
    set::{CopiedEvent, EventFailure},
};
use calcard::jscalendar::JSCalendarProperty;
use common::{GroupwareResources, Server, auth::AccessToken};
use groupware::calendar::{
    CalendarEventContent, EVENT_SECRET,
    event::view::{EventAudience, SharedEvent, ViewRules},
    identity::CalendarAddresses,
    participants::VisibleParticipants,
    privacy::{CachedEventPrivacy, EventPrivacy, EventViewer, PrivacyDenied},
};
use jmap_proto::error::set::SetError;
use jmap_tools::Key;
use std::sync::Arc;
use store::{
    ValueKey,
    roaring::RoaringBitmap,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{acl::Acl, collection::Collection, field::CalendarEventField, id::Id};

trait StoredEventValue {
    fn remove_method(&mut self);
}

impl StoredEventValue for EventValue<'_> {
    fn remove_method(&mut self) {
        if let Some(event) = self.as_object_mut() {
            event.remove(&Key::Property(JSCalendarProperty::Method));
        }
    }
}

pub(super) struct SourceEvents<'x> {
    server: &'x Server,
    access_token: &'x AccessToken,
    account_id: u32,
    resources: &'x GroupwareResources,
    shared_ids: Option<RoaringBitmap>,
    audience: EventAudience<'x>,
}

impl<'x> SourceEvents<'x> {
    pub fn new(
        server: &'x Server,
        access_token: &'x AccessToken,
        account_id: u32,
        resources: &'x Arc<GroupwareResources>,
    ) -> Self {
        let mut audience = EventAudience::new(
            server,
            access_token,
            ViewRules::JMAP.without_default_alerts(),
        );
        audience.set_resources(account_id, resources.clone());
        SourceEvents {
            server,
            access_token,
            account_id,
            resources,
            shared_ids: (!access_token.is_member(account_id)).then(|| {
                let mut shared_ids = resources.shared_items(access_token, [Acl::ReadItems], true);
                shared_ids -= resources.event_ids_with_flags(EVENT_SECRET);
                shared_ids
            }),
            audience,
        }
    }

    pub async fn identities(&mut self) -> trc::Result<&Arc<CalendarAddresses>> {
        self.audience.identities().await
    }

    pub fn is_readable(&self, document_id: u32) -> bool {
        match &self.shared_ids {
            Some(ids) => ids.contains(document_id),
            None => self.resources.has_item_id(&document_id),
        }
    }

    pub fn uid_and_privacy(&self, document_id: u32) -> Option<(&'x str, EventPrivacy)> {
        let resource = self
            .is_readable(document_id)
            .then(|| self.resources.resources.find(document_id, false))
            .flatten()?;
        let privacy = resource.event_privacy()?;
        privacy
            .check_access(EventViewer::new(self.shared_ids.is_none()))
            .is_ok()
            .then_some((resource.uid()?, privacy))
    }

    pub async fn read(
        &mut self,
        source_id: Id,
    ) -> Result<Option<CopiedEvent<'static>>, EventFailure> {
        let document_id = source_id.document_id();
        if !self.is_readable(document_id) {
            return Ok(None);
        }
        if source_id.is_synthetic() {
            return Err(SetError::invalid_properties()
                .with_property(JSCalendarProperty::Id)
                .with_description(format!(
                    "Item {source_id} is a synthetic id and cannot be copied."
                ))
                .into());
        }
        let Some(resource) = self.resources.resources.find(document_id, false) else {
            return Ok(None);
        };
        let Some(flags) = resource.event_flags() else {
            return Ok(None);
        };
        EventPrivacy::from_flags(flags)
            .check_access(EventViewer::new(self.shared_ids.is_none()))
            .map_err(EventRejection::from)?;
        let Some(archive) = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                self.account_id,
                Collection::CalendarEvent,
                document_id,
                CalendarEventField::Content,
            ))
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(None);
        };

        let content = archive
            .unarchive::<CalendarEventContent>()
            .caused_by(trc::location!())?;
        let use_default_alerts = content
            .preferences(
                self.access_token
                    .personal_id(self.account_id, Collection::Calendar),
            )
            .is_some_and(|preferences| preferences.use_default_alerts());
        let event = SharedEvent::cached(self.account_id, flags, resource.child_names(), content);
        let Some(view) = self
            .audience
            .view(event)
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(None);
        };
        if view.is_times_only() {
            return Err(EventRejection::from(PrivacyDenied::Forbidden).into());
        }
        let (mut event, hidden_from) = view.into_event()?;
        event.detach_iana_timezones();

        let mut event = event.into_jscalendar();
        for entry in event.entries_mut() {
            entry.remove_method();
            if let Some(identities) = &hidden_from {
                entry.retain_visible_participants(identities);
            }
        }
        Ok(Some(CopiedEvent {
            event,
            flags,
            use_default_alerts,
        }))
    }
}
