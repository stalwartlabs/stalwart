/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{convert::InstanceConverter, instance::OverrideRange, metadata::EventMetadata};
use crate::calendar_event::{CalendarSyntheticId, EventMap, EventValue};
use calcard::{
    common::timezone::Tz,
    jscalendar::{JSCalendarDateTime, JSCalendarProperty, JSCalendarValue},
};
use common::{
    CachedName, GroupwareResources, Server,
    auth::{AccessToken, AccountInfo},
};
use groupware::calendar::{
    ArchivedCalendarEventContent,
    event::view::{EventAudience, SharedEvent, ViewRules},
    expand::{CalendarEventExpansion, RecurrenceKey},
    identity::{CalendarAddresses, ICalendarOrigin},
    participants::VisibleParticipants,
    privacy::{EventPrivacy, EventViewer, PrivacyDenied},
    user::ICalendarUserData,
};
use jmap_tools::{Key, Map, Value};
use std::{ops::Range, sync::Arc};
use store::ahash::AHashSet;
use trc::AddContext;
use types::{collection::Collection, id::Id};

pub(crate) struct ProjectionRequest {
    return_all_properties: bool,
    jmap_properties: Vec<JSCalendarProperty<Id>>,
    jscal_properties: Vec<JSCalendarProperty<Id>>,
    return_utc_dates: bool,
    return_is_origin: bool,
    needs_conversion: bool,
    needs_event: bool,
    needs_content: bool,
    reduce_participants: bool,
    override_range: Option<Range<i64>>,
}

pub(crate) struct EventProjector<'x> {
    request: &'x ProjectionRequest,
    account_id: u32,
    personal_id: u32,
    viewer: EventViewer,
    account_info: Option<AccountInfo>,
    audience: EventAudience<'x>,
}

pub(crate) struct ProjectedEvent<'x> {
    pub document_id: u32,
    pub content: Option<&'x ArchivedCalendarEventContent>,
    pub flags: u16,
    pub calendar_ids: &'x [CachedName],
    pub time_zone: Tz,
    pub ids: &'x [(Id, usize)],
}

#[derive(Default)]
pub(crate) struct ProjectionResults {
    pub found: Vec<(usize, EventMap<'static>)>,
    pub not_found: Vec<Id>,
}

impl ProjectionRequest {
    pub(crate) fn new(
        properties: Option<Vec<JSCalendarProperty<Id>>>,
        reduce_participants: bool,
        override_range: Option<Range<i64>>,
    ) -> trc::Result<Self> {
        let return_all_properties = properties.is_none();
        let mut return_is_origin = false;
        let mut return_utc_dates = false;
        let (jmap_properties, jscal_properties) = if let Some(properties) = properties {
            let mut jmap_properties = Vec::with_capacity(4);
            let mut jscal_properties = Vec::with_capacity(properties.len());

            for property in properties {
                match property {
                    JSCalendarProperty::Id
                    | JSCalendarProperty::BaseEventId
                    | JSCalendarProperty::CalendarIds
                    | JSCalendarProperty::IsDraft
                    | JSCalendarProperty::UseDefaultAlerts
                    | JSCalendarProperty::MayInviteSelf
                    | JSCalendarProperty::MayInviteOthers
                    | JSCalendarProperty::HideAttendees => {
                        jmap_properties.push(property);
                    }
                    JSCalendarProperty::UtcStart | JSCalendarProperty::UtcEnd => {
                        return_utc_dates = true;
                        jmap_properties.push(property);
                    }
                    JSCalendarProperty::IsOrigin => {
                        return_is_origin = true;
                        jmap_properties.push(property);
                    }
                    _ => {
                        jscal_properties.push(property);
                    }
                }
            }
            if return_utc_dates
                && jscal_properties.contains(&JSCalendarProperty::RecurrenceOverrides)
            {
                return Err(trc::JmapEvent::InvalidArguments.into_err().details(
                    "recurrenceOverrides cannot be requested together with utcStart or utcEnd",
                ));
            }
            (jmap_properties, jscal_properties)
        } else {
            return_is_origin = true;
            (
                vec![
                    JSCalendarProperty::Id,
                    JSCalendarProperty::CalendarIds,
                    JSCalendarProperty::IsDraft,
                    JSCalendarProperty::IsOrigin,
                    JSCalendarProperty::UseDefaultAlerts,
                    JSCalendarProperty::MayInviteSelf,
                    JSCalendarProperty::MayInviteOthers,
                    JSCalendarProperty::HideAttendees,
                ],
                vec![],
            )
        };
        let needs_conversion = return_all_properties || !jscal_properties.is_empty();
        let needs_event = needs_conversion || return_utc_dates || return_is_origin;
        let needs_content =
            needs_event || jmap_properties.contains(&JSCalendarProperty::UseDefaultAlerts);

        Ok(ProjectionRequest {
            return_all_properties,
            jmap_properties,
            jscal_properties,
            return_utc_dates,
            return_is_origin,
            needs_conversion,
            needs_event,
            needs_content,
            reduce_participants,
            override_range,
        })
    }

    fn select_properties(
        &self,
        jscal: EventValue<'static>,
        is_synthetic: bool,
    ) -> EventMap<'static> {
        if self.return_all_properties {
            return jscal.into_object().unwrap_or_default();
        }
        let is_null = |property: &JSCalendarProperty<Id>| {
            is_synthetic
                && matches!(
                    property,
                    JSCalendarProperty::RecurrenceRule | JSCalendarProperty::RecurrenceOverrides
                )
        };
        let mut result = Map::from_iter(jscal.into_expanded_object().filter(|(key, _)| {
            key.as_property().is_some_and(|property| {
                self.jscal_properties.contains(property) && !is_null(property)
            })
        }));
        for property in self
            .jscal_properties
            .iter()
            .filter(|property| is_null(property))
        {
            result.insert_unchecked(property.clone(), Value::Null);
        }
        result
    }

    fn view_rules(&self) -> ViewRules {
        let requested = self.requested();
        let mut rules = ViewRules::JMAP;
        if !requested.any(ALERT_PROPERTIES) {
            rules = rules.without_default_alerts();
        }
        if !requested.any(PARTICIPANT_PROPERTIES) {
            rules = rules.without_attendees();
        }
        rules
    }

    fn requested(&self) -> RequestedProperties<'_> {
        RequestedProperties {
            return_all: self.return_all_properties,
            properties: &self.jscal_properties,
        }
    }
}

impl ProjectionResults {
    pub(super) fn with_capacity(capacity: usize) -> Self {
        ProjectionResults {
            found: Vec::with_capacity(capacity),
            not_found: Vec::new(),
        }
    }

    pub(super) fn push_not_found(&mut self, ids: &[(Id, usize)]) {
        self.not_found.extend(ids.iter().map(|(id, _)| *id));
    }

    fn push_metadata(
        &mut self,
        metadata: &EventMetadata<'_>,
        ids: &[(Id, usize)],
        properties: &[JSCalendarProperty<Id>],
    ) {
        self.found.extend(
            ids.iter()
                .map(|(id, index)| (*index, metadata.to_object(*id, properties))),
        );
    }
}

impl<'x> EventProjector<'x> {
    pub(crate) async fn new(
        server: &'x Server,
        access_token: &'x AccessToken,
        account_id: u32,
        resources: Arc<GroupwareResources>,
        request: &'x ProjectionRequest,
    ) -> trc::Result<Self> {
        let mut audience = EventAudience::new(server, access_token, request.view_rules());
        audience.set_resources(account_id, resources);
        Ok(EventProjector {
            request,
            account_id,
            personal_id: access_token.personal_id(account_id, Collection::Calendar),
            viewer: EventViewer::of(access_token, account_id),
            account_info: if request.return_is_origin {
                Some(
                    server
                        .account_info(account_id)
                        .await
                        .caused_by(trc::location!())?,
                )
            } else {
                None
            },
            audience,
        })
    }

    pub(crate) fn needs_archive(&self, ids: &[(Id, usize)]) -> bool {
        self.request.needs_content || ids.iter().any(|(id, _)| id.is_synthetic())
    }

    pub(crate) async fn project(
        &mut self,
        document: ProjectedEvent<'_>,
        results: &mut ProjectionResults,
    ) -> trc::Result<()> {
        let request = self.request;
        let mut keys = RequestedInstances::new(document.ids);
        let access = EventPrivacy::from_flags(document.flags).check_access(self.viewer);
        if access == Err(PrivacyDenied::NotFound) {
            results.push_not_found(document.ids);
            return Ok(());
        }
        let mut metadata = EventMetadata {
            flags: document.flags,
            calendar_ids: document.calendar_ids,
            is_private_view: access.is_err(),
            use_default_alerts: false,
            is_origin: false,
            utc_range: None,
        };

        let Some(content) = document.content else {
            results.push_metadata(&metadata, document.ids, &request.jmap_properties);
            return Ok(());
        };
        let preferences = content.preferences(self.personal_id);
        metadata.use_default_alerts =
            preferences.is_some_and(|preferences| preferences.use_default_alerts());
        if !request.needs_event && keys.synthetic.is_empty() {
            results.push_metadata(&metadata, document.ids, &request.jmap_properties);
            return Ok(());
        }

        let event = SharedEvent::cached(
            self.account_id,
            document.flags,
            document.calendar_ids,
            content,
        );
        let Some(view) = self
            .audience
            .view(event)
            .await
            .caused_by(trc::location!())?
        else {
            results.push_not_found(document.ids);
            return Ok(());
        };
        metadata.is_private_view = view.is_times_only();
        metadata.is_origin = self
            .account_info
            .as_ref()
            .is_some_and(|account| content.unfiltered().event.is_origin(account.addresses()));
        let (data, hidden_from) = view.into_parts()?;
        let participants =
            if request.reduce_participants && request.requested().any(PARTICIPANT_PROPERTIES) {
                Some(self.audience.identities().await?.clone())
            } else {
                hidden_from
            };

        let mut converter = InstanceConverter::new(
            self.account_id,
            document.document_id,
            request.requested().any(BLOB_PROPERTIES),
            !request.return_all_properties && !metadata.is_private_view,
        );
        let default_tz = document.time_zone;
        let mut output = InstanceOutput {
            request,
            metadata,
            default_tz,
            personal_updated: preferences
                .map(|preferences| preferences.updated.to_native())
                .filter(|updated| *updated > 0),
            participants,
        };

        if !keys.synthetic.is_empty() {
            let mut recurrence_keys = keys
                .synthetic
                .iter()
                .map(|(recurrence_key, _, _)| *recurrence_key)
                .collect::<AHashSet<_>>();
            let expansion_tz = if request.return_utc_dates {
                default_tz
            } else {
                Tz::Floating
            };
            for expansion in data
                .expand_from_ids(&mut recurrence_keys, expansion_tz)
                .unwrap_or_default()
            {
                let Some((recurrence_key, id, index)) = keys.take(&expansion) else {
                    continue;
                };
                let jscal = if request.needs_conversion {
                    let user_data = (!self.viewer.is_owner())
                        .then(|| {
                            data.event
                                .user_data_override(expansion.comp_id, recurrence_key)
                        })
                        .flatten();
                    let Some(jscal) = converter.convert_instance(&data, &expansion, user_data)?
                    else {
                        results.not_found.push(id);
                        continue;
                    };
                    Some(jscal)
                } else {
                    None
                };
                let utc_range = Some((expansion.start, expansion.end));
                results
                    .found
                    .push((index, output.build(id, jscal, utc_range)));
            }

            results
                .not_found
                .extend(keys.synthetic.iter().map(|(_, id, _)| *id));
        }

        if let Some(index) = keys.base_index {
            let utc_range = request
                .return_utc_dates
                .then(|| data.expand_base(default_tz))
                .flatten()
                .map(|expansion| (expansion.start, expansion.end));
            let jscal = if request.needs_conversion {
                let mut event = data.event;
                if let Some(range) = &request.override_range {
                    event.retain_overrides_in(range, default_tz);
                }
                Some(converter.convert_base(event)?)
            } else {
                None
            };
            let id = Id::from(document.document_id);
            results
                .found
                .push((index, output.build(id, jscal, utc_range)));
        }

        Ok(())
    }
}

struct RequestedInstances {
    synthetic: Vec<(RecurrenceKey, Id, usize)>,
    base_index: Option<usize>,
}

impl RequestedInstances {
    fn new(ids: &[(Id, usize)]) -> Self {
        let mut instances = RequestedInstances {
            synthetic: Vec::with_capacity(ids.len()),
            base_index: None,
        };
        for (id, index) in ids {
            match id.recurrence_key() {
                Some(recurrence_key) => {
                    instances.synthetic.push((recurrence_key, *id, *index));
                }
                None => instances.base_index = Some(*index),
            }
        }
        instances
    }

    fn take(&mut self, expansion: &CalendarEventExpansion) -> Option<(RecurrenceKey, Id, usize)> {
        let recurrence_key = expansion.recurrence_key()?;
        self.synthetic
            .iter()
            .position(|(key, _, _)| *key == recurrence_key)
            .map(|position| self.synthetic.swap_remove(position))
    }
}

struct InstanceOutput<'x> {
    request: &'x ProjectionRequest,
    metadata: EventMetadata<'x>,
    default_tz: Tz,
    personal_updated: Option<i64>,
    participants: Option<Arc<CalendarAddresses>>,
}

impl InstanceOutput<'_> {
    fn build(
        &mut self,
        id: Id,
        jscal: Option<EventValue<'static>>,
        utc_range: Option<(i64, i64)>,
    ) -> EventMap<'static> {
        let mut result = match jscal {
            Some(mut jscal) => {
                if let Some(identities) = &self.participants {
                    jscal.retain_visible_participants(identities);
                }
                if let Some(range) = &self.request.override_range
                    && !id.is_synthetic()
                {
                    jscal.retain_overrides_in(range, self.default_tz);
                }
                self.request.select_properties(jscal, id.is_synthetic())
            }
            None => Map::with_capacity(self.request.jmap_properties.len()),
        };

        if let Some(personal_updated) = self.personal_updated
            && let Some(Value::Element(JSCalendarValue::DateTime(updated))) =
                result.get_mut(&Key::Property(JSCalendarProperty::Updated))
            && updated.timestamp < personal_updated
        {
            *updated = JSCalendarDateTime::new(personal_updated, false);
        }

        if self.metadata.is_private_view {
            result.remove(&Key::Property(JSCalendarProperty::ProdId));
        }

        self.metadata.utc_range = utc_range;
        self.metadata
            .insert_properties(&mut result, id, &self.request.jmap_properties);
        result
    }
}

const ALERT_PROPERTIES: &[JSCalendarProperty<Id>] = &[
    JSCalendarProperty::Alerts,
    JSCalendarProperty::RecurrenceOverrides,
    JSCalendarProperty::ICalendar,
];

const PARTICIPANT_PROPERTIES: &[JSCalendarProperty<Id>] = &[
    JSCalendarProperty::Participants,
    JSCalendarProperty::RecurrenceOverrides,
    JSCalendarProperty::ICalendar,
];

const BLOB_PROPERTIES: &[JSCalendarProperty<Id>] = &[
    JSCalendarProperty::Links,
    JSCalendarProperty::Locations,
    JSCalendarProperty::Participants,
    JSCalendarProperty::RecurrenceOverrides,
    JSCalendarProperty::ICalendar,
];

struct RequestedProperties<'x> {
    return_all: bool,
    properties: &'x [JSCalendarProperty<Id>],
}

impl RequestedProperties<'_> {
    fn any(&self, properties: &[JSCalendarProperty<Id>]) -> bool {
        self.return_all
            || self
                .properties
                .iter()
                .any(|property| properties.contains(property))
    }
}

pub(super) trait PrivateViewProperty {
    fn is_private_view_property(&self) -> bool;
}

impl PrivateViewProperty for JSCalendarProperty<Id> {
    fn is_private_view_property(&self) -> bool {
        matches!(
            self,
            JSCalendarProperty::Id
                | JSCalendarProperty::BaseEventId
                | JSCalendarProperty::CalendarIds
                | JSCalendarProperty::IsDraft
                | JSCalendarProperty::IsOrigin
                | JSCalendarProperty::UtcStart
                | JSCalendarProperty::UtcEnd
        )
    }
}
