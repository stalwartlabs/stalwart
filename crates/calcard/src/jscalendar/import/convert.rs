/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        Data, IanaString, LinkRelation,
        blob::{BlobIdGenerator, NoBlobIds},
        budget::CopyBudget,
        export::ImportError,
        jsprop::MAX_UNCHARGED_ID_LENGTH,
    },
    icalendar::{
        ICalendar, ICalendarClassification, ICalendarComponent, ICalendarComponentType,
        ICalendarEntry, ICalendarParameterName, ICalendarProperty, ICalendarValue,
        PARAMETER_VALUE_SIZE, Uri, VALUE_SIZE, timezone::TzResolver,
    },
    jscalendar::{
        IGNORED_TRIGGER, JSCALENDAR_VERSION, JSCalendar, JSCalendarAlertAction,
        JSCalendarEventStatus, JSCalendarId, JSCalendarPrivacy, JSCalendarProgress,
        JSCalendarProperty, JSCalendarValue,
        import::{
            EntryState, ImportContext, ImportOptions, State, descriptions::DescriptionSource,
            members::MemberId, params::ExtractParams, series::SeriesIter,
        },
    },
};
use jmap_tools::Value;
use std::{iter, mem};

const MIN_COPIED_BYTES: usize = 64 * 1024;
const ENTRY_NAME_SIZE: usize = 8;

impl ICalendar {
    pub fn into_jscalendar<I: JSCalendarId, B: JSCalendarId>(self) -> JSCalendar<'static, I, B> {
        self.convert_jscalendar::<I, B, NoBlobIds>(ImportOptions::default())
            .0
    }

    pub fn into_jscalendar_with<I: JSCalendarId, B: JSCalendarId, G: BlobIdGenerator<B>>(
        self,
        options: ImportOptions<G>,
    ) -> Result<JSCalendar<'static, I, B>, ImportError> {
        match self.convert_jscalendar(options) {
            (js_calendar, None) => Ok(js_calendar),
            (_, Some(error)) => Err(error),
        }
    }

    fn contents_size(&self) -> usize {
        let mut size = 0;
        for component in &self.components {
            for entry in &component.entries {
                size += ENTRY_NAME_SIZE + entry.params.len() * PARAMETER_VALUE_SIZE;
                for value in &entry.values {
                    size += match value {
                        ICalendarValue::Text(text) => text.len(),
                        ICalendarValue::Binary(data) => data.len(),
                        _ => VALUE_SIZE,
                    };
                }
            }
        }
        size
    }

    fn convert_jscalendar<I: JSCalendarId, B: JSCalendarId, G: BlobIdGenerator<B>>(
        mut self,
        mut options: ImportOptions<G>,
    ) -> (JSCalendar<'static, I, B>, Option<ImportError>) {
        let tz_resolver = self.build_owned_tz_resolver();
        let max_copied_size = options.max_copied_size;
        let mut context = options.context();
        if let Some(blob_ids) = &mut context.blob_ids {
            blob_ids.expect_sizes(self.binary_link_sizes());
        }
        if max_copied_size.is_none()
            && self
                .components
                .iter()
                .any(ICalendarComponent::is_recurrence_override)
        {
            context.copy_budget = CopyBudget::new(self.contents_size(), MIN_COPIED_BYTES);
        }
        let js_calendar = JSCalendar(
            self.take_jscalendar(&tz_resolver, 0, &mut context)
                .into_root_object(&mut context.copy_budget),
        );
        let error = if context
            .blob_ids
            .as_ref()
            .is_some_and(|blob_ids| blob_ids.has_failed())
        {
            Some(ImportError::BlobIdFailed)
        } else {
            max_copied_size
                .filter(|_| context.copy_budget.has_refused())
                .map(|max| ImportError::CopySizeExceeded { max })
        };

        (js_calendar, error)
    }
}

impl ICalendarEntry {
    fn import_order(&self) -> u8 {
        match &self.name {
            ICalendarProperty::Dtstart | ICalendarProperty::Jsid => 0,
            ICalendarProperty::RecurrenceId => 1,
            ICalendarProperty::Dtend
            | ICalendarProperty::Due
            | ICalendarProperty::Location
            | ICalendarProperty::Name
            | ICalendarProperty::Attendee => 2,
            ICalendarProperty::Geo | ICalendarProperty::LastModified => 4,
            ICalendarProperty::Trigger | ICalendarProperty::Class if self.is_derived() => 4,
            _ => 3,
        }
    }
}

impl ICalendarValue {
    fn uri_to_string(self) -> Self {
        match self {
            ICalendarValue::Uri(uri) => ICalendarValue::Text(uri.into_unwrapped_string()),
            ICalendarValue::Binary(data) => ICalendarValue::Text(
                Uri::Data(Box::new(Data {
                    content_type: None,
                    data,
                }))
                .into_unwrapped_string(),
            ),
            other => other,
        }
    }
}

impl<I: JSCalendarId, B: JSCalendarId> State<I, B> {
    fn default_jsid(&mut self, value: &str) {
        if self.jsid.is_none() {
            self.jsid = Some(value.default_member_id());
        }
    }

    fn is_task_without_start(&self) -> bool {
        self.component_type == ICalendarComponentType::VTodo && self.start.is_none()
    }
}

impl ICalendar {
    pub(super) fn take_jscalendar<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        tz_resolver: &TzResolver<String>,
        component_id: u32,
        context: &mut ImportContext<'_, B>,
    ) -> State<I, B> {
        let mut state = State {
            include_ical_components: context.include_ical_components,
            max_id_length: context.max_id_length,
            ..Default::default()
        };

        let Some(component) = self.components.get_mut(component_id as usize) else {
            return state;
        };
        state.reads_owner_role = component.component_type.is_participant()
            && !component.has_property(&ICalendarProperty::CalendarAddress);
        let mut entries = mem::take(&mut component.entries);
        let component_ids = mem::take(&mut component.component_ids);
        state.component_type = component.component_type.clone();
        if state.component_type == ICalendarComponentType::VCalendar {
            context.task_series = self.task_series(&component_ids);
        } else if state.component_type.is_event_or_todo() {
            self.link_participants(&component_ids, &mut entries, state.max_id_length);
        }

        let (calendar_objects, unsupported_ids) =
            self.import_components(&mut state, component_ids, &entries, tz_resolver, context);
        let mut group_objects = Vec::with_capacity(calendar_objects.len());
        let prod_id = (context.return_first || context.copy_prod_id)
            .then(|| {
                entries
                    .iter()
                    .find(|entry| entry.name == ICalendarProperty::Prodid)
            })
            .flatten()
            .and_then(|entry| entry.values.first())
            .and_then(ICalendarValue::as_text);
        for mut series in SeriesIter::new(calendar_objects) {
            if let Some(prod_id) = prod_id {
                for object in iter::once(&mut series.main).chain(&mut series.instances) {
                    if context.return_first
                        || prod_id.len() <= MAX_UNCHARGED_ID_LENGTH
                        || context.copy_budget.take(prod_id.len())
                    {
                        object.entries.insert(
                            JSCalendarProperty::ProdId,
                            Value::Str(prod_id.to_string().into()),
                        );
                    }
                }
            }
            if context.return_first {
                return series.main;
            }
            group_objects.push(series.main.into_object(&mut context.copy_budget));
            group_objects.extend(series.instances.into_iter().map(|mut instance| {
                instance.start_at_recurrence_id();
                instance.into_object(&mut context.copy_budget)
            }));
        }

        if !unsupported_ids.is_empty() {
            state.ical_components = Some(self.take_jcal_components(unsupported_ids, 1));
        }

        entries.sort_by_key(ICalendarEntry::import_order);
        let mut method = None;
        let mut has_rule = false;
        let mut has_privacy_text = None;
        let mut has_stored_trigger = None;
        let preferred_description = DescriptionSource::preferred(&entries, &state.component_type);

        for entry in &entries {
            let ids = match entry.name {
                ICalendarProperty::Conference => &mut state.virtual_location_ids,
                ICalendarProperty::Link
                | ICalendarProperty::Attach
                | ICalendarProperty::Image
                | ICalendarProperty::Url => &mut state.link_ids,
                _ => continue,
            };
            if let Some(id) = entry.member_id(state.max_id_length) {
                ids.reserve(id.to_string());
            }
        }

        for entry in entries {
            let mut entry = EntryState::new(entry, state.include_ical_components);
            state.has_end |= entry.entry.is_end_of(&state.component_type);
            state.recurs |= matches!(
                entry.entry.name,
                ICalendarProperty::Rrule | ICalendarProperty::Rdate
            );
            let description_source = preferred_description
                .and_then(|_| entry.entry.description_source(&state.component_type));
            let mut values = mem::take(&mut entry.entry.values).into_iter();
            let is_attachment = matches!(
                entry.entry.name,
                ICalendarProperty::Attach | ICalendarProperty::Image
            ) && state.component_type.converts_links();
            let is_unsupported_link = entry.entry.is_unsupported_link();
            let value = if is_attachment || is_unsupported_link {
                values.next()
            } else {
                values.next().map(ICalendarValue::uri_to_string)
            };

            match (&entry.entry.name, value, &state.component_type) {
                (ICalendarProperty::Attach | ICalendarProperty::Image, value, _)
                    if is_attachment =>
                {
                    state.import_attachment(&mut entry, value, values, context.blob_ids.as_mut());
                }
                (
                    ICalendarProperty::Link,
                    Some(ICalendarValue::Text(uri)),
                    ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo
                    | ICalendarComponentType::Participant
                    | ICalendarComponentType::VLocation
                    | ICalendarComponentType::VCalendar,
                ) if !is_unsupported_link => {
                    state.map_link(
                        &mut entry,
                        &[
                            ICalendarParameterName::Fmttype,
                            ICalendarParameterName::Label,
                            ICalendarParameterName::Linkrel,
                            ICalendarParameterName::Jsid,
                        ],
                        uri,
                        None,
                        None,
                    );
                }
                (
                    ICalendarProperty::Url,
                    Some(ICalendarValue::Text(uri)),
                    ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo
                    | ICalendarComponentType::Participant
                    | ICalendarComponentType::VLocation
                    | ICalendarComponentType::VCalendar,
                ) => {
                    state.map_link(
                        &mut entry,
                        &[ICalendarParameterName::Label, ICalendarParameterName::Jsid],
                        uri,
                        Some(LinkRelation::Describedby),
                        None,
                    );
                }
                (
                    ICalendarProperty::Attendee,
                    Some(ICalendarValue::Text(uri)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    state.import_attendee(&mut entry, uri);
                }
                (
                    ICalendarProperty::Organizer,
                    Some(ICalendarValue::Text(uri)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    state.import_organizer(&mut entry, uri, &mut context.copy_budget);
                }
                (
                    ICalendarProperty::CalendarAddress,
                    Some(ICalendarValue::Text(value)),
                    ICalendarComponentType::Participant,
                ) => {
                    state.default_jsid(&value);
                    state.convert_text(&mut entry, JSCalendarProperty::CalendarAddress, value);
                    entry.set_map_name();
                }
                (
                    ICalendarProperty::Categories,
                    Some(ICalendarValue::Text(value)),
                    ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo
                    | ICalendarComponentType::VCalendar,
                ) => {
                    state.convert_flags(&mut entry, JSCalendarProperty::Keywords, value, values);
                }
                (
                    ICalendarProperty::Concept,
                    Some(ICalendarValue::Text(value)),
                    ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo
                    | ICalendarComponentType::VCalendar,
                ) => {
                    state.convert_flags(&mut entry, JSCalendarProperty::Categories, value, values);
                }
                (
                    ICalendarProperty::LocationType,
                    Some(ICalendarValue::Text(value)),
                    ICalendarComponentType::VLocation,
                ) => {
                    state.convert_flags(
                        &mut entry,
                        JSCalendarProperty::LocationTypes,
                        value,
                        values,
                    );
                }
                (
                    ICalendarProperty::Class,
                    Some(ICalendarValue::Classification(ICalendarClassification::Private)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) if entry.entry.is_derived()
                    && *has_privacy_text.get_or_insert_with(|| {
                        matches!(
                            state.jsprop(&JSCalendarProperty::Privacy),
                            Some(Value::Str(_))
                        )
                    }) =>
                {
                    state.has_unknown_privacy = true;
                    continue;
                }
                (
                    ICalendarProperty::Class,
                    Some(ICalendarValue::Classification(value)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    state.merge_privacy(value.into());
                    entry.set_converted_to_property(&JSCalendarProperty::<I>::Privacy);
                }
                (
                    ICalendarProperty::Class,
                    Some(value @ ICalendarValue::Text(_)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    state.merge_privacy(JSCalendarPrivacy::Private);
                    entry.keep_values(value, values);
                }
                (
                    ICalendarProperty::Color,
                    Some(ICalendarValue::Text(value)),
                    ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo
                    | ICalendarComponentType::VCalendar,
                ) => {
                    state.convert_text(&mut entry, JSCalendarProperty::Color, value);
                }
                (
                    ICalendarProperty::Prodid,
                    Some(ICalendarValue::Text(value)),
                    ICalendarComponentType::VCalendar,
                ) => {
                    state.convert_text(&mut entry, JSCalendarProperty::ProdId, value);
                }
                (
                    ICalendarProperty::Source,
                    Some(ICalendarValue::Text(value)),
                    ICalendarComponentType::VCalendar,
                ) => {
                    state.convert_text(&mut entry, JSCalendarProperty::Source, value);
                }
                (
                    ICalendarProperty::Conference,
                    Some(ICalendarValue::Text(uri)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    state.import_conference(&mut entry, uri);
                }
                (
                    ICalendarProperty::Coordinates,
                    Some(ICalendarValue::Text(value)),
                    ICalendarComponentType::VLocation,
                ) => {
                    state.default_jsid(&value);
                    state.convert_text(&mut entry, JSCalendarProperty::Coordinates, value);
                }
                (ICalendarProperty::Geo, _, _)
                    if entry.entry.is_derived()
                        && (state.has_locations
                            || state.entries.contains(JSCalendarProperty::Coordinates)) =>
                {
                    continue;
                }
                (
                    ICalendarProperty::Geo,
                    Some(ICalendarValue::Float(latitude)),
                    ICalendarComponentType::VLocation,
                ) => {
                    state.convert_text(
                        &mut entry,
                        JSCalendarProperty::Coordinates,
                        ICalendarValue::geo_uri(latitude, values.next()),
                    );
                    entry.set_map_name();
                }
                (
                    ICalendarProperty::Geo,
                    Some(ICalendarValue::Float(latitude)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    state.import_coordinates(
                        &mut entry,
                        ICalendarValue::geo_uri(latitude, values.next()),
                    );
                }
                (
                    ICalendarProperty::Location,
                    Some(ICalendarValue::Text(value)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    if state.is_derived_from_component(&entry, &value) {
                        continue;
                    }
                    state.import_location(&mut entry, value);
                }
                (
                    ICalendarProperty::Name,
                    Some(ICalendarValue::Text(value)),
                    ICalendarComponentType::VLocation,
                ) => {
                    state.default_jsid(&value);
                    state.convert_text(&mut entry, JSCalendarProperty::Name, value);
                    state.map_component = true;
                }
                (
                    ICalendarProperty::Summary,
                    Some(ICalendarValue::Text(value)),
                    ICalendarComponentType::Participant,
                ) => {
                    state.convert_text(&mut entry, JSCalendarProperty::Name, value);
                    state.map_component = true;
                }
                (
                    ICalendarProperty::Name,
                    Some(ICalendarValue::Text(value)),
                    ICalendarComponentType::VCalendar,
                )
                | (
                    ICalendarProperty::Summary,
                    Some(ICalendarValue::Text(value)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    state
                        .entries
                        .extract_params(&mut entry.entry, &[ICalendarParameterName::Language]);
                    state.convert_text(&mut entry, JSCalendarProperty::Title, value);
                }
                (
                    ICalendarProperty::Description | ICalendarProperty::StyledDescription,
                    Some(ICalendarValue::Text(value)),
                    _,
                ) if description_source.is_some()
                    && description_source == preferred_description
                    && !state.entries.contains(JSCalendarProperty::Description) =>
                {
                    state.import_description(&mut entry, value);
                }
                (ICalendarProperty::Description | ICalendarProperty::StyledDescription, _, _)
                    if description_source
                        .is_some_and(|source| !source.is_kept_next_to(preferred_description)) =>
                {
                    continue;
                }
                (
                    ICalendarProperty::Description | ICalendarProperty::Summary,
                    _,
                    ICalendarComponentType::VAlarm,
                ) if entry.entry.is_derived() => {
                    continue;
                }
                (
                    ICalendarProperty::Acknowledged,
                    Some(ICalendarValue::PartialDateTime(value)),
                    ICalendarComponentType::VAlarm,
                ) if value.has_date_and_time() => {
                    state.convert_utc(&mut entry, JSCalendarProperty::Acknowledged, &value);
                }
                (
                    ICalendarProperty::LastModified,
                    _,
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) if state.entries.contains(JSCalendarProperty::Updated) => {
                    continue;
                }
                (
                    ICalendarProperty::LastModified,
                    Some(ICalendarValue::PartialDateTime(value)),
                    ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo
                    | ICalendarComponentType::VCalendar,
                )
                | (
                    ICalendarProperty::Dtstamp,
                    Some(ICalendarValue::PartialDateTime(value)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) if value.has_date_and_time() => {
                    state.convert_utc(&mut entry, JSCalendarProperty::Updated, &value);
                }
                (
                    ICalendarProperty::Created,
                    Some(ICalendarValue::PartialDateTime(value)),
                    ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo
                    | ICalendarComponentType::VCalendar,
                ) if value.has_date_and_time() => {
                    state.convert_utc(&mut entry, JSCalendarProperty::Created, &value);
                }
                (
                    ICalendarProperty::Dtstart,
                    Some(ICalendarValue::PartialDateTime(value)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) if value.has_date() => {
                    state.import_start(&mut entry, value, values, tz_resolver);
                }
                (
                    ICalendarProperty::Dtend,
                    Some(ICalendarValue::PartialDateTime(value)),
                    ICalendarComponentType::VEvent,
                ) if value.has_date() => {
                    state.import_end(&mut entry, value, values, tz_resolver);
                }
                (
                    ICalendarProperty::Due,
                    Some(ICalendarValue::PartialDateTime(value)),
                    ICalendarComponentType::VTodo,
                ) if value.has_date() => {
                    state.import_due(&mut entry, value, values, tz_resolver);
                }
                (
                    ICalendarProperty::Duration,
                    Some(ICalendarValue::Duration(_)),
                    ICalendarComponentType::VEvent,
                ) if state.ends_by_date => {
                    continue;
                }
                (
                    ICalendarProperty::Duration,
                    Some(ICalendarValue::Duration(value)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    state.convert_duration(&mut entry, JSCalendarProperty::Duration, value);
                }
                (
                    ICalendarProperty::EstimatedDuration,
                    Some(ICalendarValue::Duration(value)),
                    ICalendarComponentType::VTodo,
                ) => {
                    state.convert_duration(
                        &mut entry,
                        JSCalendarProperty::EstimatedDuration,
                        value,
                    );
                }
                (
                    ICalendarProperty::RecurrenceId,
                    Some(ICalendarValue::PartialDateTime(value)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) if value.has_date() => {
                    state.import_recurrence_id(&mut entry, value, values, tz_resolver);
                }
                (
                    ICalendarProperty::Rdate,
                    Some(ICalendarValue::Period(period)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) if !state.is_task_without_start() => {
                    state.import_periods(&mut entry, period, values, tz_resolver);
                }
                (
                    ICalendarProperty::Rdate | ICalendarProperty::Exdate,
                    Some(ICalendarValue::PartialDateTime(value)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) if value.has_date() && !state.is_task_without_start() => {
                    state.import_recurrence_dates(&mut entry, value, values, tz_resolver);
                }
                (
                    ICalendarProperty::Rrule,
                    Some(ICalendarValue::RecurrenceRule(value)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) if !has_rule && !state.is_task_without_start() => {
                    has_rule = true;
                    state.import_rule(&mut entry, *value);
                }
                (
                    ICalendarProperty::Method,
                    Some(ICalendarValue::Method(value)),
                    ICalendarComponentType::VCalendar,
                ) => {
                    if method.is_none() {
                        method = Some(value);
                        continue;
                    }
                    if !context.keep_repeated_methods {
                        continue;
                    }
                    entry.keep_values(ICalendarValue::Method(value), values);
                }
                (
                    ICalendarProperty::PercentComplete,
                    Some(ICalendarValue::Integer(value)),
                    ICalendarComponentType::VTodo,
                ) => {
                    state.convert(
                        &mut entry,
                        JSCalendarProperty::PercentComplete,
                        Value::Number(value.into()),
                    );
                }
                (
                    ICalendarProperty::Priority,
                    Some(ICalendarValue::Integer(value)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    state.convert(
                        &mut entry,
                        JSCalendarProperty::Priority,
                        Value::Number(value.into()),
                    );
                }
                (
                    ICalendarProperty::Sequence,
                    Some(ICalendarValue::Integer(value)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    state.sequence = value;
                    state.convert(
                        &mut entry,
                        JSCalendarProperty::Sequence,
                        Value::Number(value.into()),
                    );
                }
                (
                    ICalendarProperty::RelatedTo,
                    Some(ICalendarValue::Text(value)),
                    ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo
                    | ICalendarComponentType::VAlarm,
                ) => {
                    state.import_related_to(&mut entry, value);
                }
                (
                    ICalendarProperty::ShowWithoutTime,
                    Some(ICalendarValue::Boolean(value)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) if !state.is_dateless_task() => {
                    if !value || state.start_is_date {
                        continue;
                    }
                    state.convert(
                        &mut entry,
                        JSCalendarProperty::ShowWithoutTime,
                        Value::Bool(true),
                    );
                }
                (
                    ICalendarProperty::Status,
                    Some(ICalendarValue::Status(value)),
                    ICalendarComponentType::VEvent,
                ) => {
                    state.convert(
                        &mut entry,
                        JSCalendarProperty::Status,
                        match JSCalendarEventStatus::try_from(value) {
                            Ok(status) => Value::Element(JSCalendarValue::EventStatus(status)),
                            Err(other) => Value::Str(other.as_str().to_ascii_lowercase().into()),
                        },
                    );
                }
                (
                    ICalendarProperty::Status,
                    Some(ICalendarValue::Status(value)),
                    ICalendarComponentType::VTodo,
                ) => {
                    state.convert(
                        &mut entry,
                        JSCalendarProperty::Progress,
                        match JSCalendarProgress::try_from(value) {
                            Ok(progress) => Value::Element(JSCalendarValue::Progress(progress)),
                            Err(other) => Value::Str(other.as_str().to_ascii_lowercase().into()),
                        },
                    );
                }
                (
                    ICalendarProperty::Status,
                    Some(ICalendarValue::Text(mut value)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    value.make_ascii_lowercase();
                    let property = match state.component_type {
                        ICalendarComponentType::VTodo => JSCalendarProperty::Progress,
                        _ => JSCalendarProperty::Status,
                    };
                    state.convert_text(&mut entry, property, value);
                }
                (
                    ICalendarProperty::Transp,
                    Some(ICalendarValue::Transparency(value)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    state.convert(
                        &mut entry,
                        JSCalendarProperty::FreeBusyStatus,
                        Value::Element(JSCalendarValue::FreeBusyStatus(value.into())),
                    );
                }
                (
                    ICalendarProperty::Action,
                    Some(ICalendarValue::Action(value)),
                    ICalendarComponentType::VAlarm,
                ) => match JSCalendarAlertAction::try_from(value) {
                    Ok(action) => state.convert(
                        &mut entry,
                        JSCalendarProperty::Action,
                        Value::Element(JSCalendarValue::AlertAction(action)),
                    ),
                    Err(other) => entry.keep_values(ICalendarValue::Action(other), values),
                },
                (
                    ICalendarProperty::Trigger,
                    Some(ICalendarValue::PartialDateTime(value)),
                    ICalendarComponentType::VAlarm,
                ) if entry.entry.is_derived()
                    && value.to_timestamp() == Some(IGNORED_TRIGGER)
                    && *has_stored_trigger.get_or_insert_with(|| {
                        state.jsprop(&JSCalendarProperty::Trigger).is_some()
                    }) =>
                {
                    continue;
                }
                (
                    ICalendarProperty::Trigger,
                    Some(ICalendarValue::Duration(value)),
                    ICalendarComponentType::VAlarm,
                ) => {
                    state.import_offset_trigger(&mut entry, value);
                }
                (
                    ICalendarProperty::Trigger,
                    Some(ICalendarValue::PartialDateTime(value)),
                    ICalendarComponentType::VAlarm,
                ) if value.has_date_and_time() => {
                    state.import_absolute_trigger(&mut entry, &value);
                }
                (
                    ICalendarProperty::Uid,
                    Some(ICalendarValue::Text(value)),
                    ICalendarComponentType::VCalendar
                    | ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo,
                ) => {
                    state.uid = Some(value);
                    continue;
                }
                (ICalendarProperty::Jsid, value, _) => {
                    if let Some(ICalendarValue::Text(value)) = value
                        && value.is_member_id(state.max_id_length)
                    {
                        state.jsid = Some(value);
                    }
                    continue;
                }
                (ICalendarProperty::Jsprop, Some(ICalendarValue::Text(value)), _) => {
                    let Some(value) = state.import_jsprop(&entry, value) else {
                        continue;
                    };
                    entry.keep_values(ICalendarValue::Text(value), values);
                }
                (
                    ICalendarProperty::Version,
                    Some(ICalendarValue::Text(value)),
                    ICalendarComponentType::VCalendar,
                ) if value == JSCALENDAR_VERSION && entry.entry.params.is_empty() => {
                    continue;
                }
                (ICalendarProperty::Begin | ICalendarProperty::End, _, _) => {
                    continue;
                }
                (_, value, _) => {
                    entry.keep_values(value, values);
                }
            }

            state.add_conversion_props(entry);
        }

        if state.start_is_date {
            state.default_to_one_day();
        }
        state.default_to_recurrence_time_zone();

        if !group_objects.is_empty() {
            if let Some(method) = method {
                for object in group_objects.iter_mut().filter_map(Value::as_object_mut) {
                    object.insert_unchecked(
                        JSCalendarProperty::Method,
                        Value::Element(JSCalendarValue::Method(method.clone())),
                    );
                }
            }
            state
                .entries
                .insert(JSCalendarProperty::Entries, Value::Array(group_objects));
        }

        state
    }
}
