/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        IanaParse, PartialDateTime,
        blob::BlobResolver,
        export::{ExportError, RejectedPatch},
    },
    icalendar::*,
    jscalendar::{
        export::{
            ExportContext, ExportOptions, State,
            dates::EventSpan,
            measure::OutputMark,
            overrides::{InstanceTemplate, SeriesOverrides},
            root::RootMembers,
        },
        ext::{JSCalendarMapExt, JSCalendarObjectExt},
        *,
    },
};
use jmap_tools::{Key, Map, Value};
use std::mem;

impl<'x, I: JSCalendarId, B: JSCalendarId> JSCalendar<'x, I, B> {
    pub fn into_icalendar(self) -> Result<ICalendar, ExportError> {
        self.into_icalendar_with(ExportOptions::default())
    }

    pub fn into_icalendar_with<R: BlobResolver<B>>(
        self,
        options: ExportOptions<R>,
    ) -> Result<ICalendar, ExportError> {
        self.into_icalendar_with_report(options)
            .map(|(ical, _)| ical)
    }

    pub fn into_icalendar_with_report<R: BlobResolver<B>>(
        self,
        mut options: ExportOptions<R>,
    ) -> Result<(ICalendar, Vec<RejectedPatch>), ExportError> {
        let mut context = options.context::<B>();
        if let Some(blobs) = &mut context.blobs {
            blobs.add_uses(self.blob_ids());
        }
        let entries = self.0.into_object().ok_or(ExportError::NotGroup)?;
        let mut entries = if entries.is_type_or_untyped(&[JSCalendarType::Group]) {
            entries
        } else if entries.is_type_or_untyped(&[JSCalendarType::Event, JSCalendarType::Task]) {
            Map::from_iter([(
                Key::Property(JSCalendarProperty::Entries),
                Value::Array(vec![Value::Object(entries)]),
            )])
        } else {
            return Err(ExportError::NotGroup);
        };
        let mut ical = ICalendar::default();
        entries.take_prod_id();

        ical.from_jscalendar(
            State {
                tz: Default::default(),
                tz_end: Default::default(),
                tz_rid: Default::default(),
                start: Default::default(),
                recurrence_id: Default::default(),
                uid: Default::default(),
                entries,
                is_date: false,
                default_component_type: ICalendarComponentType::VCalendar,
            },
            None,
            &mut context,
        );

        context.into_result(ical)
    }

    pub fn into_inner(self) -> Value<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>> {
        self.0
    }
}

trait GroupObject {
    fn take_prod_id(&mut self);
}

impl<I: JSCalendarId, B: JSCalendarId> GroupObject
    for Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>
{
    fn take_prod_id(&mut self) {
        let key = Key::Property(JSCalendarProperty::ProdId);
        if self.lookup(&key).is_some_and(|value| !value.is_null()) {
            return;
        }
        let prod_id = self
            .lookup_mut(&Key::Property(JSCalendarProperty::Entries))
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
            .filter_map(Value::as_object_mut)
            .filter_map(|entry| entry.lookup_mut(&key))
            .find(|value| matches!(value, Value::Str(_)))
            .map(mem::take);
        if let Some(prod_id) = prod_id {
            self.insert(key, prod_id);
        }
    }
}

impl ICalendar {
    #[allow(clippy::wrong_self_convention)]
    pub(super) fn from_jscalendar<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        mut state: State<'_, I, B>,
        mut parent_component: Option<&mut ICalendarComponent>,
        options: &mut ExportContext<'_, B>,
    ) {
        if options.has_failed() {
            return;
        }
        let mark = OutputMark::new(self, &options.output);
        let entry_capacity = state.entry_capacity();
        let template = InstanceTemplate::new(&state, mark, options);
        let RootMembers {
            mut conversions,
            component_type,
            uid,
            mut locale,
            mut organizer,
            privacy,
            has_unknown_privacy,
            main_location_id,
            mut description_content_type,
            start,
            overrides,
            has_only_dates,
            has_method,
        } = RootMembers::take_from(&mut state);

        let series_is_date = state.is_date;
        state.is_date = (series_is_date && state.recurrence_id.is_none()) || has_only_dates;
        if let Some(recurrence_id) = state.recurrence_id
            && (state.is_date != series_is_date
                || state.tz.is_none() != recurrence_id.timezone().is_floating())
            && let Some(conversions) = &mut conversions
        {
            conversions.remove_dates();
        }

        let mut component =
            ICalendarComponent::new(component_type.unwrap_or(state.default_component_type));
        component.entries.reserve_exact(entry_capacity);
        if parent_component.is_none() {
            debug_assert!(self.components.is_empty());
            self.components
                .push(ICalendarComponent::new(ICalendarComponentType::VCalendar));
        }

        let tz = state.tz.unwrap_or_default();
        if let Some(start) = start.and_then(|dt| tz.resolve_local_datetime(dt)) {
            state.start = Some(start);
        }
        if let Some(dt) = state.start {
            component.push_date(
                ICalendarProperty::Dtstart,
                dt,
                state.is_date,
                &JSCalendarProperty::Start,
                &mut conversions,
                &mut options.output,
            );
        }

        if let Some(uid) = &uid {
            component.entries.push(
                ICalendarEntry::new(ICalendarProperty::Uid)
                    .import_converted(
                        &[JSCalendarProperty::Uid],
                        &mut conversions,
                        &mut options.output,
                    )
                    .with_value(uid.clone().into_owned()),
            );
        }

        let span = EventSpan {
            start: state.start,
            tz_end: state.tz_end,
            is_date: state.is_date,
        };
        let mut alarms_without_text = Vec::new();
        let mut show_without_time = None;
        let mut add_recurrence_id = state.recurrence_id.is_some();
        for (key, value) in state.entries.into_vec() {
            let Key::Property(property) = key else {
                component.insert_jsprop(&mut options.output, &[key.to_string().as_ref()], value);
                continue;
            };

            match (&property, value, &component.component_type) {
                (
                    JSCalendarProperty::Links,
                    Value::Object(obj),
                    ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo
                    | ICalendarComponentType::VCalendar,
                ) => {
                    component.import_links(obj, &mut conversions, options);
                }
                (
                    JSCalendarProperty::Participants,
                    Value::Object(obj),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    self.export_participants(
                        &mut component,
                        obj,
                        &mut conversions,
                        &mut organizer,
                        options,
                    );
                }
                (
                    JSCalendarProperty::Alerts,
                    Value::Object(obj),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    self.export_alerts(
                        &mut component,
                        obj,
                        uid.as_deref(),
                        &mut alarms_without_text,
                        options,
                    );
                }
                (
                    JSCalendarProperty::Locations,
                    Value::Object(obj),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    self.export_locations(
                        &mut component,
                        obj,
                        main_location_id.as_deref(),
                        uid.as_deref(),
                        &mut conversions,
                        options,
                    );
                }
                (
                    JSCalendarProperty::VirtualLocations,
                    Value::Object(obj),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    component.import_virtual_locations(obj, &mut conversions, options);
                }
                (
                    JSCalendarProperty::RelatedTo,
                    Value::Object(obj),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    component.import_relations(obj, &mut conversions, &mut options.output);
                }
                (
                    JSCalendarProperty::RecurrenceRule,
                    Value::Object(obj),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    component.import_recurrence_rule(
                        obj,
                        tz,
                        state.is_date,
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::Keywords,
                    Value::Object(obj),
                    ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo
                    | ICalendarComponentType::VCalendar,
                ) => {
                    component.push_converted(
                        ICalendarEntry::new(ICalendarProperty::Categories).with_values(
                            obj.into_expanded_boolean_set()
                                .map(|v| ICalendarValue::Text(v.into_string())),
                        ),
                        &property,
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::Categories,
                    Value::Object(obj),
                    ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo
                    | ICalendarComponentType::VCalendar,
                ) => {
                    for value in obj.into_expanded_boolean_set() {
                        component.push_converted(
                            ICalendarEntry::new(ICalendarProperty::Concept)
                                .with_value(ICalendarValue::Text(value.into_string())),
                            &property,
                            &mut conversions,
                            &mut options.output,
                        );
                    }
                }
                (
                    JSCalendarProperty::Privacy,
                    Value::Element(JSCalendarValue::Privacy(_)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {}
                (
                    JSCalendarProperty::Color,
                    Value::Str(text),
                    ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo
                    | ICalendarComponentType::VCalendar,
                ) => {
                    component.push_converted(
                        ICalendarEntry::new(ICalendarProperty::Color).with_value(text.into_owned()),
                        &property,
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::Title,
                    Value::Str(text),
                    ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo
                    | ICalendarComponentType::VCalendar,
                ) => {
                    let name = if component.component_type == ICalendarComponentType::VCalendar {
                        ICalendarProperty::Name
                    } else {
                        ICalendarProperty::Summary
                    };
                    component.push_converted(
                        ICalendarEntry::new(name)
                            .with_param_opt(
                                locale.take().map(|locale| {
                                    ICalendarParameter::language(locale.into_owned())
                                }),
                            )
                            .with_value(text.into_owned()),
                        &property,
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::Description,
                    Value::Str(text),
                    ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo
                    | ICalendarComponentType::VCalendar,
                ) => {
                    component.add_description(
                        text,
                        description_content_type.take(),
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::Created,
                    Value::Element(JSCalendarValue::DateTime(dt)),
                    ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo
                    | ICalendarComponentType::VCalendar,
                ) => {
                    component.push_converted(
                        ICalendarEntry::new(ICalendarProperty::Created)
                            .with_value(PartialDateTime::from_utc_timestamp(dt.timestamp)),
                        &property,
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::Updated,
                    Value::Element(JSCalendarValue::DateTime(dt)),
                    ICalendarComponentType::VEvent
                    | ICalendarComponentType::VTodo
                    | ICalendarComponentType::VCalendar,
                ) => {
                    let updated = PartialDateTime::from_utc_timestamp(dt.timestamp);
                    let is_group = component.component_type == ICalendarComponentType::VCalendar;
                    component.push_converted(
                        ICalendarEntry::new(if is_group {
                            ICalendarProperty::LastModified
                        } else {
                            ICalendarProperty::Dtstamp
                        })
                        .with_value(updated.clone()),
                        &property,
                        &mut conversions,
                        &mut options.output,
                    );
                    let has_method = has_method
                        || parent_component
                            .as_ref()
                            .is_some_and(|parent| parent.has_property(&ICalendarProperty::Method));
                    if !is_group && !has_method {
                        component.entries.push(
                            ICalendarEntry::new(ICalendarProperty::LastModified)
                                .with_value(updated),
                        );
                    }
                }
                (
                    JSCalendarProperty::Due,
                    Value::Element(JSCalendarValue::DateTime(dt)),
                    ICalendarComponentType::VTodo,
                ) => {
                    if let Some(dt) = dt
                        .to_naive_date_time()
                        .and_then(|dt| tz.resolve_local_datetime(dt))
                    {
                        component.push_date(
                            ICalendarProperty::Due,
                            dt,
                            state.is_date,
                            &property,
                            &mut conversions,
                            &mut options.output,
                        );
                    }
                }
                (
                    JSCalendarProperty::RecurrenceId,
                    Value::Element(JSCalendarValue::DateTime(dt)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    if let Some(dt) = dt
                        .to_naive_date_time()
                        .and_then(|dt| state.tz_rid.unwrap_or(tz).resolve_local_datetime(dt))
                    {
                        add_recurrence_id = false;
                        component.push_date(
                            ICalendarProperty::RecurrenceId,
                            dt,
                            state.is_date,
                            &property,
                            &mut conversions,
                            &mut options.output,
                        );
                    }
                }
                (
                    JSCalendarProperty::Duration,
                    Value::Element(JSCalendarValue::Duration(duration)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    component.import_duration(
                        duration,
                        span,
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::EstimatedDuration,
                    Value::Element(JSCalendarValue::Duration(duration)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    component.push_converted(
                        ICalendarEntry::new(ICalendarProperty::EstimatedDuration)
                            .with_value(duration),
                        &property,
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::ShowWithoutTime,
                    Value::Bool(value),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    show_without_time = Some(
                        ICalendarEntry::new(ICalendarProperty::ShowWithoutTime)
                            .with_value(value)
                            .import_converted(
                                &[JSCalendarProperty::ShowWithoutTime],
                                &mut conversions,
                                &mut options.output,
                            ),
                    );
                }
                (
                    JSCalendarProperty::Method,
                    Value::Element(JSCalendarValue::Method(method)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    if let Some(parent_component) = &mut parent_component
                        && !parent_component.has_property(&ICalendarProperty::Method)
                    {
                        parent_component.entries.push(
                            ICalendarEntry::new(ICalendarProperty::Method).with_value(method),
                        );
                    }
                }
                (
                    JSCalendarProperty::PercentComplete,
                    Value::Number(number),
                    ICalendarComponentType::VTodo,
                ) => {
                    component.import_integer(
                        ICalendarProperty::PercentComplete,
                        Value::Number(number),
                        0..=100,
                        &property,
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::Priority,
                    Value::Number(number),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    component.import_integer(
                        ICalendarProperty::Priority,
                        Value::Number(number),
                        0..=9,
                        &property,
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::Sequence,
                    Value::Number(number),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    component.import_integer(
                        ICalendarProperty::Sequence,
                        Value::Number(number),
                        0..=i64::from(i32::MAX),
                        &property,
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::ProdId,
                    Value::Str(text),
                    ICalendarComponentType::VCalendar,
                ) => {
                    component.push_converted(
                        ICalendarEntry::new(ICalendarProperty::Prodid)
                            .with_value(text.into_owned()),
                        &property,
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::Source,
                    Value::Str(text),
                    ICalendarComponentType::VCalendar,
                ) => {
                    component.push_converted(
                        ICalendarEntry::new(ICalendarProperty::Source)
                            .with_value(Uri::parse(text.into_owned())),
                        &property,
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::Progress,
                    Value::Element(JSCalendarValue::Progress(value)),
                    ICalendarComponentType::VTodo,
                ) => {
                    component.push_converted(
                        ICalendarEntry::new(ICalendarProperty::Status)
                            .with_value(ICalendarStatus::from(value)),
                        &property,
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::Status,
                    Value::Element(JSCalendarValue::EventStatus(value)),
                    ICalendarComponentType::VEvent,
                ) => {
                    component.push_converted(
                        ICalendarEntry::new(ICalendarProperty::Status)
                            .with_value(ICalendarStatus::from(value)),
                        &property,
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::Status | JSCalendarProperty::Progress,
                    Value::Str(text),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) if !text.bytes().any(|ch| ch.is_ascii_uppercase()) => {
                    component.push_converted(
                        ICalendarEntry::new(ICalendarProperty::Status).with_value(
                            ICalendarStatus::parse(text.as_bytes())
                                .map(ICalendarValue::Status)
                                .unwrap_or_else(|| ICalendarValue::Text(text.into_owned())),
                        ),
                        &property,
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::FreeBusyStatus,
                    Value::Element(JSCalendarValue::FreeBusyStatus(value)),
                    ICalendarComponentType::VEvent | ICalendarComponentType::VTodo,
                ) => {
                    component.push_converted(
                        ICalendarEntry::new(ICalendarProperty::Transp)
                            .with_value(ICalendarTransparency::from(value)),
                        &property,
                        &mut conversions,
                        &mut options.output,
                    );
                }
                (
                    JSCalendarProperty::Entries,
                    Value::Array(items),
                    ICalendarComponentType::VCalendar,
                ) => {
                    for item in items {
                        if let Some(entries) = item.into_object().filter(|entries| {
                            entries
                                .is_type_or_untyped(&[JSCalendarType::Event, JSCalendarType::Task])
                        }) {
                            self.from_jscalendar(
                                State {
                                    tz: None,
                                    tz_end: None,
                                    tz_rid: None,
                                    start: None,
                                    recurrence_id: None,
                                    uid: None,
                                    entries,
                                    is_date: false,
                                    default_component_type: ICalendarComponentType::VEvent,
                                },
                                Some(&mut component),
                                options,
                            );
                        }
                    }
                }

                (
                    JSCalendarProperty::Type
                    | JSCalendarProperty::ICalendar
                    | JSCalendarProperty::ProdId
                    | JSCalendarProperty::Uid
                    | JSCalendarProperty::MainLocationId
                    | JSCalendarProperty::Start
                    | JSCalendarProperty::TimeZone
                    | JSCalendarProperty::EndTimeZone
                    | JSCalendarProperty::RecurrenceIdTimeZone
                    | JSCalendarProperty::Locale
                    | JSCalendarProperty::OrganizerCalendarAddress
                    | JSCalendarProperty::SentBy
                    | JSCalendarProperty::DescriptionContentType
                    | JSCalendarProperty::Version
                    | JSCalendarProperty::Excluded
                    | JSCalendarProperty::RecurrenceOverrides,
                    _,
                    _,
                )
                | (_, Value::Null, _) => {}
                (property, value, _) => {
                    if !property.is_metadata() {
                        component.insert_jsprop(
                            &mut options.output,
                            &[property.to_string().as_ref()],
                            value,
                        );
                    }
                }
            }
        }

        for (property, value) in [
            (JSCalendarProperty::<I>::Locale, locale),
            (
                JSCalendarProperty::DescriptionContentType,
                description_content_type,
            ),
        ] {
            if let Some(value) = value {
                component.insert_jsprop::<I, B>(
                    &mut options.output,
                    &[property.to_string().as_ref()],
                    Value::Str(value),
                );
            }
        }

        if !alarms_without_text.is_empty()
            && let Some(text) = component
                .property(&ICalendarProperty::Summary)
                .and_then(|entry| entry.values.first())
                .and_then(ICalendarValue::as_text)
                .or(uid.as_deref())
                .map(str::to_string)
        {
            self.add_alarm_texts(alarms_without_text, &text, &mut options.output);
        }

        if component.component_type == ICalendarComponentType::VEvent {
            component.keep_end_time_zone::<I, B>(state.tz, state.tz_end, &mut options.output);
        }

        if let Some(overrides) = overrides {
            self.export_overrides(
                &mut component,
                SeriesOverrides {
                    overrides,
                    start,
                    tz,
                    tz_rid: state.tz_rid,
                    is_date: state.is_date,
                    uid: uid.as_deref(),
                    privacy,
                },
                template,
                &mut conversions,
                parent_component.as_deref_mut(),
                options,
            );
        }

        organizer.write_to(&mut component, &mut conversions, &mut options.output);

        if add_recurrence_id && let Some(dt) = state.recurrence_id {
            component.push_date(
                ICalendarProperty::RecurrenceId,
                dt,
                series_is_date,
                &JSCalendarProperty::RecurrenceId,
                &mut conversions,
                &mut options.output,
            );
        }

        if let Some(show_without_time) = show_without_time {
            component.import_show_without_time::<I, B>(show_without_time, &mut options.output);
        }

        if matches!(
            component.component_type,
            ICalendarComponentType::VEvent | ICalendarComponentType::VTodo
        ) {
            component.import_privacy(
                privacy,
                has_unknown_privacy,
                &mut conversions,
                &mut options.output,
            );
        }

        if let Some(conversions) = conversions {
            component = conversions.apply_conversions(component, self, &mut options.output);
        }

        if component.component_type == ICalendarComponentType::VCalendar
            && !component
                .entries
                .iter()
                .any(|entry| entry.name == ICalendarProperty::Version)
        {
            component.entries.push(
                ICalendarEntry::new(ICalendarProperty::Version).with_value("2.0".to_string()),
            );
        }

        if let Some(parent_component) = parent_component {
            parent_component
                .component_ids
                .push(self.push_component(component));
        } else if let Some(root) = self.components.first_mut() {
            *root = component;
        }
    }

    pub(crate) fn push_component(&mut self, component: ICalendarComponent) -> u32 {
        let comp_num = self.components.len();
        self.components.push(component);
        comp_num as u32
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/calcard/src/jscalendar/export/convert/tests.rs"]
mod tests;
