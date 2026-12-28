/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        export::OutputBudget,
        timezone::{NaiveTimestamp, Tz, ZonedDateTime},
    },
    datecalc::rrule::RRule,
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarProperty,
        ICalendarValue,
    },
    jscalendar::{
        JSCalendarDateTime, JSCalendarId, JSCalendarPrivacy, JSCalendarProperty, JSCalendarValue,
        export::{ConvertedComponent, ExportContext, State, measure::OutputMark},
        ext::JSCalendarObjectExt,
        overrides::{DateMarker, OverrideTemplate},
    },
};
use ahash::{AHashMap, AHashSet};
use jiff::civil;
use jmap_tools::{Key, Map, Value};

pub(super) struct InstanceTemplate<'x, I: JSCalendarId, B: JSCalendarId> {
    template: OverrideTemplate<'x, I, B>,
    measured_from: Option<OutputMark>,
}

pub(super) struct SeriesOverrides<'x, I: JSCalendarId, B: JSCalendarId> {
    pub(super) overrides: Map<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
    pub(super) start: Option<civil::DateTime>,
    pub(super) tz: Tz,
    pub(super) tz_rid: Option<Tz>,
    pub(super) is_date: bool,
    pub(super) uid: Option<&'x str>,
    pub(super) privacy: Option<JSCalendarPrivacy>,
}

#[derive(Clone, Copy)]
struct InstanceDate {
    key: JSCalendarDateTime,
    dt: ZonedDateTime,
    marker: Option<DateMarker>,
}

struct RecurrenceDates {
    property: ICalendarProperty,
    dates: Vec<ZonedDateTime>,
    converted: Vec<(usize, Vec<ZonedDateTime>)>,
}

impl<'x, I: JSCalendarId, B: JSCalendarId> InstanceTemplate<'x, I, B> {
    pub(super) fn new(
        state: &State<'x, I, B>,
        mark: OutputMark,
        context: &mut ExportContext<'_, B>,
    ) -> Option<Self> {
        let Some(Value::Object(overrides)) = state
            .entries
            .lookup(&Key::Property(JSCalendarProperty::RecurrenceOverrides))
        else {
            return None;
        };
        if !matches!(
            state.default_component_type,
            ICalendarComponentType::VEvent | ICalendarComponentType::VTodo
        ) {
            return None;
        }
        let instances = OverrideTemplate::uses(&state.entries, overrides);
        if instances == 0 {
            return None;
        }

        let template = OverrideTemplate::new(&state.entries, instances);
        if let Some(blobs) = &mut context.blobs {
            blobs.add_uses(template.blob_uses());
        }
        let measured_from = template
            .needs_measuring(instances, &mut context.output)
            .then_some(mark);

        Some(Self {
            template,
            measured_from,
        })
    }
}

impl<I: JSCalendarId, B: JSCalendarId> OverrideTemplate<'_, I, B> {
    #[inline(never)]
    fn needs_measuring(&self, instances: usize, output: &mut OutputBudget) -> bool {
        let is_measured = !output.allows(self.written_size().saturating_mul(instances));
        if is_measured {
            let used = output.used();
            output.take(self.text_size());
            output.set_used(used);
        }
        is_measured
    }
}

impl ICalendar {
    pub(super) fn export_overrides<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        component: &mut ICalendarComponent,
        series: SeriesOverrides<'_, I, B>,
        mut template: Option<InstanceTemplate<'_, I, B>>,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        mut parent: Option<&mut ICalendarComponent>,
        context: &mut ExportContext<'_, B>,
    ) {
        let measures_dates = match template.as_ref().and_then(|t| t.measured_from) {
            Some(mark) => {
                context
                    .output
                    .set_used(mark.measure(self) + component.text_size());
                true
            }
            None => false,
        };
        let mut exdates = RecurrenceDates::new(ICalendarProperty::Exdate);
        let mut rdates = RecurrenceDates::new(ICalendarProperty::Rdate);
        let converted_dates = conversions
            .as_ref()
            .map(ConvertedComponent::override_dates)
            .unwrap_or_default();
        let non_instances = series.start.map(|start| {
            component.non_recurrence_instances(
                start,
                series.tz,
                series.is_date,
                series
                    .overrides
                    .iter()
                    .filter_map(|(key, patch)| match (key, patch) {
                        (Key::Property(JSCalendarProperty::DateTime(dt)), Value::Object(patch))
                            if !patch
                                .contains_true(&Key::Property(JSCalendarProperty::Excluded)) =>
                        {
                            Some(dt.timestamp)
                        }
                        _ => None,
                    }),
                context.max_expansions,
                &mut context.unproductive_budget,
            )
        });
        let has_rule = component.has_property(&ICalendarProperty::Rrule);

        for (key, value) in series.overrides.into_vec() {
            if context.has_failed() {
                break;
            }
            let (Key::Property(JSCalendarProperty::DateTime(key)), Value::Object(mut patch)) =
                (key, value)
            else {
                continue;
            };
            patch.as_mut_vec().retain(|(key, value)| {
                !matches!(key, Key::Property(JSCalendarProperty::Excluded))
                    || matches!(value, Value::Bool(true))
            });
            let Some(dt) = key
                .to_naive_date_time()
                .and_then(|dt| series.tz.resolve_local_datetime(dt))
            else {
                continue;
            };
            let date = InstanceDate {
                key,
                dt,
                marker: converted_dates.get(&key).copied(),
            };

            if patch.contains_true(&Key::Property(JSCalendarProperty::Excluded)) {
                exdates.add(component, date, conversions, &mut context.output);
                continue;
            }

            let is_rdate = date.marker.is_some_and(|marker| marker.is_rdate)
                || non_instances
                    .as_ref()
                    .map_or(!has_rule || patch.is_empty(), |dates| {
                        dates.contains(&key.timestamp)
                    });
            let period = date
                .marker
                .filter(|marker| marker.is_period)
                .and_then(|_| patch.lookup(&Key::Property(JSCalendarProperty::Duration)))
                .and_then(|duration| match duration {
                    Value::Element(JSCalendarValue::Duration(duration)) => Some(duration.clone()),
                    _ => None,
                });
            let is_only_rdate = patch.len() == usize::from(period.is_some());
            if let Some(duration) = period {
                component.entries.push(
                    date.converted_entry(
                        ICalendarProperty::Rdate,
                        conversions,
                        &mut context.output,
                    )
                    .with_period(dt, duration),
                );
            } else if is_rdate {
                rdates.add(component, date, conversions, &mut context.output);
            }
            if is_only_rdate {
                continue;
            }

            let Some(InstanceTemplate { template, .. }) = &mut template else {
                continue;
            };
            let instance = template.instance(key);
            let mut instance = match template.apply_patch(instance, patch) {
                Ok(instance) => instance,
                Err(pointer) => {
                    context.reject_patch(key.to_rfc3339(), pointer);
                    if !is_rdate && non_instances.is_none() {
                        rdates.add(component, date, conversions, &mut context.output);
                    }
                    continue;
                }
            };
            if let Some(privacy) = series.privacy {
                instance.upsert(
                    Key::Property(JSCalendarProperty::Privacy),
                    Value::Element(JSCalendarValue::Privacy(privacy)),
                );
            }
            let mark = OutputMark::new(self, &context.output);
            self.from_jscalendar(
                State {
                    tz: None,
                    tz_end: None,
                    tz_rid: series.tz_rid,
                    start: None,
                    recurrence_id: Some(dt),
                    entries: instance,
                    uid: series.uid,
                    is_date: series.is_date,
                    default_component_type: component.component_type.clone(),
                },
                parent.as_deref_mut(),
                context,
            );
            if measures_dates {
                context.output.set_used(mark.measure(self));
            }
        }

        rdates.write_to(component, series.is_date);
        exdates.write_to(component, series.is_date);
    }
}

impl<I: JSCalendarId, B: JSCalendarId> ConvertedComponent<'_, I, B> {
    fn override_dates(&self) -> AHashMap<JSCalendarDateTime, DateMarker> {
        self.converted_props
            .iter()
            .filter_map(|(keys, value)| DateMarker::from_converted(keys, value))
            .collect()
    }
}

impl InstanceDate {
    fn converted_entry<I: JSCalendarId, B: JSCalendarId>(
        &self,
        property: ICalendarProperty,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        output: &mut OutputBudget,
    ) -> ICalendarEntry {
        ICalendarEntry {
            name: property.clone(),
            ..ICalendarEntry::new(property).import_converted(
                &[
                    JSCalendarProperty::RecurrenceOverrides,
                    JSCalendarProperty::DateTime(self.key),
                ],
                conversions,
                output,
            )
        }
    }
}

impl RecurrenceDates {
    fn new(property: ICalendarProperty) -> Self {
        Self {
            property,
            dates: Vec::new(),
            converted: Vec::new(),
        }
    }

    fn add<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        component: &mut ICalendarComponent,
        date: InstanceDate,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        output: &mut OutputBudget,
    ) {
        if date.marker.is_some() {
            let entry = date.converted_entry(self.property.clone(), conversions, output);
            self.converted
                .push((component.entries.len(), vec![date.dt]));
            component.entries.push(entry);
        } else {
            self.push(date.dt);
        }
    }

    fn push(&mut self, dt: ZonedDateTime) {
        match self.converted.last_mut() {
            Some((_, dates)) => dates.push(dt),
            None => self.dates.push(dt),
        }
    }

    fn write_to(self, component: &mut ICalendarComponent, is_date: bool) {
        for (index, dates) in self.converted {
            if let Some(entry) = component.entries.get_mut(index) {
                let converted =
                    std::mem::replace(entry, ICalendarEntry::new(self.property.clone()));
                *entry = converted.with_dates(dates, is_date);
            }
        }
        if !self.dates.is_empty() {
            component
                .entries
                .push(ICalendarEntry::new(self.property).with_dates(self.dates, is_date));
        }
    }
}

impl ICalendarComponent {
    fn non_recurrence_instances(
        &self,
        start: civil::DateTime,
        tz: Tz,
        is_date: bool,
        candidates: impl Iterator<Item = i64>,
        max_expansions: usize,
        unproductive_budget: &mut usize,
    ) -> AHashSet<i64> {
        let start_timestamp = start.naive_timestamp();
        let mut pending = candidates.collect::<AHashSet<_>>();
        let rule = self
            .entries
            .iter()
            .find_map(|entry| match entry.values.first() {
                Some(ICalendarValue::RecurrenceRule(rule))
                    if entry.name == ICalendarProperty::Rrule =>
                {
                    Some(rule.as_ref())
                }
                _ => None,
            });

        if rule.is_some() {
            pending.remove(&start_timestamp);
        }
        if let Some(rule) = rule
            && let Some(zoned_start) = tz.from_local(start)
            && let Ok(rule) = RRule::from_ical(rule, zoned_start, is_date)
            && let Some(last) = pending
                .iter()
                .filter(|candidate| **candidate > start_timestamp)
                .max()
                .copied()
        {
            let mut instances = rule.iter().with_unproductive_budget(*unproductive_budget);
            for date in instances.by_ref().take(max_expansions) {
                let date = date.naive_timestamp();
                if date > last || (pending.remove(&date) && pending.is_empty()) {
                    break;
                }
            }
            *unproductive_budget = instances.unproductive_budget();
        }

        pending
    }
}
