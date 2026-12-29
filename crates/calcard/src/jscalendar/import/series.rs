/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::timezone::Tz,
    icalendar::ICalendarComponentType,
    jscalendar::{
        JSCalendarDateTime, JSCalendarId, JSCalendarPrivacy, JSCalendarProperty, JSCalendarValue,
        ext::JSCalendarKeyExt, import::State,
    },
};
use jmap_tools::{JsonPointerItem, Key, Value};
use std::{cmp::Ordering, vec::IntoIter};

pub(super) struct SeriesIter<I: JSCalendarId, B: JSCalendarId>(IntoIter<State<I, B>>);

pub(super) struct Series<I: JSCalendarId, B: JSCalendarId> {
    pub(super) main: State<I, B>,
    pub(super) instances: Vec<State<I, B>>,
}

impl<I: JSCalendarId, B: JSCalendarId> SeriesIter<I, B> {
    pub(super) fn new(mut components: Vec<State<I, B>>) -> Self {
        components.sort_by(|a, b| match a.uid.cmp(&b.uid) {
            Ordering::Equal if a.uid.is_none() => a
                .recurrence_id
                .is_some()
                .cmp(&b.recurrence_id.is_some())
                .then_with(|| a.recurrence_sequence().cmp(&b.recurrence_sequence())),
            Ordering::Equal => a
                .is_task()
                .cmp(&b.is_task())
                .then_with(|| a.recurrence_id.is_some().cmp(&b.recurrence_id.is_some()))
                .then_with(|| a.is_main().cmp(&b.is_main()))
                .then_with(|| a.recurrence_sequence().cmp(&b.recurrence_sequence())),
            other => other,
        });
        Self(components.into_iter())
    }

    fn count_while(&self, matches: impl Fn(&State<I, B>) -> bool) -> usize {
        self.0
            .as_slice()
            .iter()
            .take_while(|next| matches(next))
            .count()
    }
}

impl<I: JSCalendarId, B: JSCalendarId> Iterator for SeriesIter<I, B> {
    type Item = Series<I, B>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut main = self.0.next()?;
        let mut instances = Vec::new();

        if main.uid.is_some() {
            if main.recurrence_id.is_none() {
                let overrides = if main.is_main() {
                    self.count_while(|next| {
                        next.is_same_series(&main) && next.recurrence_id.is_some()
                    })
                } else {
                    0
                };
                main.recurrence_overrides.0.reserve_exact(overrides);
                let mut privacy = main.privacy();
                for instance in self.0.by_ref().take(overrides) {
                    privacy = privacy.max(instance.privacy());
                    main.push_override(instance);
                }
                if let Some(privacy) = privacy {
                    main.raise_privacy(privacy);
                }
            } else {
                let others = self.count_while(|next| next.is_same_series(&main));
                instances.extend(self.0.by_ref().take(others));
                if let Some(privacy) = instances
                    .iter()
                    .filter_map(State::privacy)
                    .max()
                    .max(main.privacy())
                {
                    main.raise_privacy(privacy);
                    for instance in &mut instances {
                        instance.raise_privacy(privacy);
                    }
                }
            }
        }
        main.start_at_recurrence_id();

        Some(Series { main, instances })
    }
}

impl<I: JSCalendarId, B: JSCalendarId> State<I, B> {
    fn is_task(&self) -> bool {
        self.component_type == ICalendarComponentType::VTodo
    }

    fn is_main(&self) -> bool {
        self.recurs && self.recurrence_id.is_none()
    }

    fn is_same_series(&self, other: &Self) -> bool {
        self.uid == other.uid && self.component_type == other.component_type
    }

    fn push_override(&mut self, mut instance: Self) {
        let Some(recurrence_id) = instance.recurrence_id.take() else {
            return;
        };
        instance.uid = None;
        instance.is_recurrence_instance = true;
        instance.inherit_time_zone(self.tz_start);
        instance.remove_forbidden_override_patches();
        self.recurrence_overrides.0.push((
            JSCalendarDateTime::local_in(recurrence_id, self.tz_start),
            instance,
        ));
    }

    pub(super) fn inherit_time_zone(&mut self, tz: Option<Tz>) {
        if self.entries.contains(JSCalendarProperty::Start) || (tz.is_none() && self.due.is_some())
        {
            return;
        }
        if let Some(due) = self.due {
            self.entries.insert(
                JSCalendarProperty::Due,
                Value::Element(JSCalendarValue::DateTime(JSCalendarDateTime::local_in(
                    due, tz,
                ))),
            );
        }
        self.tz_start = tz;
    }

    pub(super) fn start_at_recurrence_id(&mut self) {
        if let Some(recurrence_id) = self.recurrence_id
            && !self.has_start_or_due()
        {
            self.entries.insert(
                JSCalendarProperty::Start,
                Value::Element(JSCalendarValue::DateTime(JSCalendarDateTime::new(
                    recurrence_id.naive_timestamp(),
                    true,
                ))),
            );
            if self.recurrence_id_is_date {
                self.default_to_one_day();
            }
        }
    }

    pub(super) fn recurrence_sequence(&self) -> Option<i64> {
        self.recurrence_id.map(|_| self.sequence)
    }

    pub(super) fn privacy(&self) -> Option<JSCalendarPrivacy> {
        match self.entries.get(JSCalendarProperty::Privacy) {
            Some(Value::Element(JSCalendarValue::Privacy(privacy))) => Some(*privacy),
            Some(_) => Some(JSCalendarPrivacy::Private),
            None => self
                .has_unknown_privacy
                .then_some(JSCalendarPrivacy::Private),
        }
    }

    pub(super) fn raise_privacy(&mut self, privacy: JSCalendarPrivacy) {
        if self.privacy().unwrap_or(JSCalendarPrivacy::Public) < privacy {
            self.entries.insert(
                JSCalendarProperty::Privacy,
                Value::Element(JSCalendarValue::Privacy(privacy)),
            );
            self.patch_objects.retain(|(pointer, _)| {
                !matches!(
                    pointer.first(),
                    Some(JsonPointerItem::Key(Key::Property(
                        JSCalendarProperty::Privacy
                    )))
                )
            });
        }
    }

    pub(super) fn merge_privacy(&mut self, privacy: JSCalendarPrivacy) {
        let privacy = self
            .privacy()
            .map_or(privacy, |current| current.max(privacy));
        self.entries.insert(
            JSCalendarProperty::Privacy,
            Value::Element(JSCalendarValue::Privacy(privacy)),
        );
    }

    pub(super) fn remove_forbidden_override_patches(&mut self) {
        self.entries.retain(
            |key| !matches!(key, Key::Property(property) if property.is_forbidden_override_patch()),
        );
        self.patch_objects
            .retain(|(pointer, _)| !JSCalendarProperty::is_forbidden_override_pointer(pointer));
        self.ical_converted_properties.retain(|converted_to, _| {
            !Key::<JSCalendarProperty<I>>::Borrowed(converted_to).is_series_converted_property()
        });
    }
}
