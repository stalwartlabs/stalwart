/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    JSCalendarMap,
    ext::{OverrideMapExt, OverrideValueExt},
};
use crate::{
    common::{elements::Elements, jsprop::text::ConvertedKeys},
    jscalendar::{
        JSCalendarDateTime, JSCalendarId, JSCalendarProperty, JSCalendarValue,
        ext::{JSCalendarKeyExt, JSCalendarObjectExt, JSCalendarPatch},
    },
};
use ahash::AHashSet;
use jmap_tools::{JsonPointerHandler, Key, Map, Value};
use std::ptr;

const WRITTEN_MEMBER_SIZE: usize = 8;

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct SeriesDates {
    start: Option<JSCalendarDateTime>,
    due: Option<JSCalendarDateTime>,
}

pub(crate) struct OverrideTemplate<'x, I: JSCalendarId, B: JSCalendarId> {
    entries: JSCalendarMap<'x, I, B>,
    dates: SeriesDates,
    has_participants: bool,
    uses: usize,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DateMarker {
    pub(crate) is_rdate: bool,
    pub(crate) is_period: bool,
}

impl DateMarker {
    pub(crate) fn from_converted<I: JSCalendarId, B: JSCalendarId>(
        keys: &[Key<'_, JSCalendarProperty<I>>],
        property: &Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
    ) -> Option<(JSCalendarDateTime, Self)> {
        let [
            Key::Property(JSCalendarProperty::RecurrenceOverrides),
            Key::Property(JSCalendarProperty::DateTime(date)),
        ] = keys
        else {
            return None;
        };
        let has_text = |name, expected: &str| {
            property
                .as_object_and_get(&Key::Property(name))
                .and_then(Value::as_str)
                .is_some_and(|text| text.eq_ignore_ascii_case(expected))
        };
        let is_rdate = has_text(JSCalendarProperty::Name, "rdate");
        Some((
            *date,
            Self {
                is_rdate,
                is_period: is_rdate && has_text(JSCalendarProperty::ValueType, "period"),
            },
        ))
    }
}

impl SeriesDates {
    pub(super) fn new<I: JSCalendarId, B: JSCalendarId>(base: &JSCalendarMap<'_, I, B>) -> Self {
        let mut dates = SeriesDates::default();
        for (key, value) in base.iter() {
            match (key, value) {
                (
                    Key::Property(JSCalendarProperty::Start),
                    Value::Element(JSCalendarValue::DateTime(dt)),
                ) => dates.start = Some(*dt),
                (
                    Key::Property(JSCalendarProperty::Due),
                    Value::Element(JSCalendarValue::DateTime(dt)),
                ) => dates.due = Some(*dt),
                _ => {}
            }
        }
        dates
    }

    pub(super) fn instance(
        &self,
        recurrence_id: JSCalendarDateTime,
    ) -> (Option<JSCalendarDateTime>, Option<JSCalendarDateTime>) {
        let Some(start) = self.start else {
            return (None, self.due);
        };
        let rid = JSCalendarDateTime::new(recurrence_id.timestamp, true);
        (
            Some(rid),
            self.due.map(|due| {
                JSCalendarDateTime::new(
                    due.timestamp + (rid.timestamp - start.timestamp),
                    due.is_local,
                )
            }),
        )
    }
}

trait SeriesMapExt<I: JSCalendarId>: Sized {
    fn last_object(&self, property: &JSCalendarProperty<I>) -> Option<&Self>;
    fn period_dates(&self) -> AHashSet<JSCalendarDateTime>;
    fn reaches_template(&self, is_period: impl FnMut() -> bool) -> bool;
}

impl<I: JSCalendarId, B: JSCalendarId> SeriesMapExt<I> for JSCalendarMap<'_, I, B> {
    fn last_object(&self, property: &JSCalendarProperty<I>) -> Option<&Self> {
        self.as_vec()
            .iter()
            .rev()
            .find_map(|(key, value)| match (key, value) {
                (Key::Property(key), Value::Object(obj)) if key == property => Some(obj),
                _ => None,
            })
    }

    fn period_dates(&self) -> AHashSet<JSCalendarDateTime> {
        self.last_object(&JSCalendarProperty::ICalendar)
            .into_iter()
            .flat_map(|ical| ical.iter())
            .filter_map(|(key, value)| match (key, value) {
                (Key::Property(JSCalendarProperty::ConvertedProperties), Value::Object(props)) => {
                    Some(props.iter())
                }
                _ => None,
            })
            .flatten()
            .filter_map(|(key, value)| {
                DateMarker::from_converted(&key.clone().into_converted_keys(), value)
            })
            .filter(|(_, marker)| marker.is_period)
            .map(|(date, _)| date)
            .collect()
    }

    fn reaches_template(&self, mut is_period: impl FnMut() -> bool) -> bool {
        let exported = || {
            self.iter().filter(|(key, value)| {
                !key.is_forbidden_override_key()
                    && (!matches!(key, Key::Property(JSCalendarProperty::Excluded))
                        || matches!(value, Value::Bool(true)))
            })
        };
        let mut members = exported();
        match (members.next(), members.next()) {
            (None, _) => false,
            (Some((key, Value::Element(JSCalendarValue::Duration(_)))), None)
                if key.same_key(&Key::Property(JSCalendarProperty::Duration)) && is_period() =>
            {
                false
            }
            _ => !exported().any(|(key, value)| {
                matches!(value, Value::Bool(true))
                    && key.same_key(&Key::Property(JSCalendarProperty::Excluded))
            }),
        }
    }
}

impl<'x, I: JSCalendarId, B: JSCalendarId> OverrideTemplate<'x, I, B> {
    pub(crate) fn uses(
        base: &JSCalendarMap<'x, I, B>,
        overrides: &JSCalendarMap<'x, I, B>,
    ) -> usize {
        let instances = overrides
            .values()
            .filter(|patch| patch.is_instance_patch())
            .count();
        if instances == 0
            || !base
                .last_object(&JSCalendarProperty::RecurrenceOverrides)
                .is_some_and(|exported| ptr::eq(exported, overrides))
        {
            return instances;
        }
        let mut periods = None;
        let has_instance = overrides.iter().any(|(key, patch)| match (key, patch) {
            (Key::Property(JSCalendarProperty::DateTime(dt)), Value::Object(patch)) => patch
                .reaches_template(|| {
                    periods
                        .get_or_insert_with(|| base.period_dates())
                        .contains(dt)
                }),
            _ => false,
        });
        if has_instance { instances } else { 0 }
    }

    pub(crate) fn new(base: &JSCalendarMap<'x, I, B>, uses: usize) -> Self {
        let mut entries = Map::from(Vec::with_capacity(base.len()));
        let mut has_participants = false;

        for (key, value) in base.iter() {
            match (key, value) {
                (Key::Property(property), _) if property.is_series_property() => {}
                (Key::Property(JSCalendarProperty::ICalendar), Value::Object(obj)) => {
                    if let Some(obj) = obj.instance_ical() {
                        entries.insert_unchecked(key.clone(), Value::Object(obj));
                    }
                }
                (Key::Property(JSCalendarProperty::Participants), Value::Object(obj)) => {
                    has_participants = !obj.is_empty();
                    entries.insert_unchecked(key.clone(), value.clone());
                }
                _ => {
                    entries.insert_unchecked(key.clone(), value.clone());
                }
            }
        }

        Self {
            entries,
            dates: SeriesDates::new(base),
            has_participants,
            uses,
        }
    }

    pub(crate) fn text_size(&self) -> usize {
        self.entries.values().map(OverrideValueExt::text_size).sum()
    }

    pub(crate) fn written_size(&self) -> usize {
        self.entries.written_size(WRITTEN_MEMBER_SIZE)
    }

    pub(crate) fn blob_uses(&self) -> impl Iterator<Item = &B> {
        Elements::from_values(self.entries.values())
            .filter_map(|element| match element {
                JSCalendarValue::BlobId(blob_id) => Some(blob_id),
                _ => None,
            })
            .flat_map(|blob_id| std::iter::repeat_n(blob_id, self.uses))
    }

    pub(crate) fn instance(
        &mut self,
        recurrence_id: JSCalendarDateTime,
    ) -> JSCalendarMap<'x, I, B> {
        let (start, due) = self.dates.instance(recurrence_id);
        for (property, dt) in [
            (JSCalendarProperty::Start, start),
            (JSCalendarProperty::Due, due),
        ] {
            if let Some(dt) = dt
                && let Some(value) = self.entries.lookup_mut(&Key::Property(property))
            {
                *value = Value::Element(JSCalendarValue::DateTime(dt));
            }
        }

        self.uses = self.uses.saturating_sub(1);
        if self.uses == 0 {
            std::mem::take(&mut self.entries)
        } else {
            self.entries.clone()
        }
    }

    pub(crate) fn apply_patch(
        &self,
        instance: JSCalendarMap<'x, I, B>,
        patch: JSCalendarMap<'x, I, B>,
    ) -> Result<JSCalendarMap<'x, I, B>, String> {
        let mut instance = Value::Object(instance);
        let mut invalid_pointer = None;

        for (key, value) in patch.into_vec() {
            match key {
                Key::Property(JSCalendarProperty::Pointer(pointer)) => {
                    if !instance.patch_jptr(pointer.iter(), value) && invalid_pointer.is_none() {
                        invalid_pointer = Some(pointer.to_string());
                    }
                }
                Key::Property(JSCalendarProperty::Excluded) => {}
                key => {
                    if let Value::Object(entries) = &mut instance {
                        if value.is_null() {
                            if let Some(pos) = entries.key_position(&key) {
                                entries.as_mut_vec().remove(pos);
                            }
                        } else {
                            entries.upsert(key, value);
                        }
                    }
                }
            }
        }

        let Value::Object(mut instance) = instance else {
            return Err(invalid_pointer.unwrap_or_default());
        };

        if self.has_participants
            && instance
                .lookup(&Key::Property(JSCalendarProperty::Participants))
                .and_then(Value::as_object)
                .is_none_or(|participants| participants.is_empty())
        {
            instance.as_mut_vec().retain(|(key, _)| {
                !matches!(
                    key,
                    Key::Property(
                        JSCalendarProperty::OrganizerCalendarAddress | JSCalendarProperty::SentBy
                    )
                )
            });
        }

        match invalid_pointer {
            Some(pointer) => Err(pointer),
            None => Ok(instance),
        }
    }
}
