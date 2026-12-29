/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{export::OutputBudget, jsprop::text::PointerString},
    icalendar::{ICalendarComponent, ICalendarEntry, ICalendarParameter, ICalendarProperty},
    jscalendar::{JSCalendarId, JSCalendarProperty, JSCalendarValue},
};
use jmap_tools::{Key, Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum JSPropSet {
    Exists,
    Missing,
}

impl JSPropSet {
    pub(super) fn of(exists: bool) -> Self {
        if exists {
            JSPropSet::Exists
        } else {
            JSPropSet::Missing
        }
    }
}

impl ICalendarComponent {
    pub(super) fn insert_set_jsprop<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        output: &mut OutputBudget,
        path: &[&str],
        keys: Vec<Key<'_, JSCalendarProperty<I>>>,
        set: JSPropSet,
    ) {
        if set == JSPropSet::Exists {
            for key in keys {
                let key = key.to_string();
                self.insert_encoded_jsprop::<I, B>(
                    output,
                    path.iter().copied().chain([key.as_ref()]),
                    Value::Bool(true),
                );
            }
        } else {
            self.insert_jsprop::<I, B>(
                output,
                path,
                Value::Object(Map::from(
                    keys.into_iter()
                        .map(|key| (key, Value::Bool(true)))
                        .collect::<Vec<_>>(),
                )),
            );
        }
    }

    pub(super) fn insert_jsprop<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        output: &mut OutputBudget,
        path: &[&str],
        value: Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
    ) -> bool {
        if path.last().copied() == Some(JSCalendarProperty::<I>::Excluded.to_string().as_ref()) {
            return false;
        }
        self.insert_encoded_jsprop(output, path.iter().copied(), value)
    }

    fn insert_encoded_jsprop<'p, I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        output: &mut OutputBudget,
        path: impl Iterator<Item = &'p str> + Clone,
        value: Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
    ) -> bool {
        if value.is_null() || !output.take(path.clone().map(str::len).sum()) {
            return false;
        }
        let Ok(value) = serde_json::to_string(&value) else {
            return false;
        };
        self.entries.push(
            ICalendarEntry::new(ICalendarProperty::Jsprop)
                .with_param(ICalendarParameter::jsptr(String::from_pointer(path)))
                .with_value(value),
        );
        true
    }
}
