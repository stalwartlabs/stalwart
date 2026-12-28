/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        IanaType, PartialDateTime,
        jsprop::{MAX_ID_LENGTH, text::PointerString},
        timezone::Tz,
    },
    icalendar::{
        ICalendarEntry, ICalendarParameterName, ICalendarProperty, ICalendarValue,
        ICalendarValueType, Uri, timezone::TzResolver,
    },
    jscalendar::{
        JSCalendarDateTime, JSCalendarId, JSCalendarProperty,
        import::{
            ConvertedTo, EntryState, ICalendarConvertedProperty, ICalendarParams, RemainingValues,
            State, members::MemberId,
        },
    },
};
use smallvec::SmallVec;
use std::borrow::Cow;

trait PrependValue {
    fn prepend(self, first: Option<ICalendarValue>) -> SmallVec<ICalendarValue, 1>;
}

impl PrependValue for RemainingValues {
    fn prepend(self, first: Option<ICalendarValue>) -> SmallVec<ICalendarValue, 1> {
        let mut values = SmallVec::with_capacity(usize::from(first.is_some()) + self.len());
        values.extend(first);
        values.extend(self);
        values
    }
}

impl EntryState {
    pub(super) fn new(entry: ICalendarEntry, keep_converted_path: bool) -> Self {
        Self {
            entry,
            converted_to: None,
            map_name: false,
            keep_converted_path,
        }
    }

    pub(super) fn keep_values(
        &mut self,
        first: impl Into<Option<ICalendarValue>>,
        rest: RemainingValues,
    ) {
        self.entry.values = rest.prepend(first.into());
    }

    pub(super) fn resolve_tz(&self, tz_resolver: &TzResolver<String>) -> Option<Tz> {
        self.entry.tz_id().and_then(|id| tz_resolver.resolve(id))
    }

    pub(super) fn take_date_tz(
        &mut self,
        value: &PartialDateTime,
        tz_resolver: &TzResolver<String>,
    ) -> Option<Tz> {
        if value.has_time() {
            self.resolve_tz(tz_resolver)
        } else {
            self.remove_param(&ICalendarParameterName::Tzid);
            None
        }
    }

    pub(super) fn remove_tz_id(&mut self, tz: Option<Tz>) {
        if let Some(name) = tz.and_then(|tz| tz.name())
            && self.entry.tz_id() == Some(name.as_ref())
        {
            self.remove_param(&ICalendarParameterName::Tzid);
        }
    }

    pub(super) fn remove_param(&mut self, name: &ICalendarParameterName) {
        self.entry.params.retain(|param| &param.name != name);
    }

    pub(super) fn set_converted_to(&mut self, converted_to: impl FnOnce() -> String) {
        self.converted_to = Some(ConvertedTo::Pointer(
            if self.keep_converted_path && (self.map_name || !self.entry.params.is_empty()) {
                converted_to()
            } else {
                String::new()
            },
        ));
    }

    pub(super) fn set_converted_to_property<I: JSCalendarId>(
        &mut self,
        property: &JSCalendarProperty<I>,
    ) {
        self.converted_to = Some(match property.static_name() {
            Some(name) => ConvertedTo::Name(name),
            None => ConvertedTo::Pointer(String::from_pointer([property.to_string().as_ref()])),
        });
    }

    pub(super) fn set_map_name(&mut self) {
        self.map_name = true;
    }
}

impl ConvertedTo {
    fn into_string(self) -> String {
        match self {
            ConvertedTo::Name(name) => String::from_pointer([name]),
            ConvertedTo::Pointer(pointer) => pointer,
        }
    }
}

impl<I: JSCalendarId, B: JSCalendarId> State<I, B> {
    pub(super) fn add_period_conversion_prop(&mut self, recurrence_id: JSCalendarDateTime) {
        if self.include_ical_components {
            self.ical_converted_properties.insert_if_absent(
                recurrence_id.override_pointer::<I>(),
                ICalendarConvertedProperty {
                    name: ICalendarProperty::Rdate,
                    value_type: Some(IanaType::Iana(ICalendarValueType::Period)),
                    params: ICalendarParams::default(),
                },
            );
        }
    }

    pub(super) fn add_conversion_props(&mut self, mut entry: EntryState) {
        if !self.include_ical_components {
            return;
        }
        let Some(converted_to) = entry.converted_to.take() else {
            self.ical_properties.push(entry.into_jcal());
            return;
        };
        if !entry.map_name && entry.entry.params.is_empty() {
            return;
        }

        let mut value_type = None;
        let converted_to = converted_to.into_string();
        if let Some(property) = self.ical_converted_properties.get_mut(&converted_to) {
            entry.jcal_parameters(&mut property.params, &mut value_type);
            return;
        }

        let mut params = ICalendarParams::default();
        entry.jcal_parameters(&mut params, &mut value_type);
        if !params.is_empty() || value_type.is_some() || entry.map_name {
            self.ical_converted_properties.push(
                converted_to,
                ICalendarConvertedProperty {
                    name: entry.entry.name,
                    value_type,
                    params,
                },
            );
        }
    }
}

impl ICalendarEntry {
    pub(super) fn member_id(&self, max_length: usize) -> Option<&str> {
        self.jsid().filter(|jsid| jsid.is_member_id(max_length))
    }

    pub fn participant_id(&self) -> Option<Cow<'_, str>> {
        if let Some(jsid) = self.member_id(MAX_ID_LENGTH) {
            return Some(Cow::Borrowed(jsid));
        }
        let default_id = match self.values.first()? {
            ICalendarValue::Text(address) | ICalendarValue::Uri(Uri::Location(address)) => {
                address.default_member_id()
            }
            ICalendarValue::Uri(uri) => uri.to_unwrapped_string().default_member_id(),
            _ => return None,
        };
        Some(Cow::Owned(default_id))
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/calcard/src/jscalendar/import/entry/tests.rs"]
mod tests;
