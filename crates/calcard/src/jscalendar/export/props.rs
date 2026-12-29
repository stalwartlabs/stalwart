/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        IanaParse,
        export::OutputBudget,
        jsprop::{converted::ConvertedLookup, text::ConvertedKeys},
    },
    icalendar::{
        ICalendar, ICalendarClassification, ICalendarComponent, ICalendarComponentType,
        ICalendarProperty,
    },
    jscalendar::{JSCalendarId, JSCalendarProperty, JSCalendarValue, export::ConvertedComponent},
};
use jmap_tools::{Key, Map, Value};

impl<I: JSCalendarId, B: JSCalendarId> ConvertedComponent<'_, I, B> {
    pub(super) fn apply_conversions(
        self,
        mut component: ICalendarComponent,
        ical: &mut ICalendar,
        output: &mut OutputBudget,
    ) -> ICalendarComponent {
        if !self.properties.is_empty() {
            let converted = component.entries.len();
            component.import_properties(self.properties, output);
            if component.component_type.converts_styled_description() {
                component.settle_descriptions(converted);
            }
        }
        if !self.components.is_empty() {
            let mut jcal_components = self.components.into_iter();
            let mut stack = Vec::new();

            loop {
                if let Some(jcal_component) = jcal_components.next() {
                    let Some(items) = jcal_component.into_array() else {
                        continue;
                    };
                    let mut items = items.into_iter();

                    if let (
                        Some(Value::Str(name)),
                        Some(Value::Array(properties)),
                        Some(Value::Array(child_components)),
                    ) = (items.next(), items.next(), items.next())
                    {
                        let mut sub_component = ICalendarComponent::new(
                            ICalendarComponentType::parse(name.as_bytes()).unwrap_or_else(|| {
                                ICalendarComponentType::Other(name.to_ascii_uppercase())
                            }),
                        );
                        sub_component.import_properties(properties, output);
                        if !child_components.is_empty() {
                            stack.push((jcal_components, component));
                            jcal_components = child_components.into_iter();
                            component = sub_component;
                        } else {
                            component
                                .component_ids
                                .push(ical.push_component(sub_component));
                        }
                    }
                } else if let Some((next_components, mut parent_component)) = stack.pop() {
                    parent_component
                        .component_ids
                        .push(ical.push_component(component));
                    jcal_components = next_components;
                    component = parent_component;
                } else {
                    break;
                }
            }
        }

        component
    }

    pub(super) fn retain_class_property(&mut self, keep_unknown: bool) -> bool {
        let mut has_class = false;
        self.properties.retain(|property| {
            let Some([Value::Str(name), _, _, value, ..]) = property.as_array() else {
                return true;
            };
            if ICalendarProperty::parse(name.as_bytes()) != Some(ICalendarProperty::Class) {
                return true;
            }
            let keep = keep_unknown
                && !has_class
                && matches!(value, Value::Str(value)
                    if ICalendarClassification::parse(value.as_bytes()).is_none());
            has_class |= keep;
            keep
        });
        has_class
    }
}

impl<'x, I: JSCalendarId, B: JSCalendarId> ConvertedComponent<'x, I, B> {
    #[allow(clippy::type_complexity)]
    pub(super) fn try_from_object(
        obj: Vec<(
            Key<'x, JSCalendarProperty<I>>,
            Value<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        )>,
    ) -> Option<Self> {
        let mut converted = ConvertedComponent {
            name: ICalendarComponentType::Other(String::new()),
            converted_props: Vec::new(),
            converted_props_count: 0,
            converted_lookup: ConvertedLookup::default(),
            properties: Vec::new(),
            components: Vec::new(),
        };
        let mut has_name = false;
        for (sub_property, value) in obj {
            match (sub_property, value) {
                (Key::Property(JSCalendarProperty::ConvertedProperties), Value::Object(obj)) => {
                    let obj = obj.into_vec();
                    converted.converted_props.reserve(obj.len());
                    for (key, value) in obj {
                        converted
                            .converted_props
                            .push((key.into_converted_keys(), value));
                    }
                }
                (Key::Property(JSCalendarProperty::Properties), Value::Array(array)) => {
                    converted.properties = array;
                }
                (Key::Property(JSCalendarProperty::Components), Value::Array(array)) => {
                    converted.components = array;
                }
                (Key::Property(JSCalendarProperty::Name), Value::Str(text)) => {
                    converted.name =
                        ICalendarComponentType::parse(text.as_bytes()).unwrap_or_else(|| {
                            ICalendarComponentType::Other(text.to_ascii_uppercase())
                        });
                    has_name = true;
                }
                _ => {}
            }
        }

        if !converted.converted_props.is_empty() {
            converted
                .converted_props
                .sort_unstable_by(|a, b| a.0.cmp(&b.0));
        }

        (!converted.properties.is_empty()
            || !converted.components.is_empty()
            || has_name
            || !converted.converted_props.is_empty())
        .then_some(converted)
    }

    pub(super) fn has_component_address(&self) -> bool {
        self.converted_props.iter().any(|(keys, _)| {
            matches!(
                keys.as_slice(),
                [Key::Property(JSCalendarProperty::CalendarAddress)]
            )
        })
    }

    pub(super) fn build(
        entries: &mut Map<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
    ) -> Option<Self> {
        for (property, value) in entries.as_mut_vec() {
            if let (Key::Property(JSCalendarProperty::ICalendar), Value::Object(obj)) =
                (property, value)
            {
                return Self::try_from_object(std::mem::take(obj.as_mut_vec()));
            }
        }

        None
    }
}
