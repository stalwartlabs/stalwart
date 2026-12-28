/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::export::OutputBudget,
    icalendar::{
        ICalendarComponent, ICalendarEntry, ICalendarParameterName, ICalendarParameterValue,
        ICalendarProperty,
    },
    jscalendar::{
        JSCalendarId, JSCalendarProperty, JSCalendarValue,
        export::{ConvertedComponent, jsprop::JSPropSet},
    },
};
use jmap_tools::{Key, Map, Value};

impl ICalendarComponent {
    pub(super) fn import_relations<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        relations: Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        output: &mut OutputBudget,
    ) {
        for (id, value) in relations.into_vec() {
            let mut entry = ICalendarEntry::new(ICalendarProperty::RelatedTo);

            for (property, value) in value.into_expanded_object() {
                match (property, value) {
                    (Key::Property(JSCalendarProperty::Relation), Value::Object(relations)) => {
                        let vendor_relations = entry.add_set_params(
                            ICalendarParameterName::Reltype,
                            relations,
                            |property| match property {
                                JSCalendarProperty::RelationValue(relation) => {
                                    Some(ICalendarParameterValue::Reltype((*relation).into()))
                                }
                                _ => None,
                            },
                        );
                        if !vendor_relations.is_empty() {
                            self.insert_set_jsprop::<I, B>(
                                output,
                                &[
                                    JSCalendarProperty::RelatedTo::<I>.to_string().as_ref(),
                                    id.to_string().as_ref(),
                                    JSCalendarProperty::Relation::<I>.to_string().as_ref(),
                                ],
                                vendor_relations,
                                JSPropSet::of(
                                    entry.has_parameter(&ICalendarParameterName::Reltype),
                                ),
                            );
                        }
                    }
                    (
                        Key::Property(JSCalendarProperty::Type | JSCalendarProperty::ICalendar),
                        _,
                    ) => {}
                    (property, value) => {
                        self.insert_jsprop(
                            output,
                            &[
                                JSCalendarProperty::RelatedTo::<I>.to_string().as_ref(),
                                id.to_string().as_ref(),
                                property.to_string().as_ref(),
                            ],
                            value,
                        );
                    }
                }
            }

            self.entries
                .push(entry.with_value(id.into_string()).import_converted(
                    &[JSCalendarProperty::RelatedTo],
                    conversions,
                    output,
                ));
        }
    }
}
