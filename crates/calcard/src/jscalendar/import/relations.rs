/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        IanaString,
        jsprop::{ordered::PositionIndex, text::PointerString},
    },
    icalendar::{ICalendarParameter, ICalendarParameterName, ICalendarParameterValue},
    jscalendar::{
        JSCalendarId, JSCalendarProperty, JSCalendarRelation,
        import::{EntryState, ImportedMap, State},
    },
};
use jmap_tools::{Key, Map, Value};
use std::mem;

impl<I: JSCalendarId, B: JSCalendarId> State<I, B> {
    pub(super) fn import_related_to(&mut self, entry: &mut EntryState, uid: String) {
        let mut relations: ImportedMap<I, B> = Map::from(Vec::new());
        let mut relations_index = PositionIndex::default();
        for param in mem::take(&mut entry.entry.params) {
            let relation = match (param.name, param.value) {
                (ICalendarParameterName::Reltype, ICalendarParameterValue::Reltype(value)) => {
                    match JSCalendarRelation::try_from(value) {
                        Ok(relation) => Key::Property(JSCalendarProperty::RelationValue(relation)),
                        Err(other) => Key::Borrowed(other.as_str()),
                    }
                }
                (ICalendarParameterName::Reltype, ICalendarParameterValue::Text(value)) => {
                    Key::Owned(value)
                }
                (name, value) => {
                    entry.entry.params.push(ICalendarParameter { name, value });
                    continue;
                }
            };
            relations_index.upsert(relations.as_mut_vec(), relation, Value::Bool(true));
        }

        entry.set_converted_to(|| {
            String::from_pointer([
                JSCalendarProperty::RelatedTo::<I>.to_string().as_ref(),
                uid.as_str(),
            ])
        });
        self.upsert_member(
            JSCalendarProperty::RelatedTo,
            Key::Owned(uid),
            Value::Object(Map::from(if !relations.is_empty() {
                vec![(
                    Key::Property(JSCalendarProperty::Relation),
                    Value::Object(relations),
                )]
            } else {
                vec![]
            })),
        );
    }
}
