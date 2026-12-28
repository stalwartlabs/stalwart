/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    jscontact::{
        JSContactId, JSContactKind, JSContactProperty, JSContactValue,
        export::{State, props::JSContactValueExt},
    },
    vcard::{VCardEntry, VCardParameter, VCardProperty, VCardValue, VCardValueType},
};
use jmap_tools::{Key, Value};

#[derive(Debug, Clone)]
pub(super) struct AnniversaryEntries {
    date: Option<VCardProperty>,
    place: Option<VCardProperty>,
}

impl AnniversaryEntries {
    fn of(kind: JSContactKind) -> Option<Self> {
        kind.select([
            (
                JSContactKind::Birth,
                (VCardProperty::Bday, Some(VCardProperty::Birthplace)),
            ),
            (
                JSContactKind::Death,
                (VCardProperty::Deathdate, Some(VCardProperty::Deathplace)),
            ),
            (JSContactKind::Wedding, (VCardProperty::Anniversary, None)),
        ])
        .map(|(date, place)| Self {
            date: Some(date),
            place,
        })
    }
}

trait AnniversaryPlace {
    fn is_place(&self) -> bool;
}

impl<I: JSContactId, B: JSContactId> AnniversaryPlace
    for Value<'_, JSContactProperty<I>, JSContactValue<I, B>>
{
    fn is_place(&self) -> bool {
        self.as_object().is_some_and(|place| {
            place.iter().any(|(key, value)| {
                matches!(
                    key,
                    Key::Property(JSContactProperty::Full | JSContactProperty::Coordinates)
                ) && matches!(value, Value::Str(_) | Value::Element(_))
            })
        })
    }
}

impl<'x, I: JSContactId, B: JSContactId> State<'x, I, B> {
    pub(super) fn export_anniversaries(
        &mut self,
        anniversaries: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
    ) {
        let property = JSContactProperty::<I>::Anniversaries;
        let is_localized = self.language.is_some();
        let mut unconverted = Vec::new();
        let mut has_converted = false;

        for (id, anniversary) in anniversaries.into_expanded_object() {
            let kind = self.object_kind(&property, &id, &anniversary);
            let entries = kind.and_then(AnniversaryEntries::of).or_else(|| {
                if is_localized {
                    self.defaults
                        .anniversaries
                        .get(id.to_string().as_ref())
                        .cloned()
                } else {
                    None
                }
            });
            let Some(mut entries) = entries else {
                unconverted.push((id, anniversary));
                continue;
            };
            let written = (self.defaults.is_tracked && !is_localized).then(|| entries.clone());
            let mut date = None;
            let mut place = None;
            let mut members = Vec::new();

            for (member, value) in anniversary.into_expanded_object() {
                match member {
                    Key::Property(JSContactProperty::Date) if entries.date.is_some() => {
                        match value.into_anniversary() {
                            Ok(converted) => date = Some(converted),
                            Err(value) => members.push((member, value)),
                        }
                    }
                    Key::Property(JSContactProperty::Place)
                        if entries.place.is_some() && value.is_place() =>
                    {
                        self.import_place(&id, value, &mut entries, &mut place);
                    }
                    _ => members.push((member, value)),
                }
            }

            if date.is_none() && place.is_none() && !is_localized {
                unconverted.push((id, Value::Object(members.into_iter().collect())));
                continue;
            }

            if let Some(written) = written {
                self.defaults.anniversaries.insert_if_absent(
                    id.to_string().into_owned(),
                    AnniversaryEntries {
                        date: written.date.filter(|_| date.is_some()),
                        place: written.place.filter(|_| place.is_some()),
                    },
                );
            }

            for (member, value) in members {
                if member != Key::Property(JSContactProperty::Kind) {
                    self.insert_unknown_member(&property, &id, &member, value);
                }
            }

            if let Some(place) = place {
                self.insert_vcard(
                    &[JSContactProperty::Anniversaries, JSContactProperty::Place],
                    place.with_param(VCardParameter::prop_id(id.to_string().into_owned())),
                );
            }

            if let Some((date, calscale)) = date
                && let Some(property) = entries.date
            {
                self.insert_vcard(
                    &[JSContactProperty::Anniversaries, JSContactProperty::Date],
                    VCardEntry::new(property)
                        .with_param_opt(calscale.map(VCardParameter::calscale))
                        .with_param(VCardParameter::prop_id(id.into_string()))
                        .with_value(VCardValue::PartialDateTime(date)),
                );
            }
            has_converted = true;
        }

        self.insert_unconverted(&property, unconverted, has_converted);
    }

    fn import_place(
        &mut self,
        id: &Key<'x, JSContactProperty<I>>,
        members: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
        entries: &mut AnniversaryEntries,
        place: &mut Option<VCardEntry>,
    ) {
        for (member, value) in members.into_expanded_object() {
            let value_type = match member {
                Key::Property(JSContactProperty::Full) if entries.place.is_some() => None,
                Key::Property(JSContactProperty::Coordinates) if entries.place.is_some() => {
                    Some(VCardParameter::value(VCardValueType::Uri))
                }
                member => {
                    self.insert_jsprop(
                        &[
                            JSContactProperty::Anniversaries::<I>.to_string().as_ref(),
                            id.to_string().as_ref(),
                            JSContactProperty::Place::<I>.to_string().as_ref(),
                            member.to_string().as_ref(),
                        ],
                        value,
                    );
                    continue;
                }
            };
            if let Some(text) = value.into_owned_string()
                && let Some(property) = entries.place.take()
            {
                *place = Some(
                    VCardEntry::new(property)
                        .with_value(text)
                        .with_param_opt(value_type),
                );
            }
        }
    }
}
