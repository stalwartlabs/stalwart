/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

macro_rules! card_view {
    () => {
        impl Card {
            pub fn uid(&self) -> Option<&str> {
                self.property(&VCardProperty::Uid)
                    .and_then(|entry| entry.values.first())
                    .and_then(|value| value.as_text())
            }

            pub fn property(&self, prop: &VCardProperty) -> Option<&Entry> {
                self.entries.iter().find(|entry| &entry.name == prop)
            }

            pub fn properties<'x, 'y: 'x>(
                &'x self,
                prop: &'y VCardProperty,
            ) -> impl Iterator<Item = &'x Entry> + 'x {
                self.entries.iter().filter(move |entry| &entry.name == prop)
            }

            pub fn version(&self) -> Option<VCardVersion> {
                self.property(&VCardProperty::Version)
                    .and_then(|entry| entry.values.first())
                    .and_then(|value| value.as_text())
                    .and_then(VCardVersion::try_parse)
            }
        }

        impl Entry {
            #[inline]
            pub fn parameters(
                &self,
                prop: &VCardParameterName,
            ) -> impl Iterator<Item = &ParameterValue> {
                self.params
                    .iter()
                    .filter(move |param| &param.name == prop)
                    .map(|param| &param.value)
            }
        }

        impl Property {
            pub(crate) fn legacy_max_values(&self) -> usize {
                match self {
                    Property::N => LEGACY_N_COMPONENTS,
                    Property::Adr => LEGACY_ADR_COMPONENTS,
                    _ => usize::MAX,
                }
            }
        }

        impl Value {
            pub fn as_text(&self) -> Option<&str> {
                match self {
                    Value::Text(v) => Some(v.as_str()),
                    Value::Sex(v) => Some(v.as_str()),
                    Value::GramGender(v) => Some(v.as_str()),
                    Value::Kind(v) => Some(v.as_str()),
                    Value::Component(v) => v.first().map(|text| text.as_str()),
                    Value::Integer(_)
                    | Value::Float(_)
                    | Value::Boolean(_)
                    | Value::PartialDateTime(_)
                    | Value::Binary(_) => None,
                }
            }

            pub fn as_integer(&self) -> Option<i64> {
                match self {
                    Value::Integer(v) => Some(v.to_native()),
                    _ => None,
                }
            }

            pub fn as_boolean(&self) -> Option<bool> {
                match self {
                    Value::Boolean(v) => Some(*v),
                    _ => None,
                }
            }

            pub fn as_partial_date_time(&self) -> Option<&DateValue> {
                match self {
                    Value::PartialDateTime(v) => Some(v),
                    _ => None,
                }
            }

            pub fn as_binary(&self) -> Option<&BinaryValue> {
                match self {
                    Value::Binary(v) => Some(v),
                    _ => None,
                }
            }
        }

        impl ParameterValue {
            pub fn as_text(&self) -> Option<&str> {
                match self {
                    ParameterValue::Text(v) => Some(v.as_str()),
                    ParameterValue::ValueType(v) => Some(v.as_str()),
                    ParameterValue::Type(v) => Some(v.as_str()),
                    ParameterValue::Calscale(v) => Some(v.as_str()),
                    ParameterValue::Level(v) => Some(v.as_str()),
                    ParameterValue::Phonetic(v) => Some(v.as_str()),
                    ParameterValue::Jscomps(_)
                    | ParameterValue::Integer(_)
                    | ParameterValue::Timestamp(_)
                    | ParameterValue::Bool(_)
                    | ParameterValue::Null => None,
                }
            }

            pub fn as_type(&self) -> Option<IanaType<&TypeValue, &str>> {
                match self {
                    ParameterValue::Type(v) => Some(IanaType::Iana(v)),
                    ParameterValue::Text(v) => Some(IanaType::Other(v.as_str())),
                    _ => None,
                }
            }

            pub(crate) fn as_value_type(&self) -> Option<IanaType<&ValueType, &str>> {
                match self {
                    ParameterValue::ValueType(v) => Some(IanaType::Iana(v)),
                    ParameterValue::Text(v) => Some(IanaType::Other(v.as_str())),
                    _ => None,
                }
            }

            pub fn as_bool(&self) -> Option<IanaType<bool, &str>> {
                match self {
                    ParameterValue::Bool(v) => Some(IanaType::Iana(*v)),
                    ParameterValue::Text(v) => Some(IanaType::Other(v.as_str())),
                    _ => None,
                }
            }

            pub fn as_integer(&self) -> Option<IanaType<u32, &str>> {
                match self {
                    ParameterValue::Integer(v) => Some(IanaType::Iana(v.to_native())),
                    ParameterValue::Text(v) => Some(IanaType::Other(v.as_str())),
                    _ => None,
                }
            }
        }
    };
}

mod live {
    use super::super::{
        VCard as Card, VCardEntry as Entry, VCardParameterName,
        VCardParameterValue as ParameterValue, VCardProperty, VCardProperty as Property,
        VCardType as TypeValue, VCardValue as Value, VCardValueType as ValueType, VCardVersion,
        types::{LEGACY_ADR_COMPONENTS, LEGACY_N_COMPONENTS},
    };
    use crate::common::{
        Data as BinaryValue, IanaString, IanaType, Native, PartialDateTime as DateValue,
    };

    card_view!();
}

#[cfg(feature = "rkyv")]
mod archived {
    use super::super::{
        ArchivedVCard as Card, ArchivedVCardEntry as Entry,
        ArchivedVCardParameterValue as ParameterValue, ArchivedVCardProperty as Property,
        ArchivedVCardType as TypeValue, ArchivedVCardValue as Value,
        ArchivedVCardValueType as ValueType, VCardParameterName, VCardProperty, VCardVersion,
        types::{LEGACY_ADR_COMPONENTS, LEGACY_N_COMPONENTS},
    };
    use crate::common::{
        ArchivedData as BinaryValue, ArchivedPartialDateTime as DateValue, IanaString, IanaType,
    };

    card_view!();
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/calcard/src/vcard/view/tests.rs"]
mod tests;
