/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use ahash::AHashSet;

pub(crate) fn distinct_size<'x>(binaries: impl Iterator<Item = &'x [u8]>) -> usize {
    let mut distinct: AHashSet<&[u8]> = AHashSet::new();
    let mut size = 0usize;

    for data in binaries {
        if distinct.insert(data) {
            size = size.saturating_add(data.len());
        }
    }

    size
}

macro_rules! embedded_data {
    () => {
        impl Calendar {
            pub fn blob_binaries(&self) -> impl Iterator<Item = &[u8]> {
                self.components
                    .iter()
                    .filter(|component| component.component_type.converts_links())
                    .flat_map(|component| component.entries.iter())
                    .filter(|entry| {
                        matches!(
                            entry.name,
                            CalendarProperty::Attach | CalendarProperty::Image
                        )
                    })
                    .filter_map(|entry| entry.values.first().and_then(|value| value.binary_bytes()))
            }

            pub(crate) fn embedded_binaries(&self) -> impl Iterator<Item = &[u8]> {
                self.components
                    .iter()
                    .flat_map(|component| component.entries.iter())
                    .flat_map(|entry| entry.values.iter())
                    .filter_map(|value| match value {
                        CalendarValue::Binary(data) => Some(data.as_slice()),
                        CalendarValue::Uri(UriValue::Data(data)) => Some(data.data.as_slice()),
                        _ => None,
                    })
            }

            pub fn embedded_size(&self) -> usize {
                distinct_size(self.embedded_binaries())
            }
        }

        impl Card {
            pub fn blob_binaries(&self) -> impl Iterator<Item = &[u8]> {
                self.entries
                    .iter()
                    .filter(|entry| {
                        matches!(
                            entry.name,
                            CardProperty::Photo | CardProperty::Logo | CardProperty::Sound
                        )
                    })
                    .filter_map(|entry| match entry.values.first() {
                        Some(CardValue::Binary(data)) if !data.data.is_empty() => {
                            Some(data.data.as_slice())
                        }
                        _ => None,
                    })
            }

            pub(crate) fn embedded_binaries(&self) -> impl Iterator<Item = &[u8]> {
                self.entries
                    .iter()
                    .flat_map(|entry| entry.values.iter())
                    .filter_map(|value| match value {
                        CardValue::Binary(data) => Some(data.data.as_slice()),
                        _ => None,
                    })
            }

            pub fn embedded_size(&self) -> usize {
                distinct_size(self.embedded_binaries())
            }
        }
    };
}

mod live {
    use super::distinct_size;
    use crate::{
        icalendar::{
            ICalendar as Calendar, ICalendarProperty as CalendarProperty,
            ICalendarValue as CalendarValue, Uri as UriValue,
        },
        vcard::{VCard as Card, VCardProperty as CardProperty, VCardValue as CardValue},
    };

    embedded_data!();
}

#[cfg(feature = "rkyv")]
mod archived {
    use super::distinct_size;
    use crate::{
        icalendar::{
            ArchivedICalendar as Calendar, ArchivedICalendarProperty as CalendarProperty,
            ArchivedICalendarValue as CalendarValue, ArchivedUri as UriValue,
        },
        vcard::{
            ArchivedVCard as Card, ArchivedVCardProperty as CardProperty,
            ArchivedVCardValue as CardValue,
        },
    };

    embedded_data!();
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/calcard/src/common/embedded/tests.rs"]
mod tests;
