/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use calcard::icalendar::{ICalendar, ICalendarParameterName, ICalendarProperty};
use common::i18n::{Locale, find_locale};
use groupware::scheduling::Email;
use memchr::memchr2_iter;
use std::{collections::hash_map::Entry, ptr};
use store::ahash::{AHashMap, AHashSet};

const LANGUAGE_PARAMETER: &[u8] = b"language=";
const RSVP_FALSE_PARAMETER: &[u8] = b"rsvp=false";

#[derive(Default)]
pub(super) struct RecipientLocales {
    by_address: AHashMap<String, &'static Locale>,
    pub locales: Vec<&'static Locale>,
    no_rsvp: AHashSet<String>,
}

impl RecipientLocales {
    pub fn parse(ical: &str, default: &'static Locale) -> Self {
        let mut result = RecipientLocales::default();
        let has_language = has_language_parameter(ical.as_bytes());
        if !has_language && !has_parameter(ical.as_bytes(), RSVP_FALSE_PARAMETER) {
            return result;
        }
        let Ok(ical) = ICalendar::parse(ical) else {
            return result;
        };
        for entry in ical
            .components
            .iter()
            .flat_map(|component| component.entries.iter())
            .filter(|entry| entry.name == ICalendarProperty::Attendee)
        {
            let Some(email) = entry
                .values
                .first()
                .and_then(|value| value.as_text())
                .and_then(|address| Email::new(address, &[]))
            else {
                continue;
            };
            if entry
                .parameter(&ICalendarParameterName::Rsvp)
                .and_then(|value| value.as_bool())
                == Some(false)
            {
                result.no_rsvp.insert(email.email.clone());
            }
            let Some(locale) = entry
                .parameter(&ICalendarParameterName::Language)
                .and_then(|value| value.as_text())
                .and_then(find_locale)
                .filter(|_| has_language)
            else {
                continue;
            };
            let Entry::Vacant(vacant) = result.by_address.entry(email.email) else {
                continue;
            };
            vacant.insert(locale);
            if !ptr::eq(locale, default)
                && !result.locales.iter().any(|known| ptr::eq(*known, locale))
            {
                result.locales.push(locale);
            }
        }
        result
    }

    pub fn get(&self, address: &str, default: &'static Locale) -> &'static Locale {
        self.by_address.get(address).copied().unwrap_or(default)
    }

    pub fn wants_rsvp(&self, address: &str) -> bool {
        !self.no_rsvp.contains(address)
    }
}

fn has_language_parameter(data: &[u8]) -> bool {
    has_parameter(data, LANGUAGE_PARAMETER)
}

fn has_parameter(data: &[u8], pattern: &[u8]) -> bool {
    let Some(&first) = pattern.first() else {
        return false;
    };
    memchr2_iter(first.to_ascii_uppercase(), first, data).any(|pos| {
        data.get(pos..)
            .is_some_and(|candidate| starts_with_unfolded(candidate, pattern))
    })
}

fn starts_with_unfolded(mut data: &[u8], pattern: &[u8]) -> bool {
    for expected in pattern {
        match skip_folds(data).split_first() {
            Some((ch, rest)) if ch.to_ascii_lowercase() == *expected => data = rest,
            _ => return false,
        }
    }
    true
}

fn skip_folds(mut data: &[u8]) -> &[u8] {
    loop {
        match data.strip_prefix(b"\r").unwrap_or(data) {
            [b'\n', b' ' | b'\t', rest @ ..] => data = rest,
            _ => return data,
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../../stalwart-tests/unit/services/src/task_manager/tasks/imip/locales/tests.rs"]
mod tests;
