/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod add;
mod collapse;
mod observances;
mod resolver;

pub use resolver::TzResolver;

use super::ICalendar;

impl ICalendar {
    pub fn build_owned_tz_resolver(&self) -> TzResolver<String> {
        self.timezones()
            .filter_map(|tz| tz.timezone())
            .map(|(name, tz)| (name.to_string(), tz))
            .collect()
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/calcard/src/icalendar/timezone/tests.rs"]
mod tests;
