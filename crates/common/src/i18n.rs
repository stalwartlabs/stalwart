/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

include!(concat!(env!("OUT_DIR"), "/locales.rs"));

const TRADITIONAL_CHINESE: [&str; 4] = ["hant", "tw", "hk", "mo"];

pub fn locale_or_default(name: &str) -> &'static Locale {
    find_locale(name).unwrap_or(&EN_US_LOCALES)
}

pub fn find_locale(name: &str) -> Option<&'static Locale> {
    if let Some(locale) = locale(name) {
        return Some(locale);
    }

    let mut subtags = name.split(['_', '-']);
    let language = subtags.next().unwrap_or(name);

    if language.eq_ignore_ascii_case("zh")
        && subtags.any(|subtag| {
            TRADITIONAL_CHINESE
                .iter()
                .any(|variant| subtag.eq_ignore_ascii_case(variant))
        })
    {
        return Some(&ZH_TW_LOCALES);
    }

    locale_by_language(language)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/common/src/i18n/tests.rs"]
mod tests;
