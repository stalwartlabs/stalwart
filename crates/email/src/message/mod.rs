/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub mod body;
pub mod copy;
pub mod crlf;
pub mod delete;
pub mod delivery;
pub mod headers;
pub mod index;
pub mod ingest;
pub mod ingest_metadata;
pub mod jmap;
pub mod mdn;
pub mod messagedata;
pub mod metadata;
pub mod query;
pub mod sortkeys;
pub mod thread;

pub(crate) fn is_valid_date(date: &mail_parser::DateTime) -> bool {
    let days_in_month = match date.month {
        4 | 6 | 9 | 11 => 30,
        2 if date.year.is_multiple_of(4)
            && (!date.year.is_multiple_of(100) || date.year.is_multiple_of(400)) =>
        {
            29
        }
        2 => 28,
        _ => 31,
    };
    date.is_valid() && date.day <= days_in_month
}
