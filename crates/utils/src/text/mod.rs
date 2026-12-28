/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod case;
mod casefold;
mod count;
mod cow_str;
mod encode;
mod ignore_case;
mod needle;
mod rank;
mod segments;
mod set;
mod split;

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/utils/src/text/tests.rs"]
mod tests;

pub use case::{CaseChange, lowercase, uppercase};
pub use casefold::{PushFolded, casefold, simple_casefold};
pub use count::{
    count_chars, count_lowercase, count_uppercase, count_whitespace, has_digits, is_lowercase,
    is_uppercase,
};
pub use cow_str::CowStr;
pub use encode::{hex_encode, hex_encode_into, utf8_lossy, validate_utf8};
pub use ignore_case::{IgnoreCaseNeedle, contains_ignore_case};
pub use needle::ConstNeedle;
pub use set::ConstSet;
pub use split::{SplitWords, split_words, substring};
