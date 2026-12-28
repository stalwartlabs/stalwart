/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::storage::dav::{FORBIDDEN_FILE_NAME_CHARS, MAX_DAV_FILE_NAME_LEN};
use std::borrow::Cow;
use unicode_normalization::{UnicodeNormalization, char::decompose_canonical, is_nfc, is_nfd};
use utils::text::{PushFolded, casefold};

const COMBINING_YPOGEGRAMMENI: char = '\u{345}';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileNameError {
    InvalidLength,
    ForbiddenCharacter,
    Reserved,
}

#[derive(Debug, Clone, Copy)]
pub struct FileName<'x>(&'x str);

impl<'x> FileName<'x> {
    pub fn new(name: &'x str) -> Self {
        FileName(name)
    }

    pub fn validate(self) -> Result<(), FileNameError> {
        if !(1..=MAX_DAV_FILE_NAME_LEN).contains(&self.0.len()) {
            Err(FileNameError::InvalidLength)
        } else if self
            .0
            .contains(|c: char| FORBIDDEN_FILE_NAME_CHARS.contains(c) || c.is_control())
        {
            Err(FileNameError::ForbiddenCharacter)
        } else if self.is_reserved() {
            Err(FileNameError::Reserved)
        } else {
            Ok(())
        }
    }

    pub fn is_normalized(self) -> bool {
        self.0.is_ascii() || is_nfc(self.0)
    }

    pub fn fold(self, case_insensitive: bool) -> Cow<'x, str> {
        if !case_insensitive {
            Cow::Borrowed(self.0)
        } else if self.0.is_ascii() {
            casefold(self.0)
        } else {
            Cow::Owned(self.fold_canonical())
        }
    }

    fn fold_canonical(self) -> String {
        let mut folded = String::with_capacity(self.0.len() + self.0.len() / 2);
        let mut is_reordered = false;
        for char in self.0.chars() {
            decompose_canonical(char, |part| {
                is_reordered |= part == COMBINING_YPOGEGRAMMENI;
                folded.push_folded(part);
            });
        }
        if is_reordered {
            folded = casefold(&self.0.nfd().collect::<String>()).into_owned();
        }
        if is_nfd(&folded) {
            folded
        } else {
            folded.nfd().collect()
        }
    }

    pub fn is_reserved(self) -> bool {
        let stem = match self.0.split_once('.') {
            Some((stem, _)) if !stem.is_empty() => stem,
            _ => self.0,
        };
        self.is_reserved_stem() || FileName(stem).is_reserved_stem()
    }

    fn is_reserved_stem(self) -> bool {
        hashify::set_ignore_case!(
            self.0.as_bytes(),
            ".",
            "..",
            "CON",
            "PRN",
            "AUX",
            "NUL",
            "COM0",
            "COM1",
            "COM2",
            "COM3",
            "COM4",
            "COM5",
            "COM6",
            "COM7",
            "COM8",
            "COM9",
            "LPT0",
            "LPT1",
            "LPT2",
            "LPT3",
            "LPT4",
            "LPT5",
            "LPT6",
            "LPT7",
            "LPT8",
            "LPT9",
        )
    }
}

impl FileNameError {
    pub fn description(self) -> &'static str {
        match self {
            FileNameError::InvalidLength => "Name must be between 1 and 255 octets.",
            FileNameError::ForbiddenCharacter => "Name contains a forbidden character.",
            FileNameError::Reserved => "Name is reserved and cannot be used.",
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/groupware/src/file/write/name/tests.rs"]
mod tests;
