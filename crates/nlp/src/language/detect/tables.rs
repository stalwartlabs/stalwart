/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    lang::Lang,
    script::{NO_SCRIPT, Script},
    trigram::{Character, FOREIGN, LanguageGroup, TrigramRow},
};

include!(concat!(env!("OUT_DIR"), "/languages.rs"));

const BLOCK_CHARS: usize = 16;

#[inline(always)]
pub(super) fn script_index(ch: char) -> usize {
    let code = ch as usize;
    match SCRIPT_BLOCKS.get(code / BLOCK_CHARS) {
        Some(&block) => usize::from(SCRIPT_PATTERNS[usize::from(block)][code % BLOCK_CHARS]),
        None => match ch {
            '\u{10e60}'..='\u{10e7f}' | '\u{1ee00}'..='\u{1eeff}' => Script::Arabic as usize,
            _ => NO_SCRIPT,
        },
    }
}
