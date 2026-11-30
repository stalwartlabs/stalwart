/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Command,
    receiver::{Request, Token, bad},
};

impl Request<Command> {
    pub fn parse_compress(self) -> trc::Result<()> {
        match self.tokens.as_slice() {
            [Token::Argument(algorithm)] if algorithm.eq_ignore_ascii_case(b"DEFLATE") => Ok(()),
            [_] => Err(bad(self.tag, "Unsupported compression algorithm.")),
            _ => Err(bad(self.tag, "Expected: COMPRESS DEFLATE.")),
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/imap-proto/src/parser/compress/tests.rs"]
mod tests;
