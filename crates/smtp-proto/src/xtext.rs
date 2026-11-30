/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use std::fmt::{self, Display, Write};

pub struct XText<'x>(pub &'x str);

pub struct Utf8AddrXText<'x>(pub &'x str);

impl XText<'_> {
    pub fn is_printable(&self) -> bool {
        self.0.bytes().all(|ch| matches!(ch, b'\t' | b' '..=b'~'))
    }
}

impl Display for XText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for ch in self.0.bytes() {
            if matches!(ch, b'!'..=b'*' | b','..=b'<' | b'>'..=b'~') {
                f.write_char(char::from(ch))?;
            } else {
                write!(f, "+{ch:02X}")?;
            }
        }
        Ok(())
    }
}

impl Display for Utf8AddrXText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut rest = self.0;
        while let Some((run, ch, tail)) = rest
            .bytes()
            .position(|ch| !matches!(ch, b'!'..=b'*' | b','..=b'<' | b'>'..=b'[' | b']'..=b'~'))
            .and_then(|pos| rest.split_at_checked(pos))
            .and_then(|(run, tail)| {
                let mut chars = tail.chars();
                chars.next().map(|ch| (run, ch, chars.as_str()))
            })
        {
            f.write_str(run)?;
            write!(f, "\\x{{{:02X}}}", u32::from(ch))?;
            rest = tail;
        }
        f.write_str(rest)
    }
}
