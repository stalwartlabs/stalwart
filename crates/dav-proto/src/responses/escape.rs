/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::charset::{CharSet, NONCHARACTER_LEAD, NONCHARACTER_SECOND};

const CDATA_START: &str = "<![CDATA[";
const CDATA_END: &[u8] = b"]]>";
const NONCHARACTER_LEN: usize = 3;

pub(super) trait XmlEscape {
    fn write_escaped_to(&self, out: &mut String);
}

pub(super) trait XmlCdataEscape {
    fn write_cdata_escaped_to(&self, out: &mut String);
}

pub(super) trait WriteCdata {
    fn write_cdata_with(&mut self, write: impl FnOnce(&mut Self) -> bool) -> bool;
}

trait CdataText {
    fn write_cdata_text(&self, out: &mut String);
    fn write_cdata_sections(&self, out: &mut String) -> bool;
    fn without_forbidden(&self) -> String;
}

trait XmlBytes {
    fn is_plain_cdata(&self) -> bool;
    fn is_cdata_end(&self, pos: usize) -> bool;
    fn is_noncharacter(&self, pos: usize) -> bool;
}

struct Escaper<'x> {
    text: &'x str,
    start: usize,
    out: &'x mut String,
}

impl<T: AsRef<str>> XmlEscape for T {
    fn write_escaped_to(&self, out: &mut String) {
        let text = self.as_ref();
        let mut escaper = Escaper {
            text,
            start: 0,
            out,
        };
        CharSet::Text.for_each_mark(text.as_bytes(), |pos| escaper.replace(pos));
        escaper.push_until(text.len());
    }
}

impl Escaper<'_> {
    fn replace(&mut self, pos: usize) {
        let bytes = self.text.as_bytes();
        let len = match bytes.get(pos) {
            Some(&NONCHARACTER_LEAD) if bytes.is_noncharacter(pos) => NONCHARACTER_LEN,
            Some(&NONCHARACTER_LEAD) => return,
            _ => 1,
        };
        if self.start < pos {
            self.push_until(pos);
        }
        self.start = pos + len;
        match bytes.get(pos) {
            Some(b'<') => self.out.push_str("&lt;"),
            Some(b'>') => self.out.push_str("&gt;"),
            Some(b'&') => self.out.push_str("&amp;"),
            Some(b'"') => self.out.push_str("&quot;"),
            Some(b'\'') => self.out.push_str("&apos;"),
            _ => {}
        }
    }

    fn split_cdata(&mut self, pos: usize) {
        self.push_until(pos);
        self.out.push_str("]]]]><![CDATA[>");
        self.start = pos + CDATA_END.len();
    }

    fn push_until(&mut self, end: usize) {
        self.out
            .push_str(self.text.get(self.start..end).unwrap_or_default());
    }
}

impl<T: AsRef<str>> XmlCdataEscape for T {
    fn write_cdata_escaped_to(&self, out: &mut String) {
        out.push_str(CDATA_START);
        self.as_ref().write_cdata_text(out);
        out.push_str("]]>");
    }
}

impl WriteCdata for String {
    fn write_cdata_with(&mut self, write: impl FnOnce(&mut Self) -> bool) -> bool {
        self.push_str(CDATA_START);
        let start = self.len();
        if !write(self) {
            return false;
        }
        if !self
            .as_bytes()
            .get(start..)
            .unwrap_or_default()
            .is_plain_cdata()
        {
            let text = self.split_off(start);
            text.write_cdata_text(self);
        }
        self.push_str("]]>");
        true
    }
}

impl CdataText for str {
    fn write_cdata_text(&self, out: &mut String) {
        let start = out.len();
        if !self.write_cdata_sections(out) {
            out.truncate(start);
            self.without_forbidden().write_cdata_sections(out);
        }
    }

    fn write_cdata_sections(&self, out: &mut String) -> bool {
        let bytes = self.as_bytes();
        let mut is_allowed = true;
        let mut escaper = Escaper {
            text: self,
            start: 0,
            out,
        };
        CharSet::Cdata.for_each_mark(bytes, |pos| match bytes.get(pos) {
            Some(b']') if bytes.is_cdata_end(pos) => escaper.split_cdata(pos),
            Some(b']') => {}
            Some(&NONCHARACTER_LEAD) => is_allowed &= !bytes.is_noncharacter(pos),
            _ => is_allowed = false,
        });
        if is_allowed {
            escaper.push_until(bytes.len());
        }
        is_allowed
    }

    fn without_forbidden(&self) -> String {
        self.chars()
            .filter(|ch| {
                !matches!(ch, '\u{FFFE}' | '\u{FFFF}')
                    && !u8::try_from(*ch).is_ok_and(CharSet::is_forbidden_control)
            })
            .collect()
    }
}

impl XmlBytes for [u8] {
    #[inline(never)]
    fn is_plain_cdata(&self) -> bool {
        let mut is_plain = true;
        CharSet::Cdata.for_each_mark(self, |pos| {
            is_plain &= match self.get(pos) {
                Some(b']') => !self.is_cdata_end(pos),
                Some(&NONCHARACTER_LEAD) => !self.is_noncharacter(pos),
                _ => false,
            }
        });
        is_plain
    }

    fn is_cdata_end(&self, pos: usize) -> bool {
        self.get(pos..pos + CDATA_END.len()) == Some(CDATA_END)
    }

    fn is_noncharacter(&self, pos: usize) -> bool {
        matches!(
            self.get(pos..pos + NONCHARACTER_LEN),
            Some([NONCHARACTER_LEAD, NONCHARACTER_SECOND, 0xBE | 0xBF])
        )
    }
}
