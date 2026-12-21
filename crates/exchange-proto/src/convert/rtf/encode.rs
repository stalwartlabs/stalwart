/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    html::encapsulate_html,
    lzfu::{COMP_TYPE_MELA, HEADER_TAIL_LEN},
};
use crate::convert::ConvertError;
use std::io::Write;

const HTML_HEADER: &[u8] =
    b"{\\rtf1\\ansi\\ansicpg1252\\fromhtml1 \\deff0{\\fonttbl{\\f0\\fswiss Arial;}}{\\*\\htmltag64}\\uc1\\pard\\plain\\f0 ";
const HTML_TRAILER: &[u8] = b"}";
const HTML_GROWTH: usize = 2;
const TEXT_HEADER: &[u8] =
    b"{\\rtf1\\ansi\\ansicpg1252\\fromtext \\deff0{\\fonttbl{\\f0\\fswiss Arial;}}\\uc1\\f0 ";
const TEXT_TRAILER: &[u8] = b"}";
const ESCAPE_GROWTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtfSource<'a> {
    Html(&'a str),
    Text(&'a str),
}

pub fn rtf_encapsulate(source: RtfSource<'_>, out: &mut Vec<u8>) {
    match source {
        RtfSource::Html(html) => {
            reserve(out, HTML_HEADER, html, HTML_GROWTH, HTML_TRAILER);
            out.extend_from_slice(HTML_HEADER);
            encapsulate_html(html, out);
            out.extend_from_slice(HTML_TRAILER);
        }
        RtfSource::Text(text) => {
            reserve(out, TEXT_HEADER, text, ESCAPE_GROWTH, TEXT_TRAILER);
            out.extend_from_slice(TEXT_HEADER);
            escape(text, out);
            out.extend_from_slice(TEXT_TRAILER);
        }
    }
}

fn reserve(out: &mut Vec<u8>, header: &[u8], body: &str, growth: usize, trailer: &[u8]) {
    out.reserve(
        header
            .len()
            .saturating_add(body.len())
            .saturating_add(body.len().checked_div(growth).unwrap_or_default())
            .saturating_add(trailer.len()),
    );
}

pub(super) fn escape(text: &str, out: &mut Vec<u8>) {
    let mut rest = text;
    loop {
        let plain = rest
            .bytes()
            .position(|byte| !matches!(byte, b' '..=b'~') || matches!(byte, b'\\' | b'{' | b'}'))
            .unwrap_or(rest.len());
        let Some((run, tail)) = rest.split_at_checked(plain) else {
            return;
        };
        out.extend_from_slice(run.as_bytes());
        let mut chars = tail.chars();
        let Some(ch) = chars.next() else {
            return;
        };
        match u8::try_from(ch) {
            Ok(byte @ (b'\\' | b'{' | b'}')) => {
                out.push(b'\\');
                out.push(byte);
            }
            Ok(b'\r') => {
                if chars.as_str().starts_with('\n') {
                    chars.next();
                }
                out.extend_from_slice(b"\\par\r\n");
            }
            Ok(b'\n') => out.extend_from_slice(b"\\par\r\n"),
            Ok(b'\t') => out.extend_from_slice(b"\\tab "),
            Ok(byte) if byte.is_ascii() => {}
            _ => {
                let mut units = [0u16; 2];
                for unit in ch.encode_utf16(&mut units).iter() {
                    let _ = write!(out, "\\u{}?", i16::from_ne_bytes(unit.to_ne_bytes()));
                }
            }
        }
        rest = chars.as_str();
    }
}

pub fn rtf_compress(rtf: &[u8], out: &mut Vec<u8>) -> Result<(), ConvertError> {
    let raw_size = u32::try_from(rtf.len()).map_err(|_| ConvertError::TooLarge)?;
    let comp_size = raw_size
        .checked_add(HEADER_TAIL_LEN)
        .ok_or(ConvertError::TooLarge)?;
    out.reserve(rtf.len().saturating_add(16));
    out.extend_from_slice(&comp_size.to_le_bytes());
    out.extend_from_slice(&raw_size.to_le_bytes());
    out.extend_from_slice(&COMP_TYPE_MELA.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(rtf);
    Ok(())
}
