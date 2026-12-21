/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::encode::escape;
use arrayvec::ArrayVec;
use mail_parser::decoders::html::add_html_token;
use memchr::{memchr, memchr2, memchr3, memmem};

const TAG_OPEN: &[u8] = b"{\\*\\htmltag0 ";
const GROUP_CLOSE: &[u8] = b"}";
const FORMAT_OPEN: &[u8] = b"{\\htmlrtf ";
const RTF_ONLY: &[u8] = b"\\htmlrtf ";
const RTF_ONLY_END: &[u8] = b"\\htmlrtf0 ";
const RTF_PAR: &[u8] = b"\\htmlrtf \\par \\htmlrtf0 ";
const RTF_LINE: &[u8] = b"\\htmlrtf \\line \\htmlrtf0 ";
const RTF_CELL: &[u8] = b"\\htmlrtf \\tab \\htmlrtf0 ";
const RTF_SPACE: &[u8] = b"\\htmlrtf  \\htmlrtf0 ";
const COMMENT_START: &str = "<!--";
const COMMENT_END: &[u8] = b"-->";
const CLOSE_START: &[u8] = b"</";
const MAX_FORMAT_DEPTH: usize = 16;
const MAX_ENTITY_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Bold,
    Italic,
    Underline,
    Strike,
}

impl Format {
    const fn control(self) -> &'static [u8] {
        match self {
            Format::Bold => b"\\b ",
            Format::Italic => b"\\i ",
            Format::Underline => b"\\ul ",
            Format::Strike => b"\\strike ",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Format(Format),
    Raw,
    Line,
    Block,
    Cell,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Line {
    Start,
    Space,
    Text,
}

fn role(name: &[u8]) -> Option<Role> {
    hashify::map_ignore_case!(name, Role,
        "b" => Role::Format(Format::Bold),
        "strong" => Role::Format(Format::Bold),
        "i" => Role::Format(Format::Italic),
        "em" => Role::Format(Format::Italic),
        "u" => Role::Format(Format::Underline),
        "s" => Role::Format(Format::Strike),
        "strike" => Role::Format(Format::Strike),
        "del" => Role::Format(Format::Strike),
        "style" => Role::Raw,
        "script" => Role::Raw,
        "title" => Role::Raw,
        "template" => Role::Raw,
        "br" => Role::Line,
        "p" => Role::Block,
        "div" => Role::Block,
        "li" => Role::Block,
        "ul" => Role::Block,
        "ol" => Role::Block,
        "dl" => Role::Block,
        "dt" => Role::Block,
        "dd" => Role::Block,
        "tr" => Role::Block,
        "table" => Role::Block,
        "blockquote" => Role::Block,
        "pre" => Role::Block,
        "hr" => Role::Block,
        "h1" => Role::Block,
        "h2" => Role::Block,
        "h3" => Role::Block,
        "h4" => Role::Block,
        "h5" => Role::Block,
        "h6" => Role::Block,
        "td" => Role::Cell,
        "th" => Role::Cell,
    )
    .copied()
}

struct HtmlWriter<'o> {
    out: &'o mut Vec<u8>,
    formats: ArrayVec<Format, MAX_FORMAT_DEPTH>,
    line: Line,
    decoded: String,
    comment_end: memmem::Finder<'static>,
    close_start: memmem::Finder<'static>,
}

pub(super) fn encapsulate_html(html: &str, out: &mut Vec<u8>) {
    let mut writer = HtmlWriter {
        out,
        formats: ArrayVec::new(),
        line: Line::Start,
        decoded: String::new(),
        comment_end: memmem::Finder::new(COMMENT_END),
        close_start: memmem::Finder::new(CLOSE_START),
    };
    let mut rest = html;
    while let Some(at) = memchr2(b'<', b'&', rest.as_bytes()) {
        let Some((text, markup)) = rest.split_at_checked(at) else {
            break;
        };
        writer.text(text);
        rest = if markup.starts_with('&') {
            writer.entity(markup)
        } else {
            writer.markup(markup)
        };
    }
    writer.text(rest);
    for _ in writer.formats.drain(..) {
        writer.out.extend_from_slice(GROUP_CLOSE);
    }
}

impl HtmlWriter<'_> {
    fn text(&mut self, text: &str) {
        let mut rest = text;
        loop {
            let Some((segment, newline)) =
                memchr2(b'\r', b'\n', rest.as_bytes()).and_then(|at| rest.split_at_checked(at))
            else {
                self.segment(rest);
                return;
            };
            let blank = newline
                .bytes()
                .take_while(|byte| matches!(byte, b'\r' | b'\n' | b' ' | b'\t'))
                .count();
            let (blank, after) = newline.split_at_checked(blank).unwrap_or((newline, ""));
            self.segment(segment);
            self.tag(blank);
            if self.line == Line::Text {
                self.out.extend_from_slice(RTF_SPACE);
                self.line = Line::Space;
            }
            rest = after;
        }
    }

    fn segment(&mut self, segment: &str) {
        let visible = match self.line {
            Line::Text => segment,
            Line::Start | Line::Space => {
                let visible = segment.trim_start_matches([' ', '\t']);
                if let Some(blank) = segment
                    .get(..segment.len().saturating_sub(visible.len()))
                    .filter(|blank| !blank.is_empty())
                {
                    self.tag(blank);
                }
                visible
            }
        };
        if visible.is_empty() {
            return;
        }
        escape(visible, self.out);
        self.line = if visible.ends_with([' ', '\t']) {
            Line::Space
        } else {
            Line::Text
        };
    }

    fn tag(&mut self, tag: &str) {
        self.out.extend_from_slice(TAG_OPEN);
        escape(tag, self.out);
        self.out.extend_from_slice(GROUP_CLOSE);
    }

    fn entity<'h>(&mut self, markup: &'h str) -> &'h str {
        let bytes = markup.as_bytes();
        let window = bytes.get(..MAX_ENTITY_LEN).unwrap_or(bytes);
        let entity = memchr(b';', window)
            .and_then(|end| markup.split_at_checked(end.saturating_add(1)))
            .filter(|(entity, _)| is_entity(entity));
        let Some((entity, rest)) = entity else {
            self.segment("&");
            return markup.get(1..).unwrap_or_default();
        };
        self.decoded.clear();
        add_html_token(&mut self.decoded, entity.as_bytes(), false);
        if self.decoded == entity {
            self.segment(entity);
        } else {
            self.tag(entity);
            self.out.extend_from_slice(RTF_ONLY);
            escape(&self.decoded, self.out);
            self.out.extend_from_slice(RTF_ONLY_END);
            self.line = Line::Text;
        }
        rest
    }

    fn markup<'h>(&mut self, markup: &'h str) -> &'h str {
        if markup.starts_with(COMMENT_START) {
            let end = self
                .comment_end
                .find(markup.as_bytes())
                .map_or(markup.len(), |at| at.saturating_add(COMMENT_END.len()));
            return self.raw(markup, end);
        }
        if !markup
            .as_bytes()
            .get(1)
            .is_some_and(|next| next.is_ascii_alphabetic() || matches!(next, b'/' | b'!' | b'?'))
        {
            self.segment("<");
            return markup.get(1..).unwrap_or_default();
        }
        let Some(end) = tag_end(markup.as_bytes()) else {
            self.tag(markup);
            return "";
        };
        let Some((tag, rest)) = markup.split_at_checked(end.saturating_add(1)) else {
            self.tag(markup);
            return "";
        };
        let (closing, name) = tag_name(tag);
        match role(name) {
            Some(Role::Raw) if !closing => {
                let end = self.raw_end(rest.as_bytes(), name);
                self.raw(markup, tag.len().saturating_add(end))
            }
            Some(Role::Format(format)) => {
                self.tag(tag);
                if closing {
                    self.close_format(format);
                } else if self.formats.try_push(format).is_ok() {
                    self.out.extend_from_slice(FORMAT_OPEN);
                    self.out.extend_from_slice(format.control());
                    self.out.extend_from_slice(RTF_ONLY_END);
                }
                rest
            }
            Some(Role::Line) => {
                self.tag(tag);
                self.out.extend_from_slice(RTF_LINE);
                self.line = Line::Start;
                rest
            }
            Some(Role::Block) => {
                if self.line != Line::Start {
                    self.out.extend_from_slice(RTF_PAR);
                    self.line = Line::Start;
                }
                self.tag(tag);
                rest
            }
            Some(Role::Cell) if closing => {
                self.tag(tag);
                self.out.extend_from_slice(RTF_CELL);
                self.line = Line::Space;
                rest
            }
            _ => {
                self.tag(tag);
                rest
            }
        }
    }

    fn raw<'h>(&mut self, markup: &'h str, end: usize) -> &'h str {
        match markup.split_at_checked(end) {
            Some((raw, rest)) => {
                self.tag(raw);
                rest
            }
            None => {
                self.tag(markup);
                ""
            }
        }
    }

    fn raw_end(&self, content: &[u8], name: &[u8]) -> usize {
        for at in self.close_start.find_iter(content) {
            let Some(tail) = content.get(at.saturating_add(CLOSE_START.len())..) else {
                break;
            };
            let matches = tail
                .get(..name.len())
                .is_some_and(|candidate| candidate.eq_ignore_ascii_case(name))
                && tail
                    .get(name.len())
                    .is_none_or(|next| !next.is_ascii_alphanumeric());
            if matches {
                return memchr(b'>', tail).map_or(content.len(), |close| {
                    at.saturating_add(CLOSE_START.len())
                        .saturating_add(close)
                        .saturating_add(1)
                });
            }
        }
        content.len()
    }

    fn close_format(&mut self, format: Format) {
        if !self.formats.contains(&format) {
            return;
        }
        while let Some(open) = self.formats.pop() {
            self.out.extend_from_slice(GROUP_CLOSE);
            if open == format {
                break;
            }
        }
    }
}

fn is_entity(entity: &str) -> bool {
    let Some(name) = entity
        .strip_prefix('&')
        .and_then(|entity| entity.strip_suffix(';'))
    else {
        return false;
    };
    match name.strip_prefix('#') {
        Some(number) => match number.strip_prefix(['x', 'X']) {
            Some(hex) => !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit()),
            None => !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()),
        },
        None => !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_alphanumeric()),
    }
}

fn tag_end(tag: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    loop {
        let rest = tag.get(offset..)?;
        let found = memchr3(b'>', b'"', b'\'', rest)?;
        let at = offset.checked_add(found)?;
        let quote = *tag.get(at)?;
        if quote == b'>' {
            return Some(at);
        }
        let after = at.checked_add(1)?;
        match memchr(quote, tag.get(after..)?) {
            Some(close) => offset = after.checked_add(close)?.checked_add(1)?,
            None => return memchr(b'>', tag.get(after..)?).and_then(|end| after.checked_add(end)),
        }
    }
}

fn tag_name(tag: &str) -> (bool, &[u8]) {
    let inner = tag.strip_prefix('<').unwrap_or(tag);
    let (closing, inner) = match inner.strip_prefix('/') {
        Some(inner) => (true, inner),
        None => (false, inner),
    };
    let bytes = inner.as_bytes();
    let len = bytes
        .iter()
        .take_while(|byte| byte.is_ascii_alphanumeric())
        .count();
    (closing, bytes.get(..len).unwrap_or_default())
}
