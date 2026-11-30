/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::modules::html::{BGCOLOR, COLSPAN, HtmlToken, STYLE, TABLE, TD, TH, TR};
use encodify::hex::decode_pair;
use memchr::memmem;
use std::{borrow::Cow, iter::repeat_n};

const MIN_GRID_MODULES: usize = 21;
const MAX_GRID_MODULES: usize = 200;
const MAX_GRID_CELLS: usize = MAX_GRID_MODULES * MAX_GRID_MODULES;
const MAX_TABLE_DEPTH: usize = 16;
const MAX_GRIDS: usize = 4;
const MIN_TEXT_LINES: usize = MIN_GRID_MODULES.div_ceil(2);
const MAX_TEXT_LINES: usize = MAX_GRID_MODULES / 2;
const RENDER_TARGET: usize = 600;
const MAX_SCALE: usize = 8;
const QUIET_ZONE: usize = 4;
const LUMA_DARK_THRESHOLD: u32 = 128;
const BLOCK_CHARS: [&str; 3] = ["\u{2588}", "\u{2580}", "\u{2584}"];

const FULL_BLOCK: char = '\u{2588}';
const UPPER_HALF: char = '\u{2580}';
const LOWER_HALF: char = '\u{2584}';

pub struct ModuleGrid {
    width: usize,
    height: usize,
    cells: Vec<bool>,
}

struct TableGrid {
    cells: Vec<bool>,
    width: usize,
    rows: usize,
    row_len: usize,
    table_dark: bool,
    row_dark: bool,
    has_dark: bool,
    valid: bool,
}

impl ModuleGrid {
    pub fn render(&self, canvas: &mut Vec<u8>) -> (usize, usize) {
        let scale = (RENDER_TARGET / self.width.max(self.height)).clamp(1, MAX_SCALE);
        let quiet = QUIET_ZONE * scale;
        let width = self.width * scale + 2 * quiet;
        let height = self.height * scale + 2 * quiet;
        canvas.clear();
        canvas.resize(width * height, u8::MAX);

        let body = canvas.get_mut(quiet * width..).unwrap_or_default();
        for (row, band) in self
            .cells
            .chunks_exact(self.width)
            .zip(body.chunks_exact_mut(width * scale))
        {
            let (first, rest) = band.split_at_mut(width);
            let modules = first.get_mut(quiet..).unwrap_or_default();
            for (&dark, pixels) in row.iter().zip(modules.chunks_exact_mut(scale)) {
                if dark {
                    pixels.fill(0);
                }
            }
            for line in rest.chunks_exact_mut(width) {
                line.copy_from_slice(first);
            }
        }

        (width, height)
    }
}

impl TableGrid {
    fn new(table_dark: bool) -> Self {
        TableGrid {
            cells: Vec::new(),
            width: 0,
            rows: 0,
            row_len: 0,
            table_dark,
            row_dark: table_dark,
            has_dark: false,
            valid: true,
        }
    }

    fn start_row(&mut self, dark: Option<bool>) {
        self.end_row();
        self.row_dark = dark.unwrap_or(self.table_dark);
    }

    fn end_row(&mut self) {
        if self.row_len > 0 {
            if self.rows == 0 {
                self.width = self.row_len;
                if self.width < MIN_GRID_MODULES {
                    self.invalidate();
                }
            } else if self.row_len != self.width {
                self.invalidate();
            }
            self.rows += 1;
            self.row_len = 0;
        }
    }

    fn invalidate(&mut self) {
        self.valid = false;
        self.cells = Vec::new();
    }

    fn push_cell(&mut self, dark: Option<bool>, span: usize) {
        if !self.valid {
            return;
        }
        if self.row_len + span > MAX_GRID_MODULES || self.cells.len() + span > MAX_GRID_CELLS {
            self.invalidate();
            return;
        }
        let dark = dark.unwrap_or(self.row_dark);
        self.cells.extend(repeat_n(dark, span));
        self.row_len += span;
        self.has_dark |= dark;
    }

    fn finish(mut self) -> Option<ModuleGrid> {
        self.end_row();
        (self.valid && self.has_dark && is_grid_shape(self.width, self.rows)).then_some(
            ModuleGrid {
                width: self.width,
                height: self.rows,
                cells: self.cells,
            },
        )
    }
}

pub fn grids_from_html(tokens: &[HtmlToken<'_>], grids: &mut Vec<ModuleGrid>) {
    if grids.len() >= MAX_GRIDS {
        return;
    }
    let mut tables: Vec<TableGrid> = Vec::new();
    let mut skipped = 0usize;

    for token in tokens {
        match token {
            HtmlToken::StartTag {
                name: TABLE,
                attributes,
                is_self_closing: false,
            } => {
                if tables.len() < MAX_TABLE_DEPTH {
                    tables.push(TableGrid::new(background(attributes).unwrap_or(false)));
                } else {
                    skipped += 1;
                }
            }
            HtmlToken::StartTag {
                name: TR,
                attributes,
                ..
            } if skipped == 0 => {
                if let Some(table) = tables.last_mut() {
                    table.start_row(background(attributes));
                }
            }
            HtmlToken::StartTag {
                name: TD | TH,
                attributes,
                ..
            } if skipped == 0 => {
                if let Some(table) = tables.last_mut() {
                    table.push_cell(background(attributes), colspan(attributes));
                }
            }
            HtmlToken::EndTag { name: TABLE } => {
                if skipped > 0 {
                    skipped -= 1;
                } else if let Some(grid) = tables.pop().and_then(TableGrid::finish) {
                    grids.push(grid);
                    if grids.len() >= MAX_GRIDS {
                        return;
                    }
                }
            }
            _ => {}
        }
    }

    while let Some(table) = tables.pop() {
        if let Some(grid) = table.finish() {
            grids.push(grid);
            if grids.len() >= MAX_GRIDS {
                return;
            }
        }
    }
}

pub fn grids_from_text(text: &str, grids: &mut Vec<ModuleGrid>) {
    if grids.len() >= MAX_GRIDS
        || !BLOCK_CHARS
            .iter()
            .any(|block| memmem::find(text.as_bytes(), block.as_bytes()).is_some())
    {
        return;
    }

    let mut run: Vec<&str> = Vec::new();
    let mut overflow = false;
    for line in text.lines() {
        if is_block_line(line) {
            if run.len() < MAX_TEXT_LINES {
                run.push(line);
            } else {
                overflow = true;
            }
            continue;
        }
        if !overflow && let Some(grid) = grid_from_lines(&run) {
            grids.push(grid);
            if grids.len() >= MAX_GRIDS {
                return;
            }
        }
        run.clear();
        overflow = false;
    }
    if !overflow && let Some(grid) = grid_from_lines(&run) {
        grids.push(grid);
    }
}

fn is_grid_shape(width: usize, height: usize) -> bool {
    (MIN_GRID_MODULES..=MAX_GRID_MODULES).contains(&width)
        && (MIN_GRID_MODULES..=MAX_GRID_MODULES).contains(&height)
        && width.abs_diff(height) <= width.max(height) / 4 + QUIET_ZONE
}

fn is_block_line(line: &str) -> bool {
    let mut chars = 0;
    let mut has_block = false;
    for ch in line.chars() {
        match ch {
            FULL_BLOCK | UPPER_HALF | LOWER_HALF => has_block = true,
            ' ' | '\t' | '\r' | '\u{a0}' | '\u{2002}' | '\u{2003}' | '\u{3000}' => {}
            _ => return false,
        }
        chars += 1;
        if chars > 2 * MAX_GRID_MODULES {
            return false;
        }
    }
    has_block && chars >= MIN_GRID_MODULES
}

fn grid_from_lines(lines: &[&str]) -> Option<ModuleGrid> {
    if lines.len() < MIN_TEXT_LINES {
        return None;
    }
    let width = lines.iter().map(|line| line.chars().count()).max()?;
    let height = lines.len() * 2;
    if !is_grid_shape(width, height) {
        return None;
    }
    let mut cells = vec![false; width * height];
    for (line, rows) in lines.iter().zip(cells.chunks_exact_mut(width * 2)) {
        let (top, bottom) = rows.split_at_mut(width);
        for ((ch, top), bottom) in line.chars().zip(top).zip(bottom) {
            *top = matches!(ch, FULL_BLOCK | UPPER_HALF);
            *bottom = matches!(ch, FULL_BLOCK | LOWER_HALF);
        }
    }
    Some(ModuleGrid {
        width,
        height,
        cells,
    })
}

fn background(attributes: &[(u64, Option<Cow<'_, str>>)]) -> Option<bool> {
    let mut color = None;
    for (name, value) in attributes {
        match (*name, value.as_deref()) {
            (STYLE, Some(style)) => {
                if let Some(dark) = style_background(style) {
                    return Some(dark);
                }
            }
            (BGCOLOR, Some(value)) => color = parse_color(value),
            _ => {}
        }
    }
    color
}

fn colspan(attributes: &[(u64, Option<Cow<'_, str>>)]) -> usize {
    attributes
        .iter()
        .find_map(|(name, value)| {
            (*name == COLSPAN)
                .then(|| value.as_deref()?.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(1)
        .clamp(1, MAX_GRID_MODULES)
}

fn style_background(style: &str) -> Option<bool> {
    style.split(';').find_map(|declaration| {
        let (property, value) = declaration.split_once(':')?;
        if hashify::set_ignore_case!(property.trim().as_bytes(), "background-color", "background",)
        {
            css_tokens(value).find_map(parse_color)
        } else {
            None
        }
    })
}

fn css_tokens(value: &str) -> impl Iterator<Item = &str> {
    let mut rest = value;
    std::iter::from_fn(move || {
        rest = rest.trim_start();
        if rest.is_empty() {
            return None;
        }
        let (word, tail) = rest
            .split_once(|ch: char| ch.is_ascii_whitespace())
            .unwrap_or((rest, ""));
        let (token, tail) = if word.contains('(') && !word.contains(')') {
            rest.split_once(')').unwrap_or((rest, ""))
        } else {
            (word, tail)
        };
        rest = tail;
        Some(token)
    })
}

fn parse_color(value: &str) -> Option<bool> {
    let value = value.trim().trim_end_matches("!important").trim();
    let (r, g, b) = if let Some(hex) = value.strip_prefix('#') {
        match hex.as_bytes() {
            [r, g, b] | [r, g, b, _] => (
                decode_pair(*r, *r)?,
                decode_pair(*g, *g)?,
                decode_pair(*b, *b)?,
            ),
            [r1, r2, g1, g2, b1, b2] | [r1, r2, g1, g2, b1, b2, _, _] => (
                decode_pair(*r1, *r2)?,
                decode_pair(*g1, *g2)?,
                decode_pair(*b1, *b2)?,
            ),
            _ => return None,
        }
    } else if let Some((function, args)) = value.split_once('(') {
        if !hashify::set_ignore_case!(function.trim().as_bytes(), "rgb", "rgba") {
            return None;
        }
        let mut channels = args
            .trim_end_matches(')')
            .split([',', ' ', '/'])
            .filter(|channel| !channel.is_empty())
            .map(|channel| channel.trim().parse::<f32>().ok());
        let mut channel = || Some(channels.next()??.clamp(0.0, 255.0) as u8);
        (channel()?, channel()?, channel()?)
    } else {
        return hashify::map_ignore_case!(value.as_bytes(), bool,
            "black" => true,
            "white" => false,
            "transparent" => false,
        )
        .copied();
    };
    Some(
        (299 * u32::from(r) + 587 * u32::from(g) + 114 * u32::from(b)) / 1000 < LUMA_DARK_THRESHOLD,
    )
}
