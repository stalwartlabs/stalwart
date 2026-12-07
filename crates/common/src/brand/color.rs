/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use serde::{Serialize, Serializer};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb(pub [u8; 3]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HexColor([u8; 7]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrandPalette {
    pub light: PaletteMode,
    pub dark: PaletteMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaletteMode {
    pub primary: Rgb,
    pub primary_hover: Rgb,
    pub primary_text: Rgb,
    pub ink: Rgb,
    pub tint: Rgb,
    pub tint_strong: Rgb,
}

pub const BLACK: Rgb = Rgb([0x00, 0x00, 0x00]);
pub const WHITE: Rgb = Rgb([0xff, 0xff, 0xff]);
pub const LIGHT_BACKGROUND: Rgb = Rgb([0xf5, 0xf2, 0xec]);
pub const LIGHT_CARD: Rgb = Rgb([0xff, 0xfd, 0xf9]);
pub const DARK_BACKGROUND: Rgb = Rgb([0x12, 0x12, 0x13]);
pub const DARK_CARD: Rgb = Rgb([0x1f, 0x1f, 0x22]);

pub const MIN_UI_CONTRAST: f64 = 3.0;
pub const MIN_TEXT_CONTRAST: f64 = 4.5;

const SHADE_STEP: f32 = 0.05;
const HOVER_SHADE: f32 = 0.1;
const TINT_WEIGHT: f32 = 0.12;
const TINT_STRONG_WEIGHT: f32 = 0.2;
const DARK_TINT_WEIGHT: f32 = 0.15;
const DARK_TINT_STRONG_WEIGHT: f32 = 0.25;

pub const DEFAULT_PALETTE: BrandPalette = BrandPalette {
    light: PaletteMode {
        primary: Rgb([0xdb, 0x2d, 0x54]),
        primary_hover: Rgb([0xc1, 0x21, 0x48]),
        primary_text: WHITE,
        ink: Rgb([0xbf, 0x1f, 0x45]),
        tint: Rgb([0xfb, 0xe7, 0xea]),
        tint_strong: Rgb([0xf7, 0xd5, 0xdb]),
    },
    dark: PaletteMode {
        primary: Rgb([0xdb, 0x2d, 0x54]),
        primary_hover: Rgb([0xe8, 0x47, 0x6b]),
        primary_text: WHITE,
        ink: Rgb([0xff, 0x81, 0x99]),
        tint: Rgb([0x2f, 0x1a, 0x21]),
        tint_strong: Rgb([0x45, 0x21, 0x2d]),
    },
};

impl Rgb {
    pub fn parse(value: &str) -> Option<Self> {
        let digits = value.strip_prefix('#')?.as_bytes();
        let [r1, r2, g1, g2, b1, b2] = *digits else {
            return None;
        };
        Some(Rgb([
            hex_byte(r1, r2)?,
            hex_byte(g1, g2)?,
            hex_byte(b1, b2)?,
        ]))
    }

    pub fn hex(self) -> HexColor {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let [r, g, b] = self.0;
        let digit = |value: u8| DIGITS[usize::from(value & 0x0f)];
        HexColor([
            b'#',
            digit(r >> 4),
            digit(r),
            digit(g >> 4),
            digit(g),
            digit(b >> 4),
            digit(b),
        ])
    }

    pub fn luminance(self) -> f64 {
        let [r, g, b] = self.0.map(linear_channel);
        0.2126 * r + 0.7152 * g + 0.0722 * b
    }

    pub fn contrast(self, other: Rgb) -> f64 {
        let (a, b) = (self.luminance(), other.luminance());
        let (light, dark) = if a > b { (a, b) } else { (b, a) };
        (light + 0.05) / (dark + 0.05)
    }

    pub fn mix(self, other: Rgb, weight: f32) -> Rgb {
        let weight = weight.clamp(0.0, 1.0);
        let mut out = [0u8; 3];
        for ((out, a), b) in out.iter_mut().zip(self.0).zip(other.0) {
            *out = (f32::from(a) * weight + f32::from(b) * (1.0 - weight))
                .round()
                .clamp(0.0, 255.0) as u8;
        }
        Rgb(out)
    }

    pub fn text_color(self) -> Rgb {
        if self.contrast(WHITE) >= self.contrast(BLACK) {
            WHITE
        } else {
            BLACK
        }
    }

    pub fn shade_until(self, toward: Rgb, against: Rgb, ratio: f64) -> Rgb {
        let mut shift = 0.0f32;
        let mut color = self;
        while color.contrast(against) < ratio && shift < 1.0 {
            shift += SHADE_STEP;
            color = toward.mix(self, shift);
        }
        color
    }
}

impl HexColor {
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl AsRef<str> for HexColor {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Serialize for HexColor {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl BrandPalette {
    pub fn new(accent: Option<Rgb>, accent_dark: Option<Rgb>) -> Option<Self> {
        if accent.is_none() && accent_dark.is_none() {
            return None;
        }
        Some(BrandPalette {
            light: accent.map_or(DEFAULT_PALETTE.light, PaletteMode::light),
            dark: accent_dark
                .or_else(|| accent.map(Rgb::derive_dark))
                .map_or(DEFAULT_PALETTE.dark, PaletteMode::dark),
        })
    }
}

impl PaletteMode {
    fn light(accent: Rgb) -> Self {
        PaletteMode {
            primary: accent,
            primary_hover: BLACK.mix(accent, HOVER_SHADE),
            primary_text: accent.text_color(),
            ink: accent.shade_until(BLACK, LIGHT_CARD, MIN_TEXT_CONTRAST),
            tint: accent.mix(LIGHT_CARD, TINT_WEIGHT),
            tint_strong: accent.mix(LIGHT_CARD, TINT_STRONG_WEIGHT),
        }
    }

    fn dark(accent: Rgb) -> Self {
        PaletteMode {
            primary: accent,
            primary_hover: WHITE.mix(accent, HOVER_SHADE),
            primary_text: accent.text_color(),
            ink: accent.shade_until(WHITE, DARK_CARD, MIN_TEXT_CONTRAST),
            tint: accent.mix(DARK_CARD, DARK_TINT_WEIGHT),
            tint_strong: accent.mix(DARK_CARD, DARK_TINT_STRONG_WEIGHT),
        }
    }
}

impl Rgb {
    pub fn derive_dark(self) -> Rgb {
        self.shade_until(WHITE, DARK_BACKGROUND, MIN_TEXT_CONTRAST)
    }
}

pub fn validate_accent(value: &str, background: Rgb) -> Result<Rgb, &'static str> {
    let color = Rgb::parse(value).ok_or("Colours must be written as #rrggbb")?;
    if color.contrast(background) >= MIN_UI_CONTRAST {
        Ok(color)
    } else {
        Err("The colour does not have enough contrast against the page background (3:1)")
    }
}

fn hex_byte(high: u8, low: u8) -> Option<u8> {
    Some((hex_digit(high)? << 4) | hex_digit(low)?)
}

fn hex_digit(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

fn linear_channel(channel: u8) -> f64 {
    let value = f64::from(channel) / 255.0;
    if value <= 0.04045 {
        value / 12.92
    } else {
        ((value + 0.055) / 1.055).powf(2.4)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/common/src/brand/color/tests.rs"]
mod tests;
