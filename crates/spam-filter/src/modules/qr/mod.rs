/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod grid;
mod raster;

pub use grid::{ModuleGrid, grids_from_html, grids_from_text};
pub use raster::{ImageProbe, probe_image};

use rxing::{
    BarcodeFormat, DecodeHintValue, DecodeHints, helpers::detect_in_luma_slice_with_hints,
};

const MAX_PAYLOAD_LEN: usize = 4096;

pub enum QrSource {
    Raster(Vec<u8>),
    Grid(ModuleGrid),
}

pub struct QrScanner {
    hints: DecodeHints,
    canvas: Vec<u8>,
}

impl QrSource {
    pub fn is_drawn(&self) -> bool {
        matches!(self, QrSource::Grid(_))
    }
}

impl Default for QrScanner {
    fn default() -> Self {
        QrScanner {
            hints: DecodeHints::default()
                .with(DecodeHintValue::TryHarder(true))
                .with(DecodeHintValue::AlsoInverted(true)),
            canvas: Vec::new(),
        }
    }
}

impl QrScanner {
    pub fn scan(&mut self, source: &QrSource) -> Option<Box<str>> {
        match source {
            QrSource::Raster(bytes) => {
                let image = raster::decode_luma(bytes)?;
                detect(&mut self.hints, &image.pixels, image.width, image.height)
            }
            QrSource::Grid(grid) => {
                let (width, height) = grid.render(&mut self.canvas);
                detect(&mut self.hints, &self.canvas, width, height)
            }
        }
    }
}

fn detect(hints: &mut DecodeHints, pixels: &[u8], width: usize, height: usize) -> Option<Box<str>> {
    let result = detect_in_luma_slice_with_hints(
        pixels,
        u32::try_from(width).ok()?,
        u32::try_from(height).ok()?,
        Some(BarcodeFormat::QR_CODE),
        hints,
    )
    .ok()?;
    truncate_payload(result.getText())
}

fn truncate_payload(payload: &str) -> Option<Box<str>> {
    let payload = payload.trim();
    let payload = payload
        .get(..payload.floor_char_boundary(MAX_PAYLOAD_LEN))
        .unwrap_or(payload)
        .trim_end();
    (!payload.is_empty()).then(|| payload.into())
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/spam-filter/src/modules/qr/tests.rs"]
mod tests;
