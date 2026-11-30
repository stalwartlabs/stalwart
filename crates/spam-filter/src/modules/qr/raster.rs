/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use image::{DynamicImage, ImageFormat, ImageReader, Limits};
use std::{io::Cursor, ops::Range};

const MIN_IMAGE_SIDE: u32 = 40;
const MAX_IMAGE_SIDE: u32 = 8192;
const MAX_DECODE_ALLOC: u64 = 64 * 1024 * 1024;
const MAX_DECODE_PIXELS: u64 = 16_000_000;
const MAX_SCAN_PIXELS: usize = 1_000_000;

pub(super) struct LumaImage {
    pub width: usize,
    pub height: usize,
    pub pixels: Vec<u8>,
}

pub enum ImageProbe {
    Scannable,
    Unknown,
    Rejected,
}

pub fn probe_image(prefix: &[u8], is_complete: bool) -> ImageProbe {
    let Some(format) = supported_format(prefix) else {
        return ImageProbe::Rejected;
    };
    match ImageReader::with_format(Cursor::new(prefix), format).into_dimensions() {
        Ok((width, height)) if is_decodable(width, height) => ImageProbe::Scannable,
        Err(_) if !is_complete => ImageProbe::Unknown,
        _ => ImageProbe::Rejected,
    }
}

fn is_decodable(width: u32, height: u32) -> bool {
    (MIN_IMAGE_SIDE..=MAX_IMAGE_SIDE).contains(&width)
        && (MIN_IMAGE_SIDE..=MAX_IMAGE_SIDE).contains(&height)
        && u64::from(width) * u64::from(height) <= MAX_DECODE_PIXELS
}

fn supported_format(bytes: &[u8]) -> Option<ImageFormat> {
    image::guess_format(bytes).ok().filter(|format| {
        matches!(
            format,
            ImageFormat::Png
                | ImageFormat::Jpeg
                | ImageFormat::Gif
                | ImageFormat::WebP
                | ImageFormat::Bmp
        )
    })
}

pub(super) fn decode_luma(bytes: &[u8]) -> Option<LumaImage> {
    let format = supported_format(bytes)?;
    let (width, height) = ImageReader::with_format(Cursor::new(bytes), format)
        .into_dimensions()
        .ok()?;
    if !is_decodable(width, height) {
        return None;
    }

    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_SIDE);
    limits.max_image_height = Some(MAX_IMAGE_SIDE);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    reader.limits(limits);
    let image = reader.decode().ok()?;

    let width = usize::try_from(image.width()).ok()?;
    let height = usize::try_from(image.height()).ok()?;
    let pixels = to_luma(image);
    downscale(LumaImage {
        width,
        height,
        pixels,
    })
}

fn to_luma(image: DynamicImage) -> Vec<u8> {
    if image.color().has_alpha() {
        let luma_alpha = image.into_luma_alpha8().into_raw();
        let mut pixels = Vec::with_capacity(luma_alpha.len() / 2);
        pixels.extend(luma_alpha.as_chunks::<2>().0.iter().map(|&[luma, alpha]| {
            let [luma, alpha] = [u16::from(luma), u16::from(alpha)];
            ((luma * alpha + 255 * (255 - alpha)) / 255) as u8
        }));
        pixels
    } else {
        image.into_luma8().into_raw()
    }
}

fn downscale(image: LumaImage) -> Option<LumaImage> {
    let total = image.width.checked_mul(image.height)?;
    if image.pixels.len() != total {
        return None;
    }
    if total <= MAX_SCAN_PIXELS {
        return Some(image);
    }

    let scale = (total as f64 / MAX_SCAN_PIXELS as f64).sqrt();
    let width = ((image.width as f64 / scale) as usize).max(1);
    let height = ((image.height as f64 / scale) as usize).max(1);

    let mut horizontal = Vec::with_capacity(width * image.height);
    let columns = spans(image.width, width);
    for row in image.pixels.chunks_exact(image.width) {
        horizontal.extend(columns.clone().map(|span| {
            let pixels = row.get(span).unwrap_or_default();
            (pixels.iter().map(|&pixel| u32::from(pixel)).sum::<u32>() / pixels.len().max(1) as u32)
                as u8
        }));
    }

    let mut pixels = Vec::with_capacity(width * height);
    let mut sums = vec![0u32; width];
    for span in spans(image.height, height) {
        let count = span.len().max(1) as u32;
        sums.fill(0);
        let band = horizontal
            .get(span.start * width..span.end * width)
            .unwrap_or_default();
        for row in band.chunks_exact(width) {
            for (sum, &pixel) in sums.iter_mut().zip(row) {
                *sum += u32::from(pixel);
            }
        }
        pixels.extend(sums.iter().map(|sum| (sum / count) as u8));
    }

    Some(LumaImage {
        width,
        height,
        pixels,
    })
}

fn spans(source: usize, target: usize) -> impl Iterator<Item = Range<usize>> + Clone {
    (0..target).map(move |index| {
        let start = index * source / target;
        start..((index + 1) * source / target).max(start + 1)
    })
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/spam-filter/src/modules/qr/raster/tests.rs"]
mod tests;
