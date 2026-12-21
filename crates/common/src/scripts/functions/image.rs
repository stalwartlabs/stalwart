/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::sniff::{SniffPrefix, Sniffed};
use mail_parser::MessagePart;
use sieve::{Context, runtime::Variable};

pub trait ImageMetadata {
    fn image_metadata(&self, property: &str) -> Option<Variable<'static>>;
}

pub fn fn_img_metadata<'x>(ctx: &Context<'x>, v: &[Variable<'x>]) -> Variable<'x> {
    let property = v[1].to_string();
    ctx.message()
        .part(ctx.part())
        .and_then(|part| part.image_metadata(&property))
        .unwrap_or_default()
}

impl ImageMetadata for MessagePart<'_> {
    fn image_metadata(&self, property: &str) -> Option<Variable<'static>> {
        match self.sniff() {
            Sniffed::Whole(bytes) => image_property(&bytes, property),
            Sniffed::Prefix(prefix) => image_property(&prefix, property)
                .or_else(|| image_property(&self.decoded(), property)),
        }
    }
}

fn image_property(bytes: &[u8], property: &str) -> Option<Variable<'static>> {
    match property {
        "type" => imagesize::image_type(bytes).ok().map(|t| {
            Variable::from(match t {
                imagesize::ImageType::Aseprite => "aseprite",
                imagesize::ImageType::Bmp => "bmp",
                imagesize::ImageType::Dds(_) => "dds",
                imagesize::ImageType::Exr => "exr",
                imagesize::ImageType::Farbfeld => "farbfeld",
                imagesize::ImageType::Gif => "gif",
                imagesize::ImageType::Hdr => "hdr",
                imagesize::ImageType::Heif(_) => "heif",
                imagesize::ImageType::Ico => "ico",
                imagesize::ImageType::Jpeg => "jpeg",
                imagesize::ImageType::Jxl => "jxl",
                imagesize::ImageType::Ktx2 => "ktx2",
                imagesize::ImageType::Png => "png",
                imagesize::ImageType::Pnm => "pnm",
                imagesize::ImageType::Psd => "psd",
                imagesize::ImageType::Qoi => "qoi",
                imagesize::ImageType::Tga => "tga",
                imagesize::ImageType::Tiff => "tiff",
                imagesize::ImageType::Vtf => "vtf",
                imagesize::ImageType::Webp => "webp",
                imagesize::ImageType::Ilbm => "ilbm",
                _ => "unknown",
            })
        }),
        "width" => imagesize::blob_size(bytes)
            .ok()
            .map(|s| Variable::Integer(s.width as i64)),
        "height" => imagesize::blob_size(bytes)
            .ok()
            .map(|s| Variable::Integer(s.height as i64)),
        "area" => imagesize::blob_size(bytes)
            .ok()
            .map(|s| Variable::Integer(s.width.saturating_mul(s.height) as i64)),
        "dimension" => imagesize::blob_size(bytes)
            .ok()
            .map(|s| Variable::Integer(s.width.saturating_add(s.height) as i64)),
        _ => None,
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/scripts/functions/image/tests.rs"]
mod tests;
