/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use ahash::AHashMap;
use image::{DynamicImage, ImageFormat, ImageReader, Limits, RgbaImage, imageops};
use memchr::memmem;
use resvg::{
    tiny_skia::{Pixmap, Transform},
    usvg::{
        Group, ImageHrefResolver, Node, Options, Rect, Tree,
        filter::Kind,
        roxmltree::{self, Document, ParsingOptions},
    },
};
use std::{
    fmt::{self, Display},
    io::Cursor,
    str::from_utf8,
};

const EMAIL_LOGO_WIDTH: u32 = 300;
const EMAIL_LOGO_HEIGHT: u32 = 150;

const MAX_DECODE_DIMENSION: u32 = 2048;
const MAX_DECODE_ALLOC: u64 = 32 * 1024 * 1024;
const MAX_SVG_DEPTH: u32 = 64;
const MAX_SVG_ELEMENTS: u32 = 50_000;
const MAX_FILTER_COST: u32 = 64;
const MAX_CANVAS_PASSES: u64 = 400;
const MAX_LAYER_SCALE: u32 = 5;
const LAYER_WEIGHT: u64 = 2;
const FILTER_WEIGHT: u64 = 4;
const BOX_BLUR_WEIGHT: u64 = 16;
const IIR_BLUR_WEIGHT: u64 = 64;
const BOX_BLUR_SIGMA: f32 = 2.0;
const XLINK_NS: &str = "http://www.w3.org/1999/xlink";
const SVG_NS: &str = "http://www.w3.org/2000/svg";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SvgText {
    Absent,
    Dropped,
}

#[derive(Debug)]
pub enum RasterError {
    Svg(resvg::usvg::Error),
    Xml(roxmltree::Error),
    Image(image::ImageError),
    NotUtf8,
    TooManyElements,
    TooDeep,
    Unsupported,
    FilterBudget,
    RenderBudget,
    EmptyCanvas,
    Blank,
    Encode,
}

pub fn svg_to_png(svg: &[u8]) -> Result<(Vec<u8>, SvgText), RasterError> {
    let text = from_utf8(svg).map_err(|_| RasterError::NotUtf8)?;
    let document = Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: true,
            nodes_limit: MAX_SVG_ELEMENTS.saturating_mul(4),
            ..ParsingOptions::default()
        },
    )
    .map_err(RasterError::Xml)?;
    let svg_text = if document.descendants().any(|node| {
        let tag = node.tag_name();
        tag.name() == "text" && tag.namespace() == Some(SVG_NS)
    }) {
        SvgText::Dropped
    } else {
        SvgText::Absent
    };
    ExpansionCounter::new(&document).check()?;

    let options = Options {
        image_href_resolver: ImageHrefResolver {
            resolve_data: Box::new(|_, _, _| None),
            resolve_string: Box::new(|_, _| None),
        },
        max_depth: MAX_SVG_DEPTH,
        ..Options::default()
    };
    let tree = Tree::from_xmltree(&document, &options).map_err(RasterError::Svg)?;
    drop(document);

    let size = tree.size();
    let scale =
        (EMAIL_LOGO_WIDTH as f32 / size.width()).min(EMAIL_LOGO_HEIGHT as f32 / size.height());
    let height = fit(size.height() * scale, EMAIL_LOGO_HEIGHT);
    RenderBudget::new(scale, EMAIL_LOGO_WIDTH, height).charge_canvas(tree.root())?;

    let mut pixmap = Pixmap::new(EMAIL_LOGO_WIDTH, height).ok_or(RasterError::EmptyCanvas)?;
    resvg::render(
        &tree,
        Transform::from_scale(scale, scale),
        &mut pixmap.as_mut(),
    );
    if pixmap.pixels().iter().all(|pixel| pixel.alpha() == 0) {
        return Err(RasterError::Blank);
    }
    pixmap
        .encode_png()
        .map(|png| (png, svg_text))
        .map_err(|_| RasterError::Encode)
}

pub fn webp_to_png(webp: &[u8]) -> Result<Vec<u8>, RasterError> {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_DECODE_DIMENSION);
    limits.max_image_height = Some(MAX_DECODE_DIMENSION);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);
    let mut reader = ImageReader::with_format(Cursor::new(webp), ImageFormat::WebP);
    reader.limits(limits);
    let mut image = reader.decode().map_err(RasterError::Image)?;
    if image.width() > EMAIL_LOGO_WIDTH || image.height() > EMAIL_LOGO_HEIGHT {
        image = image.thumbnail(EMAIL_LOGO_WIDTH, EMAIL_LOGO_HEIGHT);
        if image.width() < EMAIL_LOGO_WIDTH {
            let mut canvas = RgbaImage::new(EMAIL_LOGO_WIDTH, image.height());
            imageops::overlay(&mut canvas, &image.to_rgba8(), 0, 0);
            image = DynamicImage::ImageRgba8(canvas);
        }
    }
    let mut png = Cursor::new(Vec::new());
    image
        .write_to(&mut png, ImageFormat::Png)
        .map_err(RasterError::Image)?;
    Ok(png.into_inner())
}

fn fit(value: f32, max: u32) -> u32 {
    if value.is_finite() {
        value.round().clamp(1.0, max as f32) as u32
    } else {
        1
    }
}

struct ExpansionCounter<'x, 'input> {
    root: roxmltree::Node<'x, 'input>,
    ids: AHashMap<&'x str, roxmltree::Node<'x, 'input>>,
    counts: Vec<u32>,
    elements: u32,
}

impl<'x, 'input> ExpansionCounter<'x, 'input> {
    fn new(document: &'x Document<'input>) -> Self {
        let mut ids = AHashMap::new();
        let mut nodes = 0usize;
        let mut elements = 0u32;
        for node in document.descendants() {
            nodes += 1;
            if node.is_element() {
                elements = elements.saturating_add(1);
                if let Some(id) = node.attribute("id") {
                    ids.insert(id, node);
                }
            }
        }
        ExpansionCounter {
            root: document.root_element(),
            ids,
            counts: vec![0; nodes],
            elements,
        }
    }

    fn check(mut self) -> Result<(), RasterError> {
        self.count(self.root, 0).map(|_| ())
    }

    fn count(&mut self, node: roxmltree::Node<'x, 'input>, depth: u32) -> Result<u32, RasterError> {
        if depth > MAX_SVG_DEPTH {
            return Err(RasterError::TooDeep);
        }
        let slot = node.id().get_usize();
        if let Some(count) = self.counts.get(slot).filter(|count| **count != 0) {
            return Ok(*count);
        }
        let tag = node.tag_name().name();
        if tag == "marker" {
            return Err(RasterError::Unsupported);
        }
        let mut total = 1u32;
        for child in node.children() {
            if child.is_element() {
                let count = self.count(child, depth + 1)?;
                total = add_elements(total, count)?;
            } else if tag == "style"
                && let Some(css) = child.text()
            {
                for id in url_references(css) {
                    if let Some(target) = self.copied_target(id) {
                        let count = self.count(target, depth + 1)?;
                        total = add_elements(total, count.saturating_mul(self.elements))?;
                    }
                }
            }
        }
        for attribute in node.attributes() {
            for id in url_references(attribute.value()) {
                if let Some(target) = self.copied_target(id) {
                    let count = self.count(target, depth + 1)?;
                    total = add_elements(total, count)?;
                }
            }
        }
        if matches!(tag, "use" | "feImage")
            && let Some(target) = node
                .attribute((XLINK_NS, "href"))
                .or_else(|| node.attribute("href"))
                .and_then(|href| href.trim().strip_prefix('#'))
                .and_then(|id| self.ids.get(id).copied())
        {
            let count = self.count(target, depth + 1)?;
            total = add_elements(total, count)?;
        }
        if let Some(count) = self.counts.get_mut(slot) {
            *count = total;
        }
        Ok(total)
    }

    fn copied_target(&self, id: &str) -> Option<roxmltree::Node<'x, 'input>> {
        self.ids.get(id).copied().filter(|target| {
            matches!(
                target.tag_name().name(),
                "clipPath" | "mask" | "pattern" | "marker"
            )
        })
    }
}

fn url_references(value: &str) -> impl Iterator<Item = &str> {
    memmem::find_iter(value.as_bytes(), b"url(").filter_map(move |pos| {
        let rest = value.get(pos + 4..)?;
        let (reference, _) = rest.split_once(')')?;
        reference
            .trim()
            .trim_matches(['"', '\''])
            .trim()
            .strip_prefix('#')
    })
}

fn add_elements(total: u32, count: u32) -> Result<u32, RasterError> {
    total
        .checked_add(count)
        .filter(|total| *total <= MAX_SVG_ELEMENTS)
        .ok_or(RasterError::TooManyElements)
}

struct RenderBudget {
    scale: f32,
    max_width: f32,
    max_height: f32,
    canvas: u64,
    pixels: u64,
    filters: u32,
}

impl RenderBudget {
    fn new(scale: f32, width: u32, height: u32) -> Self {
        let max_width = width.saturating_mul(MAX_LAYER_SCALE);
        let max_height = height.saturating_mul(MAX_LAYER_SCALE);
        let canvas = u64::from(width) * u64::from(height);
        RenderBudget {
            scale,
            max_width: max_width as f32,
            max_height: max_height as f32,
            canvas,
            pixels: canvas.saturating_mul(MAX_CANVAS_PASSES),
            filters: MAX_FILTER_COST,
        }
    }

    fn charge_canvas(mut self, root: &Group) -> Result<(), RasterError> {
        self.charge(root, self.canvas)
    }

    fn charge(&mut self, group: &Group, mut target: u64) -> Result<(), RasterError> {
        if group.should_isolate() {
            let Some(layer) = group.abs_layer_bounding_box() else {
                return Ok(());
            };
            target = self.area(layer.to_rect());
            self.charge_pixels(target.saturating_mul(LAYER_WEIGHT))?;
            if !group.filters().is_empty() {
                self.charge_filters(group, target)?;
            }
        }
        for node in group.children() {
            match node {
                Node::Group(child) => self.charge(child, target)?,
                Node::Path(_) => {
                    let area = node
                        .abs_stroke_bounding_box()
                        .map_or(0, |rect| self.area(rect).min(target));
                    self.charge_pixels(area)?;
                }
                Node::Image(_) | Node::Text(_) => {}
            }
            let mut result = Ok(());
            node.subroots(|subroot| {
                if result.is_ok() {
                    result = self.charge(subroot, target);
                }
            });
            result?;
        }
        Ok(())
    }

    fn charge_filters(&mut self, group: &Group, layer: u64) -> Result<(), RasterError> {
        let (scale_x, scale_y) = group.abs_transform().get_scale();
        let blur_scale = scale_x.max(scale_y) * self.scale;
        for filter in group.filters() {
            for primitive in filter.primitives() {
                let (cost, weight) = match primitive.kind() {
                    Kind::Morphology(_) | Kind::ConvolveMatrix(_) => {
                        return Err(RasterError::FilterBudget);
                    }
                    Kind::Turbulence(turbulence) => {
                        let octaves = turbulence.num_octaves().max(1);
                        (octaves, FILTER_WEIGHT.saturating_mul(u64::from(octaves)))
                    }
                    Kind::GaussianBlur(blur) => (
                        1,
                        blur_weight(blur.std_dev_x().get(), blur.std_dev_y().get(), blur_scale),
                    ),
                    Kind::DropShadow(shadow) => (
                        1,
                        blur_weight(
                            shadow.std_dev_x().get(),
                            shadow.std_dev_y().get(),
                            blur_scale,
                        ),
                    ),
                    _ => (1, FILTER_WEIGHT),
                };
                self.filters = self
                    .filters
                    .checked_sub(cost)
                    .ok_or(RasterError::FilterBudget)?;
                self.charge_pixels(layer.saturating_mul(weight))?;
            }
        }
        Ok(())
    }

    fn area(&self, rect: Rect) -> u64 {
        let side = |value: f32, max: f32| {
            let value = (value * self.scale).ceil();
            if value.is_finite() && value > 0.0 {
                value.min(max) as u64
            } else {
                0
            }
        };
        (side(rect.width(), self.max_width) * side(rect.height(), self.max_height)).max(1)
    }

    fn charge_pixels(&mut self, pixels: u64) -> Result<(), RasterError> {
        self.pixels = self
            .pixels
            .checked_sub(pixels)
            .ok_or(RasterError::RenderBudget)?;
        Ok(())
    }
}

fn blur_weight(std_dev_x: f32, std_dev_y: f32, scale: f32) -> u64 {
    if std_dev_x.max(std_dev_y) * scale >= BOX_BLUR_SIGMA {
        BOX_BLUR_WEIGHT
    } else {
        IIR_BLUR_WEIGHT
    }
}

impl Display for RasterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RasterError::Svg(err) => write!(f, "Invalid SVG: {err}"),
            RasterError::Xml(err) => write!(f, "Invalid SVG: {err}"),
            RasterError::Image(err) => write!(f, "Invalid image: {err}"),
            RasterError::NotUtf8 => f.write_str("SVG is not valid UTF-8"),
            RasterError::TooManyElements => f.write_str("SVG expands to too many elements"),
            RasterError::TooDeep => f.write_str("SVG nesting is too deep"),
            RasterError::Unsupported => f.write_str("SVG markers are not supported"),
            RasterError::FilterBudget => f.write_str("SVG filters are too expensive"),
            RasterError::RenderBudget => f.write_str("SVG is too expensive to render"),
            RasterError::EmptyCanvas => f.write_str("SVG has no drawable area"),
            RasterError::Blank => f.write_str("SVG renders nothing visible"),
            RasterError::Encode => f.write_str("Failed to encode PNG"),
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/enterprise/brand/raster/tests.rs"]
mod tests;
