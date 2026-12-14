/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use super::raster::{RasterError, SvgText, svg_to_png, webp_to_png};
use crate::{
    brand::BrandKey,
    enterprise::logo::{LogoError, LogoSource, sniff_media_type},
    manager::application::Resource,
};
use bytes::Bytes;
use memchr::memmem;
use reqwest::Url;
use std::sync::atomic::{AtomicU64, Ordering};
use store::write::now;
use tokio::{sync::OnceCell, task::spawn_blocking};
use utils::outbound::OutboundAccess;
use xxhash_rust::xxh3::xxh3_64;

pub const MAX_LOGO_BYTES: usize = 256 * 1024;
pub const MAX_ICON_BYTES: usize = 64 * 1024;
pub const MIN_ICON_PIXELS: u32 = 128;

const RETRY_AFTER_SECS: u64 = 60;
const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
const SVG_FORBIDDEN: [&[u8]; 12] = [
    b"<script",
    b":script",
    b"foreignobject",
    b"<!entity",
    b"javascript:",
    b"@import",
    b"<iframe",
    b"<set",
    b"<animate",
    b"image-set(",
    b"&#",
    b"<handler",
];

pub struct BrandImage {
    pub hash: u64,
    pub owner: BrandKey,
    kind: ImageKind,
    source: ImageSource,
    email: OnceCell<Option<EmailImage>>,
}

#[derive(Clone)]
pub enum EmailImage {
    Complete(Resource<Bytes>),
    WithoutText(Resource<Bytes>),
}

type Converter = fn(&[u8]) -> Result<(Vec<u8>, SvgText), RasterError>;

enum ImageSource {
    Inline(Resource<Bytes>),
    Remote {
        url: Url,
        access: OutboundAccess,
        loaded: OnceCell<Option<Resource<Bytes>>>,
        failed_at: AtomicU64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    Logo,
    Icon,
}

impl BrandImage {
    pub fn parse(
        value: &str,
        kind: ImageKind,
        access: OutboundAccess,
        owner: BrandKey,
    ) -> Result<Self, LogoError> {
        let (hash, source) = match LogoSource::parse(value, &access)? {
            LogoSource::Inline {
                media_type,
                contents,
            } => (
                xxh3_64(&contents),
                ImageSource::Inline(Resource::new(media_type, Bytes::from(contents))),
            ),
            LogoSource::Remote(url) => (
                xxh3_64(url.as_str().as_bytes()),
                ImageSource::Remote {
                    url,
                    access,
                    loaded: OnceCell::new(),
                    failed_at: AtomicU64::new(0),
                },
            ),
        };
        Ok(BrandImage {
            hash,
            owner,
            kind,
            source,
            email: OnceCell::new(),
        })
    }

    pub async fn email_image(&self) -> Option<EmailImage> {
        if let Some(image) = self.email.get() {
            return image.clone();
        }
        let resource = self.load().await?;
        self.email
            .get_or_init(|| convert_for_email(self.kind, resource))
            .await
            .clone()
    }

    pub fn is_inline(&self) -> bool {
        matches!(self.source, ImageSource::Inline(_))
    }

    pub async fn load(&self) -> Option<Resource<Bytes>> {
        match &self.source {
            ImageSource::Inline(resource) => Some(resource.clone()),
            ImageSource::Remote {
                url,
                access,
                loaded,
                failed_at,
            } => {
                if let Some(loaded) = loaded.get() {
                    return loaded.clone();
                }
                if now().saturating_sub(failed_at.load(Ordering::Relaxed)) < RETRY_AFTER_SECS {
                    return None;
                }
                loaded
                    .get_or_try_init(|| async {
                        match LogoSource::Remote(url.clone()).load(access).await {
                            Ok(resource)
                                if resource.content_type == "image/svg+xml"
                                    && validate_svg(&resource.contents).is_err() =>
                            {
                                trc::error!(
                                    trc::Error::from(LogoError::UnsupportedMediaType)
                                        .details("Remote SVG image contains active content")
                                        .ctx(trc::Key::Url, url.as_str().to_string())
                                );
                                Ok(None)
                            }
                            Ok(resource) => Ok(Some(resource)),
                            Err(err) if err.is_transient() => Err(err),
                            Err(err) => {
                                trc::error!(
                                    trc::Error::from(err)
                                        .ctx(trc::Key::Url, url.as_str().to_string())
                                );
                                Ok(None)
                            }
                        }
                    })
                    .await
                    .map_err(|err| {
                        failed_at.store(now(), Ordering::Relaxed);
                        trc::error!(
                            trc::Error::from(err).ctx(trc::Key::Url, url.as_str().to_string())
                        );
                    })
                    .ok()
                    .and_then(Option::clone)
            }
        }
    }
}

async fn convert_for_email(kind: ImageKind, resource: Resource<Bytes>) -> Option<EmailImage> {
    let Some(media_type) = sniff_media_type(&resource.contents)
        .or_else(|| (resource.content_type == "image/svg+xml").then_some("image/svg+xml"))
    else {
        trc::error!(
            trc::Error::from(LogoError::UnsupportedMediaType)
                .details("Unrecognized brand image format")
                .ctx(trc::Key::Type, resource.content_type.into_owned())
        );
        return None;
    };
    let convert: Converter = match (kind, media_type) {
        (ImageKind::Icon, "image/png") => {
            return png_dimensions(&resource.contents)
                .is_some_and(|(width, height)| width == height)
                .then(|| EmailImage::Complete(Resource::new(media_type, resource.contents)));
        }
        (ImageKind::Logo, "image/png" | "image/jpeg" | "image/gif") => {
            return Some(EmailImage::Complete(Resource::new(
                media_type,
                resource.contents,
            )));
        }
        (ImageKind::Logo, "image/webp") => {
            |webp| webp_to_png(webp).map(|png| (png, SvgText::Absent))
        }
        (ImageKind::Logo, "image/svg+xml") if validate_svg(&resource.contents).is_ok() => {
            svg_to_png
        }
        _ => return None,
    };
    let contents = resource.contents;
    match spawn_blocking(move || convert(&contents)).await {
        Ok(Ok((png, text))) if png.len() <= MAX_LOGO_BYTES => {
            let resource = Resource::new("image/png", Bytes::from(png));
            Some(match text {
                SvgText::Absent => EmailImage::Complete(resource),
                SvgText::Dropped => EmailImage::WithoutText(resource),
            })
        }
        Ok(Ok(_)) => {
            trc::error!(
                trc::Error::from(LogoError::TooLarge)
                    .details("Converted brand logo is too large")
                    .ctx(trc::Key::Limit, MAX_LOGO_BYTES as u64)
                    .ctx(trc::Key::Type, media_type)
            );
            None
        }
        Ok(Err(err)) => {
            trc::error!(
                trc::Error::from(LogoError::UnsupportedMediaType)
                    .details("Failed to convert brand logo for email")
                    .ctx(trc::Key::Type, media_type)
                    .reason(err)
            );
            None
        }
        Err(err) => {
            trc::error!(
                trc::EventType::Server(trc::ServerEvent::ThreadError)
                    .into_err()
                    .details("Brand logo conversion panicked")
                    .reason(err)
            );
            None
        }
    }
}

pub fn validate_image(value: &str, kind: ImageKind, access: &OutboundAccess) -> Result<(), String> {
    match LogoSource::parse(value, access).map_err(|err| err.as_str().to_string())? {
        LogoSource::Inline {
            media_type,
            contents,
        } => validate_inline_image(media_type, &contents, kind).map_err(str::to_string),
        LogoSource::Remote(_) => Ok(()),
    }
}

pub fn validate_inline_image(
    media_type: &str,
    contents: &[u8],
    kind: ImageKind,
) -> Result<(), &'static str> {
    match kind {
        ImageKind::Logo => {
            if contents.len() > MAX_LOGO_BYTES {
                return Err("The logo exceeds 256 KB");
            }
            match media_type {
                "image/png" | "image/jpeg" | "image/webp" => Ok(()),
                "image/svg+xml" => validate_svg(contents),
                _ => Err("Logos must be PNG, JPEG, WebP or SVG images"),
            }
        }
        ImageKind::Icon => {
            if contents.len() > MAX_ICON_BYTES {
                return Err("The icon exceeds 64 KB");
            }
            match png_dimensions(contents) {
                Some((width, height)) if width != height => Err("The icon must be square"),
                Some((width, _)) if width < MIN_ICON_PIXELS => {
                    Err("The icon must be at least 128x128 pixels")
                }
                Some(_) => Ok(()),
                None => Err("The icon must be a PNG image"),
            }
        }
    }
}

pub fn png_dimensions(contents: &[u8]) -> Option<(u32, u32)> {
    let header = contents.strip_prefix(PNG_SIGNATURE)?;
    let (_, header) = header.split_first_chunk::<4>()?;
    let header = header.strip_prefix(b"IHDR")?;
    let (width, header) = header.split_first_chunk::<4>()?;
    let (height, _) = header.split_first_chunk::<4>()?;
    Some((u32::from_be_bytes(*width), u32::from_be_bytes(*height)))
}

pub fn validate_svg(contents: &[u8]) -> Result<(), &'static str> {
    let svg = contents.to_ascii_lowercase();
    if SVG_FORBIDDEN
        .iter()
        .any(|needle| memmem::find(&svg, needle).is_some())
        || has_event_handler(&svg)
        || has_external_reference(&svg, b"href")
        || has_external_reference(&svg, b"url(")
    {
        Err("SVG images must not contain scripts, event handlers or external references")
    } else {
        Ok(())
    }
}

fn has_event_handler(svg: &[u8]) -> bool {
    memmem::find_iter(svg, b"on").any(|pos| {
        let preceded_by_space = pos
            .checked_sub(1)
            .and_then(|prev| svg.get(prev))
            .is_some_and(|byte| byte.is_ascii_whitespace() || *byte == b'/');
        preceded_by_space
            && svg.get(pos + 2..).is_some_and(|rest| {
                let name_len = rest
                    .iter()
                    .take_while(|byte| byte.is_ascii_alphabetic())
                    .count();
                name_len > 0
                    && rest
                        .get(name_len..)
                        .and_then(|rest| rest.iter().find(|byte| !byte.is_ascii_whitespace()))
                        == Some(&b'=')
            })
    })
}

fn has_external_reference(svg: &[u8], marker: &[u8]) -> bool {
    memmem::find_iter(svg, marker).any(|pos| {
        svg.get(pos + marker.len()..).is_some_and(|rest| {
            rest.iter()
                .find(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | b'=' | b'"' | b'\''))
                .is_some_and(|first| *first != b'#')
        })
    })
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/enterprise/brand/image/tests.rs"]
mod tests;
