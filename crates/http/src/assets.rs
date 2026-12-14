/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::i18n;
use http_proto::HttpResponse;
use hyper::{
    StatusCode,
    header::{CONTENT_ENCODING, CONTENT_SECURITY_POLICY, REFERRER_POLICY, X_FRAME_OPTIONS},
};

macro_rules! template {
    ($file:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../resources/html-templates/",
            $file
        ))
    };
}

pub(crate) use i18n::{
    BOOKING_PAGE, CALENDAR_RSVP_PAGE as RSVP_PAGE, LOGIN_PAGE, POLL_PAGE, SIGNED_OUT_PAGE,
};

const VISITOR_PAGE_POLICY: &str = "default-src 'self'; img-src 'self' data: https:; \
    style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; object-src 'none'; \
    base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

pub(crate) fn visitor_page(body: &'static [u8]) -> HttpResponse {
    visitor_page_with_status(StatusCode::OK, body)
}

pub(crate) fn visitor_page_with_status(status: StatusCode, body: &'static [u8]) -> HttpResponse {
    HttpResponse::new(status)
        .with_content_type("text/html; charset=utf-8")
        .with_header(CONTENT_ENCODING, "gzip")
        .with_header(X_FRAME_OPTIONS, "DENY")
        .with_header(REFERRER_POLICY, "no-referrer")
        .with_header(CONTENT_SECURITY_POLICY, VISITOR_PAGE_POLICY)
        .with_no_store()
        .with_binary_body(body)
}

const UI_ASSET_PREFIX: &str = concat!(
    "ui-",
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../resources/html-templates/ui.hash"
    ))
);

const _: () = assert!(UI_ASSET_PREFIX.len() == "ui-".len() + 12);

const L10N_PREFIX: &str = "ui-l10n-";
const L10N_SUFFIX: &str = ".json";

#[derive(Clone, Copy)]
enum Encoding {
    Gzip,
    Identity,
}

#[derive(Clone, Copy)]
struct Asset {
    content_type: &'static str,
    encoding: Encoding,
    body: &'static [u8],
}

const fn gzip(content_type: &'static str, body: &'static [u8]) -> Asset {
    Asset {
        content_type,
        encoding: Encoding::Gzip,
        body,
    }
}

const fn font(body: &'static [u8]) -> Asset {
    Asset {
        content_type: "font/woff2",
        encoding: Encoding::Identity,
        body,
    }
}

const CSS: &str = "text/css; charset=utf-8";
const JS: &str = "text/javascript; charset=utf-8";

pub(crate) fn ui_asset(name: &str) -> Option<HttpResponse> {
    if let Some((hash, tag)) = name
        .strip_prefix(L10N_PREFIX)
        .and_then(|name| name.strip_suffix(L10N_SUFFIX))
        .and_then(|name| name.split_once('-'))
    {
        let locale = i18n::locale(tag).unwrap_or(&i18n::EN_US_LOCALES);
        let response = HttpResponse::new(StatusCode::OK)
            .with_content_type("application/json; charset=utf-8")
            .with_header(CONTENT_ENCODING, "gzip");
        return Some(
            if hash == i18n::WEB_HASH {
                response.with_immutable_cache()
            } else {
                response.with_no_cache()
            }
            .with_binary_body(locale.web),
        );
    }
    let name = name.strip_prefix(UI_ASSET_PREFIX)?;
    let asset = hashify::map!(
        name.as_bytes(),
        Asset,
        ".css" => gzip(CSS, template!("ui.css.min.gz")),
        ".js" => gzip(JS, template!("ui.js.min.gz")),
        "-visitor.js" => gzip(JS, template!("visitor.js.min.gz")),
        "-visitor.css" => gzip(CSS, template!("visitor.css.min.gz")),
        "-booking.css" => gzip(CSS, template!("booking.css.min.gz")),
        "-booking.js" => gzip(JS, template!("booking.js.min.gz")),
        "-poll.css" => gzip(CSS, template!("poll.css.min.gz")),
        "-poll.js" => gzip(JS, template!("poll.js.min.gz")),
        "-rsvp.css" => gzip(CSS, template!("rsvp.css.min.gz")),
        "-rsvp.js" => gzip(JS, template!("rsvp.js.min.gz")),
        "-inter.woff2" => font(template!("fonts/inter-latin-wght-normal.woff2")),
        "-inter-ext.woff2" => font(template!("fonts/inter-latin-ext-wght-normal.woff2")),
        "-jakarta.woff2" => font(template!("fonts/plus-jakarta-sans-latin-wght-normal.woff2")),
        "-jakarta-ext.woff2" => font(template!("fonts/plus-jakarta-sans-latin-ext-wght-normal.woff2")),
    )?;
    let response = HttpResponse::new(StatusCode::OK)
        .with_content_type(asset.content_type)
        .with_immutable_cache();
    Some(
        match asset.encoding {
            Encoding::Gzip => response.with_header(CONTENT_ENCODING, "gzip"),
            Encoding::Identity => response,
        }
        .with_binary_body(asset.body),
    )
}
