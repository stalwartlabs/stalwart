/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{ElementLocation, starts_with_ignore_ascii_case, to_lowercase_cow};
use crate::{
    SpamFilterContext, TextPart,
    analysis::url::UrlParts,
    modules::{
        html::{HEIGHT, HtmlToken, IMG, SRC, WIDTH},
        qr::{
            ImageProbe, ModuleGrid, QrScanner, QrSource, grids_from_html, grids_from_text,
            probe_image,
        },
    },
};
use common::{
    Server,
    config::mailstore::spamfilter::{Location, QrCodeConfig, SpamLookup},
    scripts::functions::sniff::{SniffPrefix, Sniffed},
};
use encodify::base64;
use futures::future::join_all;
use hyper::{Method, header::CONTENT_TYPE};
use mail_parser::{MessagePart, PartKind, decoders::html::add_html_token};
use std::{
    borrow::Cow,
    future::Future,
    panic::{AssertUnwindSafe, catch_unwind},
    time::Duration,
};
use store::ahash::AHashSet;
use tokio::{task::spawn_blocking, time::timeout};
use utils::error_chain;

const MIN_REMOTE_IMAGE_SIDE: u64 = 64;
const DATA_URI_IMAGE: &str = "data:image/";
const BASE64_MARKER: &str = ";base64,";
const CACHE_PREFIX: &str = "qr:";
const DATA_URI_PROBE_LEN: usize = 4096;
const SCAN_WAIT: Duration = Duration::from_secs(5);
const MAX_RECIPIENT_NEEDLES: usize = 16;
const MAX_ENTITY_LEN: usize = 10;

#[cfg(stalwart_tests)]
pub static TEST_REMOTE_IMAGES: std::sync::Mutex<Vec<(String, Vec<u8>)>> =
    std::sync::Mutex::new(Vec::new());

pub trait SpamFilterAnalyzeQr: Sync + Send {
    fn collect_qr_urls(
        &self,
        ctx: &mut SpamFilterContext<'_>,
        urls: &mut AHashSet<ElementLocation<UrlParts<'static>>>,
    ) -> impl Future<Output = ()> + Send;

    fn scan_qr_codes(
        &self,
        ctx: &SpamFilterContext<'_>,
        config: &QrCodeConfig,
    ) -> impl Future<Output = QrScanOutcome> + Send;
}

enum Candidate<'x> {
    Part(MessagePart<'x>),
    DataUri(&'x str),
    Remote(Vec<u8>),
    Grid(ModuleGrid),
}

struct Candidates<'x> {
    items: Vec<Candidate<'x>>,
    remote: Vec<Cow<'x, str>>,
    budget: usize,
}

#[derive(Default)]
pub struct QrScanOutcome {
    pub payloads: Vec<Box<str>>,
    pub has_drawn: bool,
}

struct RecipientNeedles {
    lowercase: Vec<String>,
    exact: Vec<String>,
}

impl SpamFilterAnalyzeQr for Server {
    async fn collect_qr_urls(
        &self,
        ctx: &mut SpamFilterContext<'_>,
        urls: &mut AHashSet<ElementLocation<UrlParts<'static>>>,
    ) {
        let Some(config) = &self.core.spam.qr_code else {
            return;
        };
        let outcome = self.scan_qr_codes(ctx, config).await;
        if outcome.payloads.is_empty() {
            return;
        }

        ctx.result.add_tag("HAS_QR_CODE");
        if outcome.has_drawn {
            ctx.result.add_tag("QR_CODE_HTML");
        }

        let mut needles = None;
        for payload in outcome.payloads {
            let url = if starts_with_ignore_ascii_case(&payload, "https://")
                || starts_with_ignore_ascii_case(&payload, "http://")
            {
                UrlParts::new(String::from(payload))
            } else if starts_with_ignore_ascii_case(&payload, "www.") {
                UrlParts::no_scheme(String::from(payload))
            } else {
                ctx.result.add_tag("QR_CODE_NON_URL");
                continue;
            };

            if !ctx.result.has_tag("QR_RCPT_IN_URL")
                && needles
                    .get_or_insert_with(|| RecipientNeedles::new(ctx))
                    .matches(&url.url, &url.url_original)
            {
                ctx.result.add_tag("QR_RCPT_IN_URL");
            }
            if !urls.contains(url.url.as_str()) {
                urls.insert(ElementLocation::new(url, Location::QrCode));
            }
        }
    }

    async fn scan_qr_codes(
        &self,
        ctx: &SpamFilterContext<'_>,
        config: &QrCodeConfig,
    ) -> QrScanOutcome {
        let mut candidates = Candidates {
            items: Vec::new(),
            remote: Vec::new(),
            budget: config.max_images,
        };
        candidates.add_parts(ctx, config);
        candidates.add_bodies(ctx, config);

        let span_id = ctx.input.span_id;
        let cache = &self.inner.cache.spam_lookup;
        let mut outcome = QrScanOutcome::default();
        let mut pending = Vec::new();
        for url in &candidates.remote {
            let cache_key: Box<str> = [CACHE_PREFIX, url.as_ref()].concat().into();
            match cache.get_value_or_guard_async(&cache_key).await {
                Ok(SpamLookup::QrCode(payload)) => outcome.payloads.push(payload.as_ref().into()),
                Ok(_) => {}
                Err(guard) => pending.push((url.as_ref(), guard)),
            }
        }

        let fetched = join_all(
            pending
                .iter()
                .map(|(url, _)| fetch_image(self, url, config.max_image_size)),
        )
        .await;
        let mut guards = Vec::new();
        for ((_, guard), result) in pending.into_iter().zip(fetched) {
            match result {
                Ok(Some(bytes)) if matches!(probe_image(&bytes, true), ImageProbe::Scannable) => {
                    guards.push((candidates.items.len(), guard));
                    candidates.items.push(Candidate::Remote(bytes));
                }
                Ok(_) => guard.insert(SpamLookup::None, self.core.spam.url_redirect.cache_ttl),
                Err(err) => {
                    trc::error!(err.span_id(span_id));
                    guard.insert(SpamLookup::None, self.inner.cache.negative_cache_ttl);
                }
            }
        }

        if candidates.items.is_empty() {
            return outcome;
        }
        let Ok(Ok(permit)) = timeout(SCAN_WAIT, config.scan_limit.clone().acquire_owned()).await
        else {
            return outcome;
        };

        let jobs = candidates
            .items
            .into_iter()
            .map(|candidate| match candidate {
                Candidate::Part(part) => Some(QrSource::Raster(part.decoded().into_owned())),
                Candidate::DataUri(data) => base64::LENIENT.decode(data).ok().map(QrSource::Raster),
                Candidate::Remote(bytes) => Some(QrSource::Raster(bytes)),
                Candidate::Grid(grid) => Some(QrSource::Grid(grid)),
            })
            .collect::<Vec<_>>();
        let results = match spawn_blocking(move || {
            let mut scanner = QrScanner::default();
            let results = jobs
                .into_iter()
                .map(|job| {
                    let job = job?;
                    match catch_unwind(AssertUnwindSafe(|| scanner.scan(&job))) {
                        Ok(payload) => payload.map(|payload| (payload, job.is_drawn())),
                        Err(_) => {
                            scanner = QrScanner::default();
                            None
                        }
                    }
                })
                .collect::<Vec<_>>();
            drop(permit);
            results
        })
        .await
        {
            Ok(results) => results,
            Err(err) => {
                trc::error!(
                    trc::EventType::Server(trc::ServerEvent::ThreadError)
                        .reason(err)
                        .details("QR code scan failed")
                        .span_id(span_id)
                );
                return outcome;
            }
        };

        for (index, guard) in guards {
            guard.insert(
                results
                    .get(index)
                    .and_then(Option::as_ref)
                    .map_or(SpamLookup::None, |(payload, _)| {
                        SpamLookup::QrCode(payload.as_ref().into())
                    }),
                self.core.spam.url_redirect.cache_ttl,
            );
        }
        for (payload, is_drawn) in results.into_iter().flatten() {
            outcome.has_drawn |= is_drawn;
            outcome.payloads.push(payload);
        }
        outcome
    }
}

impl<'x> Candidates<'x> {
    fn add_parts(&mut self, ctx: &'x SpamFilterContext<'_>, config: &QrCodeConfig) {
        for part in ctx.input.message.parts() {
            if self.budget == 0 {
                return;
            }
            if !matches!(part.kind(), PartKind::Binary | PartKind::InlineBinary)
                || !part
                    .content_type()
                    .is_some_and(|ct| is_image_type(ct.ctype(), ct.subtype()))
                || part.decoded_len() > config.max_image_size
            {
                continue;
            }
            let probe = match part.sniff() {
                Sniffed::Prefix(prefix) => probe_image(&prefix, false),
                Sniffed::Whole(bytes) => probe_image(&bytes, true),
            };
            if matches!(probe, ImageProbe::Rejected)
                || self.items.iter().any(|item| {
                    matches!(item, Candidate::Part(seen) if seen.raw_body() == part.raw_body())
                })
            {
                continue;
            }
            self.items.push(Candidate::Part(part));
            self.budget -= 1;
        }
    }

    fn add_bodies(&mut self, ctx: &'x SpamFilterContext<'_>, config: &QrCodeConfig) {
        let fetch_remote = config.fetch_remote && !ctx.input.is_train;
        let mut grids = Vec::new();
        for (part_id, part) in ctx.output.text_parts.iter().enumerate() {
            if !ctx.input.is_body(part_id as u32) {
                continue;
            }
            match part {
                TextPart::Plain { text_body, .. } => grids_from_text(text_body, &mut grids),
                TextPart::Html {
                    html_tokens,
                    text_body,
                    ..
                } => {
                    grids_from_html(html_tokens, &mut grids);
                    grids_from_text(text_body, &mut grids);
                    self.add_images(html_tokens, config, fetch_remote);
                }
                TextPart::None => {}
            }
        }
        self.items.extend(grids.into_iter().map(Candidate::Grid));
    }

    fn add_images(
        &mut self,
        html_tokens: &'x [HtmlToken<'_>],
        config: &QrCodeConfig,
        fetch_remote: bool,
    ) {
        for token in html_tokens {
            let HtmlToken::StartTag {
                name: IMG,
                attributes,
                ..
            } = token
            else {
                continue;
            };
            if self.budget == 0 {
                return;
            }

            let mut src = None;
            let mut is_small = false;
            for (attr, value) in attributes {
                let Some(value) = value.as_deref().map(str::trim) else {
                    continue;
                };
                match *attr {
                    SRC => src = Some(value),
                    WIDTH | HEIGHT => {
                        is_small |= value
                            .parse::<u64>()
                            .is_ok_and(|side| side < MIN_REMOTE_IMAGE_SIDE);
                    }
                    _ => {}
                }
            }
            let Some(src) = src else {
                continue;
            };

            if starts_with_ignore_ascii_case(src, DATA_URI_IMAGE) {
                if let Some((_, data)) = src.split_once(BASE64_MARKER)
                    && data.len() / 4 * 3 <= config.max_image_size
                    && !self
                        .items
                        .iter()
                        .any(|item| matches!(item, Candidate::DataUri(seen) if *seen == data))
                    && is_data_uri_image(data)
                {
                    self.items.push(Candidate::DataUri(data));
                    self.budget -= 1;
                }
            } else if fetch_remote && !is_small && starts_with_ignore_ascii_case(src, "https://") {
                let url = decode_entities(src);
                if !self.remote.contains(&url) {
                    self.remote.push(url);
                    self.budget -= 1;
                }
            }
        }
    }
}

fn decode_entities(value: &str) -> Cow<'_, str> {
    let Some((head, mut rest)) = value.split_once('&') else {
        return Cow::Borrowed(value);
    };
    let mut decoded = String::with_capacity(value.len());
    let mut entity = String::with_capacity(MAX_ENTITY_LEN + 2);
    decoded.push_str(head);
    loop {
        let (segment, next) = rest
            .split_once('&')
            .map_or((rest, None), |(segment, next)| (segment, Some(next)));
        match segment
            .split_once(';')
            .filter(|(name, _)| !name.is_empty() && name.len() <= MAX_ENTITY_LEN)
        {
            Some((name, tail)) => {
                entity.clear();
                entity.push('&');
                entity.push_str(name);
                entity.push(';');
                add_html_token(&mut decoded, entity.as_bytes(), false);
                decoded.push_str(tail);
            }
            None => {
                decoded.push('&');
                decoded.push_str(segment);
            }
        }
        match next {
            Some(next) => rest = next,
            None => return Cow::Owned(decoded),
        }
    }
}

fn is_image_type(ctype: &str, subtype: Option<&str>) -> bool {
    ctype.eq_ignore_ascii_case("image")
        || (ctype.eq_ignore_ascii_case("application")
            && subtype.is_some_and(|subtype| subtype.eq_ignore_ascii_case("octet-stream")))
}

fn is_data_uri_image(data: &str) -> bool {
    let probe_len = data.len().min(DATA_URI_PROBE_LEN) & !3;
    data.get(..probe_len)
        .and_then(|prefix| base64::LENIENT.decode(prefix).ok())
        .is_some_and(|prefix| {
            !matches!(
                probe_image(&prefix, probe_len == data.len()),
                ImageProbe::Rejected
            )
        })
}

impl RecipientNeedles {
    fn new(ctx: &SpamFilterContext<'_>) -> Self {
        let mut needles = RecipientNeedles {
            lowercase: Vec::new(),
            exact: Vec::new(),
        };
        let mut seen: AHashSet<String> = AHashSet::new();
        for address in ctx
            .input
            .env_rcpt_orig_to
            .iter()
            .copied()
            .chain(
                ctx.output
                    .all_recipients()
                    .map(|rcpt| rcpt.email.address.as_str()),
            )
            .filter(|address| address.contains('@'))
        {
            if seen.len() >= MAX_RECIPIENT_NEEDLES {
                break;
            }
            let address = to_lowercase_cow(address).into_owned();
            if seen.contains(&address) {
                continue;
            }
            needles.lowercase.push(address.replace('@', "%40"));
            needles.exact.push(base64::STANDARD_NO_PAD.encode(&address));
            needles.exact.push(base64::URL_SAFE_NO_PAD.encode(&address));
            needles.lowercase.push(address.clone());
            seen.insert(address);
        }
        needles
    }

    fn matches(&self, url_lowercase: &str, url_original: &str) -> bool {
        self.lowercase
            .iter()
            .any(|needle| url_lowercase.contains(needle.as_str()))
            || self
                .exact
                .iter()
                .any(|needle| url_original.contains(needle.as_str()))
    }
}

#[allow(unreachable_code)]
#[allow(unused_variables)]
async fn fetch_image(server: &Server, url: &str, max_size: usize) -> trc::Result<Option<Vec<u8>>> {
    #[cfg(stalwart_tests)]
    {
        return Ok(TEST_REMOTE_IMAGES.lock().ok().and_then(|images| {
            images
                .iter()
                .find(|(image_url, _)| image_url == url)
                .map(|(_, bytes)| bytes.clone())
        }));
    }
    let mut response = server
        .core
        .spam
        .url_client
        .request(Method::GET, url)
        .map_err(|err| {
            trc::SieveEvent::RuntimeError
                .into_err()
                .reason(err)
                .details("Outbound URL rejected")
        })?
        .send()
        .await
        .map_err(|err| {
            trc::SieveEvent::RuntimeError
                .into_err()
                .reason(error_chain(&err))
                .details("Failed to send request")
        })?;

    if !response.status().is_success()
        || response
            .content_length()
            .is_some_and(|len| len > max_size as u64)
        || !response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_once('/'))
            .is_some_and(|(ctype, subtype)| {
                is_image_type(ctype.trim(), subtype.split(';').next().map(str::trim))
            })
    {
        return Ok(None);
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        trc::SieveEvent::RuntimeError
            .into_err()
            .reason(error_chain(&err))
            .details("Failed to read response")
    })? {
        if bytes.len() + chunk.len() > max_size {
            return Ok(None);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(Some(bytes))
}
