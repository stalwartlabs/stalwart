/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use std::{borrow::Cow, time::Duration};

use compact_str::{CompactString, ToCompactString, format_compact};
use http_body_util::BodyExt;
use hyper::{
    body::Body,
    header::{AUTHORIZATION, COOKIE, HeaderMap, PROXY_AUTHORIZATION},
};

use crate::HttpRequest;

const MIN_FIRST_BODY_ALLOCATION: usize = 4 * 1024;
const MIN_BODY_GROWTH: usize = 64 * 1024;
const BODY_GROWTH_FACTOR: usize = 4;
const REDACTED: &str = "[redacted]";
#[cfg(not(stalwart_tests))]
const BODY_FRAME_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg(stalwart_tests)]
const BODY_FRAME_TIMEOUT: Duration = Duration::from_secs(5);

#[inline]
pub fn decode_path_element(item: &str) -> Cow<'_, str> {
    percent_encoding::percent_decode_str(item)
        .decode_utf8()
        .unwrap_or_else(|_| item.into())
}

pub async fn fetch_body(
    req: &mut HttpRequest,
    max_size: usize,
    session_id: u64,
) -> Option<Vec<u8>> {
    let declared = req
        .body()
        .size_hint()
        .exact()
        .and_then(|len| usize::try_from(len).ok())
        .filter(|&len| max_size == 0 || len <= max_size);
    let mut bytes = Vec::new();
    loop {
        let frame = match tokio::time::timeout(BODY_FRAME_TIMEOUT, req.frame()).await {
            Ok(Some(Ok(frame))) => frame,
            Ok(_) => break,
            Err(_) => {
                trc::event!(
                    Network(trc::NetworkEvent::Timeout),
                    SpanId = session_id,
                    Details = "Request body read timed out",
                    Size = bytes.len(),
                );
                return None;
            }
        };
        if let Some(data) = frame.data_ref() {
            let len = bytes.len() + data.len();
            if len <= max_size || max_size == 0 {
                if let Some(declared) = declared
                    && len > bytes.capacity()
                {
                    if bytes.capacity() == 0 {
                        bytes = Vec::with_capacity(
                            len.saturating_mul(BODY_GROWTH_FACTOR)
                                .max(MIN_FIRST_BODY_ALLOCATION)
                                .min(declared)
                                .max(len),
                        );
                    } else {
                        let target = bytes
                            .capacity()
                            .saturating_mul(BODY_GROWTH_FACTOR)
                            .max(MIN_BODY_GROWTH)
                            .min(declared)
                            .max(len);
                        bytes.reserve_exact(target - bytes.len());
                    }
                }
                bytes.extend_from_slice(data);
            } else {
                trc::event!(
                    Http(trc::HttpEvent::RequestBody),
                    SpanId = session_id,
                    Headers = trace_headers(req.headers()),
                    Contents =
                        CompactString::from(std::str::from_utf8(&bytes).unwrap_or("[binary data]")),
                    Size = bytes.len(),
                    Limit = max_size,
                );

                return None;
            }
        }
    }

    trc::event!(
        Http(trc::HttpEvent::RequestBody),
        SpanId = session_id,
        Headers = trace_headers(req.headers()),
        Contents = CompactString::from(std::str::from_utf8(&bytes).unwrap_or("[binary data]")),
        Size = bytes.len(),
    );

    bytes.into()
}

fn trace_headers(headers: &HeaderMap) -> Vec<trc::Value> {
    headers
        .iter()
        .map(|(name, value)| {
            let value = value.to_str().unwrap_or_default();
            let value = if name == AUTHORIZATION || name == PROXY_AUTHORIZATION {
                value
                    .split_once(' ')
                    .map_or(CompactString::const_new(REDACTED), |(scheme, _)| {
                        format_compact!("{scheme} {REDACTED}")
                    })
            } else if name == COOKIE {
                CompactString::const_new(REDACTED)
            } else {
                value.to_compact_string()
            };
            trc::Value::Array(vec![name.as_str().to_compact_string().into(), value.into()])
        })
        .collect()
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/http-proto/src/request/tests.rs"]
mod tests;
