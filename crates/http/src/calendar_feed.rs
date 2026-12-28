/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::Server;
use compact_str::{CompactString, ToCompactString, format_compact};
use http_body_util::{BodyExt, Empty, StreamBody, combinators::BoxBody};
use http_proto::{HttpRequest, HttpResponse, JsonProblemResponse, ToHttpResponse};
use hyper::{
    Method, StatusCode, Uri, Version,
    body::{Bytes, Frame},
    header::{self, HeaderName},
};
use scheduling::publish::{FEED_PATH, FeedBody, FeedReply, FeedRequest, FeedTag, calendar_feed};
use std::{future::Future, io};

const FEED_CONTENT_TYPE: &str = "text/calendar; charset=utf-8";
const FEED_CACHE_CONTROL: &str = "private, no-cache";
const X_ROBOTS_TAG: HeaderName = HeaderName::from_static("x-robots-tag");

pub trait CalendarFeedHandler: Sync + Send {
    fn handle_calendar_feed(
        &self,
        req: &HttpRequest,
        file_name: &str,
    ) -> impl Future<Output = trc::Result<HttpResponse>> + Send;
}

impl CalendarFeedHandler for Server {
    async fn handle_calendar_feed(
        &self,
        req: &HttpRequest,
        file_name: &str,
    ) -> trc::Result<HttpResponse> {
        let if_none_match = req
            .headers()
            .get(header::IF_NONE_MATCH)
            .and_then(|value| value.to_str().ok());
        let request = if req.method() == Method::HEAD {
            FeedRequest::Check
        } else {
            FeedRequest::Download
        };
        let response = match calendar_feed(self, file_name, if_none_match, request).await? {
            FeedReply::NotFound => JsonProblemResponse(StatusCode::NOT_FOUND)
                .into_http_response()
                .with_no_store(),
            FeedReply::NotModified(tag) => {
                tagged(StatusCode::NOT_MODIFIED, tag).with_stream_body(no_content())
            }
            FeedReply::Found(tag) => tagged(StatusCode::OK, tag)
                .with_content_type(FEED_CONTENT_TYPE)
                .with_stream_body(no_content()),
            FeedReply::Content { tag, feed } => match Box::pin(feed.open()).await? {
                FeedBody::Complete(content) => tagged(StatusCode::OK, tag)
                    .with_content_type(FEED_CONTENT_TYPE)
                    .with_text_body(content),
                FeedBody::Chunks { first, mut rest } => {
                    let response = if req.version() == Version::HTTP_10 {
                        HttpResponse::new(StatusCode::OK).with_no_store()
                    } else {
                        tagged(StatusCode::OK, tag)
                    };
                    response
                        .with_content_type(FEED_CONTENT_TYPE)
                        .with_stream_body(BoxBody::new(StreamBody::new(async_stream::stream! {
                            yield Ok(Frame::data(Bytes::from(first)));
                            while let Some(chunk) = rest.next().await {
                                yield chunk.map(|chunk| Frame::data(Bytes::from(chunk)));
                            }
                        })))
                }
            },
        };
        Ok(response
            .with_header(X_ROBOTS_TAG, "noindex")
            .with_sandbox_policy())
    }
}

pub(crate) fn logged_url(uri: &Uri) -> CompactString {
    match uri.path().strip_prefix(FEED_PATH) {
        Some(secret) if !secret.is_empty() => format_compact!("{FEED_PATH}[redacted]"),
        _ => uri.to_compact_string(),
    }
}

fn tagged(status: StatusCode, tag: FeedTag) -> HttpResponse {
    HttpResponse::new(status)
        .with_etag(tag.to_string())
        .with_cache_control(FEED_CACHE_CONTROL)
}

fn no_content() -> BoxBody<Bytes, io::Error> {
    Empty::new().map_err(|never| match never {}).boxed()
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/http/src/calendar_feed/tests.rs"]
mod tests;
