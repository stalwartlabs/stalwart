/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::api::accept_language;
use common::{
    Server,
    brand::{BrandScope, ResolvedBrand},
};
use groupware::calendar::itip::ItipIngest;
use http_proto::{HttpRequest, HttpResponse, form_urlencoded};
use hyper::{StatusCode, header};
use std::{borrow::Cow, future::Future, sync::Arc};
use xxhash_rust::xxh3::xxh3_64;
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use common::brand::{BrandKey, public::BrandImageField};
#[cfg(feature = "enterprise")]
use http_proto::ToHttpResponse;
// SPDX-SnippetEnd

const BRANDING_CACHE_CONTROL: &str = "public, max-age=300";

pub trait BrandingHandler: Sync + Send {
    fn handle_branding_request(
        &self,
        req: &HttpRequest,
    ) -> impl Future<Output = trc::Result<HttpResponse>> + Send;

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    fn handle_branding_image(
        &self,
        key: &str,
        field: &str,
        hash: &str,
    ) -> impl Future<Output = trc::Result<HttpResponse>> + Send;

    #[cfg(feature = "enterprise")]
    fn handle_logo_request(
        &self,
        req: &HttpRequest,
    ) -> impl Future<Output = trc::Result<HttpResponse>> + Send;
    // SPDX-SnippetEnd
}

#[derive(Default)]
struct BrandingQuery<'x> {
    rsvp: Option<Cow<'x, str>>,
    domain: Option<Cow<'x, str>>,
    lang: Option<Cow<'x, str>>,
}

impl BrandingHandler for Server {
    async fn handle_branding_request(&self, req: &HttpRequest) -> trc::Result<HttpResponse> {
        let query = BrandingQuery::parse(req);
        let lang = query
            .lang
            .as_deref()
            .unwrap_or_else(|| accept_language(req));
        let brand = match query.rsvp.as_deref() {
            Some(token) if self.core.groupware.itip_http_rsvp_url.is_some() => {
                match self.decode_rsvp_token(token).await {
                    Ok(token) => self.brand(BrandScope::Account(token.account_id())).await?,
                    Err(_) => self.host_brand(req, query.domain.as_deref()).await?,
                }
            }
            _ => self.host_brand(req, query.domain.as_deref()).await?,
        };

        let body = brand.public_json(lang);
        let etag = format!("\"{:016x}\"", xxh3_64(body.as_bytes()));
        let response = if if_none_match(req, &etag) {
            HttpResponse::new(StatusCode::NOT_MODIFIED)
        } else {
            HttpResponse::new(StatusCode::OK)
                .with_content_type("application/json; charset=utf-8")
                .with_text_body(body)
        };
        Ok(response
            .with_etag(etag)
            .with_cache_control(BRANDING_CACHE_CONTROL)
            .with_header(header::VARY, "Accept-Language, Host"))
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    async fn handle_branding_image(
        &self,
        key: &str,
        field: &str,
        hash: &str,
    ) -> trc::Result<HttpResponse> {
        let (Some(key), Some(field)) = (BrandKey::parse(key), BrandImageField::parse(field)) else {
            return Err(trc::ResourceEvent::NotFound.into_err());
        };
        let brand = self.brand_by_key(key).await?;
        let Some(image) = brand
            .image(field)
            .filter(|image| u64::from_str_radix(hash, 16).is_ok_and(|hash| hash == image.hash))
        else {
            return Err(trc::ResourceEvent::NotFound.into_err());
        };
        let Some(resource) = image.load().await else {
            return Err(trc::ResourceEvent::NotFound.into_err());
        };
        let response = resource.into_http_response().with_image_sandbox_policy();

        Ok(if image.is_inline() {
            response.with_immutable_cache()
        } else {
            response.with_cache_control(BRANDING_CACHE_CONTROL)
        })
    }

    #[cfg(feature = "enterprise")]
    async fn handle_logo_request(&self, req: &HttpRequest) -> trc::Result<HttpResponse> {
        let brand = self
            .host_brand(req, BrandingQuery::parse(req).domain.as_deref())
            .await?;
        if let Some(image) = brand.image(BrandImageField::Logo)
            && let Some(resource) = image.load().await
        {
            Ok(resource
                .into_http_response()
                .with_image_sandbox_policy()
                .with_content_disposition("inline; filename=\"logo\""))
        } else {
            Err(trc::ResourceEvent::NotFound.into_err())
        }
    }
    // SPDX-SnippetEnd
}

impl<'x> BrandingQuery<'x> {
    fn parse(req: &'x HttpRequest) -> Self {
        let mut query = BrandingQuery::default();
        if let Some(params) = req.uri().query() {
            for (name, value) in form_urlencoded::parse(params.as_bytes()) {
                if value.is_empty() {
                    continue;
                }
                hashify::fnc_map!(name.as_bytes(),
                    "rsvp" => { query.rsvp = Some(value); },
                    "domain" => { query.domain = Some(value); },
                    "lang" => { query.lang = Some(value); },
                    _ => {}
                );
            }
        }
        query
    }
}

trait HostBrand {
    fn host_brand(
        &self,
        req: &HttpRequest,
        domain: Option<&str>,
    ) -> impl Future<Output = trc::Result<Arc<ResolvedBrand>>> + Send;
}

impl HostBrand for Server {
    async fn host_brand(
        &self,
        req: &HttpRequest,
        domain: Option<&str>,
    ) -> trc::Result<Arc<ResolvedBrand>> {
        let host = domain
            .or_else(|| {
                req.headers()
                    .get(header::HOST)
                    .and_then(|host| host.to_str().ok())
                    .map(|host| host.rsplit_once(':').map_or(host, |(host, _)| host))
            })
            .unwrap_or_default();
        self.brand(BrandScope::Host(host)).await
    }
}

fn if_none_match(req: &HttpRequest, etag: &str) -> bool {
    req.headers()
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value.split(',').any(|candidate| {
                let candidate = candidate.trim();
                candidate == "*" || candidate.strip_prefix("W/").unwrap_or(candidate) == etag
            })
        })
}
