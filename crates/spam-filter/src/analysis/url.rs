/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    ElementLocation, RepeatedLookup, is_url_redirector, lookup_url_redirector,
    qr::SpamFilterAnalyzeQr,
};
use crate::modules::dnsbl::check_dnsbl;
use crate::modules::expression::StringResolver;
use crate::modules::html::SRC;
use crate::{
    Hostname, SpamFilterContext, TextPart, TextTokens,
    analysis::to_lowercase_cow,
    modules::html::{A, HREF, HtmlToken},
};
use common::Server;
use common::config::mailstore::spamfilter::{Element, IpResolver, Location, SpamLookup};
use common::scripts::IsMixedCharset;
use common::scripts::functions::unicode::CharUtils;
use compact_str::CompactString;
use hyper::{Method, Uri, header::LOCATION, http::uri::Scheme};
use nlp::tokenizers::types::TokenType;
use std::hash::{Hash, Hasher};
use std::{borrow::Cow, future::Future, sync::Arc};
use store::ahash::AHashSet;
use utils::error_chain;

const HTTPS_SCHEME: &str = "https://";
const MAX_HOMOGRAPH_LOOKUPS: usize = 10;

#[derive(Clone, Copy, PartialEq, Eq)]
enum UrlScheme {
    Https,
    Http,
    Other,
}

pub trait SpamFilterAnalyzeUrl: Sync + Send {
    fn spam_filter_analyze_url(
        &self,
        ctx: &mut SpamFilterContext<'_>,
    ) -> impl Future<Output = ()> + Send;

    fn resolve_redirect(
        &self,
        url: &str,
        fetches: &mut usize,
        span_id: u64,
    ) -> impl Future<Output = Option<Arc<str>>> + Send;
}

#[derive(Clone, Debug)]
pub struct UrlParts<'x> {
    pub url: String,
    pub url_original: Cow<'x, str>,
    pub url_parsed: Option<UrlParsed>,
    pub final_host: Option<Box<str>>,
    pub has_scheme: bool,
}

#[derive(Clone, Debug)]
pub struct UrlParsed {
    pub parts: Uri,
    pub host: Hostname,
}

impl SpamFilterAnalyzeUrl for Server {
    async fn spam_filter_analyze_url(&self, ctx: &mut SpamFilterContext<'_>) {
        // Extract URLs
        let mut urls = collect_urls(ctx);
        if self.core.spam.qr_code.is_some() {
            Box::pin(self.collect_qr_urls(ctx, &mut urls)).await;
        }

        if !ctx.input.is_train {
            let mut redirected_urls = AHashSet::new();
            let mut redirector_slds: AHashSet<CompactString> = AHashSet::new();
            let mut redirect_fetches = 0;
            let mut has_zwsp = false;
            let mut has_suspicious = false;
            let mut trusted_domains: AHashSet<String> = AHashSet::new();

            {
                let mut checked_domains: AHashSet<&str> = AHashSet::new();
                for url in &urls {
                    if let Some(url_parsed) = &url.element.url_parsed {
                        let host_sld = url_parsed.host.sld_or_default();
                        if checked_domains.insert(host_sld)
                            && ctx
                                .trust_answers
                                .is_trusted(self, host_sld, ctx.input.span_id)
                                .await
                        {
                            trusted_domains.insert(host_sld.into());
                        }
                    }
                }
            }

            let mut checked_redirectors: AHashSet<&str> = AHashSet::new();
            for url in &urls {
                let mut url_has_zwsp = false;
                if !url.element.url.is_ascii() {
                    for ch in url.element.url.chars() {
                        if ch.is_zwsp() {
                            url_has_zwsp = true;
                            if !has_zwsp {
                                has_zwsp = true;
                                ctx.result.add_tag("ZERO_WIDTH_SPACE_URL");
                            }
                        } else if !has_suspicious && ch.is_obscured() {
                            has_suspicious = true;
                            ctx.result.add_tag("SUSPICIOUS_URL");
                        }

                        if url_has_zwsp && has_suspicious {
                            break;
                        }
                    }
                }

                // Skip non-URLs such as 'data:' and 'mailto:'
                if !url.element.url.contains("://") {
                    continue;
                }

                // Obtain parse url
                let url_parsed = if let Some(url_parsed) = &url.element.url_parsed {
                    url_parsed
                } else {
                    if !url_has_zwsp {
                        ctx.result.add_tag("UNPARSABLE_URL");
                    }
                    continue;
                };
                let host_sld = url_parsed.host.sld_or_default();

                // Skip local and trusted domains
                if trusted_domains.contains(host_sld) {
                    continue;
                }

                if let Some(ip) = url_parsed.host.ip {
                    // Check IP DNSBL
                    check_dnsbl(self, ctx, &IpResolver::new(ip), Element::Ip, url.location).await;
                } else if !checked_redirectors.contains(host_sld)
                    && let Some(is_redirector) =
                        lookup_url_redirector(self, host_sld, ctx.input.span_id).await
                {
                    checked_redirectors.insert(host_sld);
                    if is_redirector {
                        // Check for redirectors
                        ctx.result.add_tag("REDIRECTOR_URL");
                        redirector_slds.insert(host_sld.into());
                    }
                }
            }

            if !redirector_slds.is_empty() {
                let redirectors = urls
                    .extract_if(|url| {
                        url.element.url.contains("://")
                            && url.element.url_parsed.as_ref().is_some_and(|url_parsed| {
                                url_parsed.host.ip.is_none()
                                    && redirector_slds.contains(url_parsed.host.sld_or_default())
                            })
                    })
                    .collect::<Vec<_>>();

                for mut url in redirectors {
                    if !ctx.result.has_tag("URL_REDIRECTOR_NESTED") {
                        let mut redirect_count = 1;
                        let mut url_redirect = url.element.request_url();
                        let mut final_host = None;
                        let mut redirect_scheme = url.element.scheme();

                        while redirect_count <= 3 {
                            match redirect_scheme {
                                UrlScheme::Https => {}
                                UrlScheme::Http => {
                                    ctx.result.add_tag("URL_REDIRECTOR_INSECURE");
                                    break;
                                }
                                UrlScheme::Other => break,
                            }

                            if let Some(location) = self
                                .resolve_redirect(
                                    url_redirect.as_ref(),
                                    &mut redirect_fetches,
                                    ctx.input.span_id,
                                )
                                .await
                            {
                                let location = UrlParts::new(location.to_string());
                                if let Some(location_parsed) = &location.url_parsed {
                                    if is_url_redirector(
                                        self,
                                        location_parsed.host.sld_or_default(),
                                        ctx.input.span_id,
                                    )
                                    .await
                                    {
                                        url_redirect =
                                            Cow::Owned(location.request_url().into_owned());
                                        redirect_scheme = location.scheme();
                                        redirect_count += 1;
                                        continue;
                                    } else {
                                        if ctx
                                            .trust_answers
                                            .is_trusted(
                                                self,
                                                location_parsed.host.sld_or_default(),
                                                ctx.input.span_id,
                                            )
                                            .await
                                        {
                                            trusted_domains.insert(
                                                location_parsed.host.sld_or_default().into(),
                                            );
                                        }

                                        final_host =
                                            Some(Box::from(location_parsed.host.fqdn.as_str()));
                                        redirected_urls
                                            .insert(ElementLocation::new(location, url.location));
                                    }
                                }
                            }
                            break;
                        }

                        if redirect_count > 3 {
                            ctx.result.add_tag("URL_REDIRECTOR_NESTED");
                        }
                        url.element.final_host = final_host;
                    }
                    urls.insert(url);
                }
            }

            urls.extend(redirected_urls);

            let max_redirects = self.core.spam.url_redirect.max_urls;
            if max_redirects > 0 && redirect_fetches > max_redirects {
                ctx.result.add_tag("REDIRECT_LIMIT_EXCEEDED");
            }

            let mut unicode_hosts: AHashSet<&str> = AHashSet::new();
            let mut homograph_lookups = 0;
            let mut checked_slds: AHashSet<(&str, Location)> = AHashSet::new();
            let is_repeatable = self.core.spam.dnsbl.domain.is_repeatable;
            for (el, url_parsed) in urls.iter().filter_map(|el| {
                el.element
                    .url_parsed
                    .as_ref()
                    .map(|url_parsed| (el, url_parsed))
            }) {
                let host = &url_parsed.host;
                let is_explicit_link = el.element.is_explicit_link();

                if host.ip.is_none() {
                    if !host.fqdn.is_ascii() && unicode_hosts.insert(host.fqdn.as_str()) {
                        if homograph_lookups <= MAX_HOMOGRAPH_LOOKUPS
                            && let Ok(cured_host) =
                                decancer::cure(&host.fqdn, decancer::Options::default())
                            && *cured_host != *host.fqdn
                        {
                            homograph_lookups += 1;
                            if homograph_lookups > MAX_HOMOGRAPH_LOOKUPS {
                                ctx.result.add_tag("HOMOGRAPH_LIMIT_EXCEEDED");
                            } else if matches!(self.dns_exists_ip(&cured_host).await, Ok(true)) {
                                ctx.result.add_tag("HOMOGRAPH_URL");
                            }
                        }

                        if !ctx.result.has_tag("MIXED_CHARSET_URL") && host.fqdn.is_mixed_charset()
                        {
                            ctx.result.add_tag("MIXED_CHARSET_URL");
                        }
                    }

                    // Check Domain DNSBL
                    if is_explicit_link
                        && let Some(sld) = &host.sld
                        && !trusted_domains.contains(sld.as_str())
                        && (!is_repeatable || checked_slds.insert((sld.as_str(), el.location)))
                    {
                        check_dnsbl(
                            self,
                            ctx,
                            &StringResolver(sld),
                            Element::Domain,
                            el.location,
                        )
                        .await;
                    }
                } else {
                    // URL is an ip address
                    ctx.result.add_tag("SUSPICIOUS_URL");
                }

                // Check URL DNSBL
                if is_explicit_link {
                    check_dnsbl(self, ctx, &el.element, Element::Url, el.location).await;
                }
            }
        }

        // Update context
        ctx.output.urls = urls;
    }

    async fn resolve_redirect(
        &self,
        url: &str,
        fetches: &mut usize,
        span_id: u64,
    ) -> Option<Arc<str>> {
        let cache = &self.inner.cache.spam_lookup;
        let guard = match cache.get(url) {
            Some(SpamLookup::Redirect(location)) => return Some(location),
            Some(_) => return None,
            None if *fetches >= self.core.spam.url_redirect.max_urls => {
                *fetches += 1;
                return None;
            }
            None => match cache.get_value_or_guard_async(&Box::<str>::from(url)).await {
                Ok(SpamLookup::Redirect(location)) => return Some(location),
                Ok(_) => return None,
                Err(guard) => guard,
            },
        };

        *fetches += 1;
        let (entry, ttl) = match http_get_header(self, url, LOCATION).await {
            Ok(Some(location)) => (
                SpamLookup::Redirect(location.into()),
                self.core.spam.url_redirect.cache_ttl,
            ),
            Ok(None) => (SpamLookup::None, self.core.spam.url_redirect.cache_ttl),
            Err(err) => {
                trc::error!(err.span_id(span_id));
                (SpamLookup::None, self.inner.cache.negative_cache_ttl)
            }
        };
        let location = match &entry {
            SpamLookup::Redirect(location) => Some(location.clone()),
            _ => None,
        };
        guard.insert(entry, ttl);
        location
    }
}

pub fn collect_urls(
    ctx: &mut SpamFilterContext<'_>,
) -> AHashSet<ElementLocation<UrlParts<'static>>> {
    let mut urls: AHashSet<ElementLocation<UrlParts<'static>>> = AHashSet::new();
    let mut inferred_urls: AHashSet<ElementLocation<UrlParts<'static>>> = AHashSet::new();
    let mut recipient_domains = RepeatedLookup::new();
    for token in ctx.output.subject_tokens.addresses() {
        if let TokenType::Url(url) | TokenType::UrlNoScheme(url) = token {
            collect_url(
                &mut urls,
                &mut inferred_urls,
                url.as_ref(),
                Location::HeaderSubject,
            );
        }
    }
    for (part_id, part) in ctx.output.text_parts.iter().enumerate() {
        let is_body = ctx.input.is_body(part_id as u32);
        let text_location = if is_body {
            Location::BodyText
        } else {
            Location::Attachment
        };

        let (tokens, hidden_tokens) = match part {
            TextPart::Plain { tokens, .. } => (tokens, &[][..]),
            TextPart::Html {
                html_tokens,
                tokens,
                hidden_tokens,
                ..
            } => {
                for token in html_tokens {
                    if let HtmlToken::StartTag { attributes, .. } = token {
                        for (attr, value) in attributes {
                            match value {
                                Some(value) if [HREF, SRC].contains(attr) => {
                                    let value = value.trim();
                                    let url = to_lowercase_cow(value);
                                    if !urls.contains(url.as_ref()) {
                                        urls.insert(ElementLocation::new(
                                            UrlParts::with_lowercase(
                                                Cow::Owned(value.to_string()),
                                                url.into_owned(),
                                            ),
                                            if is_body {
                                                Location::BodyHtml
                                            } else {
                                                Location::Attachment
                                            },
                                        ));
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                (tokens, hidden_tokens.as_slice())
            }
            TextPart::None => continue,
        };

        for token in tokens.addresses().chain(hidden_tokens) {
            match token {
                TokenType::Url(url) | TokenType::UrlNoScheme(url) => {
                    if !ctx.input.is_train
                        && is_body
                        && !ctx.result.has_tag("RCPT_DOMAIN_IN_BODY")
                        && let Some(url_parsed) = &url.url_parsed
                        && recipient_domains.contains(
                            ctx.output
                                .all_recipients()
                                .map(|rcpt| rcpt.email.domain_part.sld_or_default()),
                            url_parsed.host.sld_or_default(),
                        )
                    {
                        ctx.result.add_tag("RCPT_DOMAIN_IN_BODY");
                    }

                    collect_url(&mut urls, &mut inferred_urls, url.as_ref(), text_location);
                }
                _ => {}
            }
        }

        if is_body && !ctx.input.is_train {
            let is_single = match part {
                TextPart::Plain { tokens, .. } => is_single_url(tokens),
                TextPart::Html {
                    html_tokens,
                    tokens,
                    ..
                } => is_single_html_url(html_tokens, tokens),
                TextPart::None => false,
            };

            if is_single {
                ctx.result.add_tag("URL_ONLY");
            }
        }
    }

    urls.extend(inferred_urls);

    urls
}

#[allow(unreachable_code)]
#[allow(unused_variables)]
async fn http_get_header(
    server: &Server,
    url: &str,
    header: hyper::header::HeaderName,
) -> trc::Result<Option<String>> {
    #[cfg(stalwart_tests)]
    {
        return if url.contains("redirect.") {
            Ok(url.split_once("/?").unwrap().1.to_string().into())
        } else {
            Ok(None)
        };
    }
    server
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
        })
        .map(|response| {
            response
                .headers()
                .get(header)
                .and_then(|h| h.to_str().ok())
                .map(|h| h.to_string())
        })
}

fn collect_url(
    urls: &mut AHashSet<ElementLocation<UrlParts<'static>>>,
    inferred_urls: &mut AHashSet<ElementLocation<UrlParts<'static>>>,
    url: &UrlParts<'_>,
    location: Location,
) {
    let urls = if url.is_explicit_link() {
        urls
    } else {
        inferred_urls
    };

    if !urls.contains(url.url.as_str()) {
        urls.insert(ElementLocation::new(url.to_owned(), location));
    }
}

fn is_single_url(tokens: &TextTokens<'_>) -> bool {
    let mut urls = tokens
        .addresses()
        .filter(|token| matches!(token, TokenType::Url(_) | TokenType::UrlNoScheme(_)));
    let mut words = tokens.iter().filter(|token| {
        matches!(
            token,
            TokenType::Alphabetic(_)
                | TokenType::Alphanumeric(_)
                | TokenType::Integer(_)
                | TokenType::Email(_)
                | TokenType::Float(_)
        )
    });

    urls.next().is_some() && urls.next().is_none() && words.nth(1).is_none()
}

fn is_single_html_url(html_tokens: &[HtmlToken<'_>], tokens: &TextTokens<'_>) -> bool {
    is_single_url(tokens)
        && html_tokens
            .iter()
            .filter(|token| {
                matches!(token, HtmlToken::StartTag { name, attributes, .. }
                    if *name == A && attributes.iter().any(|(k, _)| *k == HREF))
            })
            .count()
            == 1
}

impl PartialEq for UrlParts<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.url == other.url
    }
}

impl Eq for UrlParts<'_> {}

impl Hash for UrlParts<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.url.hash(state);
    }
}

impl<'x> UrlParts<'x> {
    pub fn new(url: impl Into<Cow<'x, str>>) -> Self {
        let url_original = url.into();
        let url = url_original.trim().to_lowercase();
        Self::with_lowercase(url_original, url)
    }

    fn with_lowercase(url_original: Cow<'x, str>, url: String) -> Self {
        Self {
            url_parsed: Self::parse(&url),
            url,
            url_original,
            final_host: None,
            has_scheme: true,
        }
    }

    pub fn no_scheme(url: impl Into<Cow<'x, str>>) -> Self {
        let url_original = url.into();
        let trimmed = url_original.trim();
        let mut url = String::with_capacity(HTTPS_SCHEME.len() + trimmed.len());
        url.push_str(HTTPS_SCHEME);
        if trimmed.is_ascii() {
            url.push_str(trimmed);
            url.make_ascii_lowercase();
        } else {
            url.push_str(&trimmed.to_lowercase());
        }

        Self {
            url_parsed: Self::parse(&url),
            url,
            url_original,
            final_host: None,
            has_scheme: false,
        }
    }

    pub fn is_explicit_link(&self) -> bool {
        self.has_scheme
            || self.url_original.contains(['/', '?'])
            || self
                .url_parsed
                .as_ref()
                .is_some_and(|url| url.host.fqdn.starts_with("www."))
    }

    fn scheme(&self) -> UrlScheme {
        match self.url_parsed.as_ref().and_then(|url| url.parts.scheme()) {
            Some(scheme) if *scheme == Scheme::HTTPS => UrlScheme::Https,
            Some(scheme) if *scheme == Scheme::HTTP => UrlScheme::Http,
            _ => UrlScheme::Other,
        }
    }

    pub fn request_url(&self) -> Cow<'_, str> {
        let url = self.url_original.trim();
        if self.has_scheme {
            Cow::Borrowed(url)
        } else {
            Cow::Owned([HTTPS_SCHEME, url].concat())
        }
    }

    fn parse(url: &str) -> Option<UrlParsed> {
        match url.as_bytes().first() {
            None | Some(b'/') => return None,
            _ => {}
        }

        url.parse::<Uri>().ok().and_then(|parts| {
            parts
                .host()
                .map(Hostname::new)
                .map(|host| UrlParsed { host, parts })
        })
    }

    pub fn to_owned(&self) -> UrlParts<'static> {
        UrlParts {
            url: self.url.clone(),
            url_original: Cow::Owned(self.url_original.clone().into_owned()),
            url_parsed: self.url_parsed.clone(),
            final_host: self.final_host.clone(),
            has_scheme: self.has_scheme,
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/spam-filter/src/analysis/url/tests.rs"]
mod tests;
