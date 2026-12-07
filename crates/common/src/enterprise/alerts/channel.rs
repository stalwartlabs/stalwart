/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use super::super::{AlertContent, AlertMethod};
use ahash::AHashMap;
use encodify::base64::STANDARD;
use registry::{
    schema::{
        enums::{AlertSeverity, AlertWebhookFormat, HttpSmsEncoding, PagerDutyRegion},
        prelude::{Duration as RegistryDuration, ObjectType},
        structs::{AlertChannel, HttpAuth, MessagingGateway, Rate, SecretKey, TwilioWhatsApp},
    },
    types::{id::ObjectId, map::Map},
};
use reqwest::{Client, header::HeaderValue};
use std::{fmt, sync::Arc, time::Duration};
use store::registry::bootstrap::Bootstrap;
use types::id::Id;
use utils::map::vec_map::VecMap;

pub const ALERT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_GATEWAY_RECIPIENTS: usize = u32::BITS as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatewayChannelKind {
    Sms,
    WhatsApp,
    Telegram,
    Matrix,
    Slack,
}

#[derive(Clone, Debug)]
pub struct GatewayChannel {
    pub gateway: Arc<Gateway>,
    pub kind: GatewayChannelKind,
    pub recipients: Box<[Box<str>]>,
    pub message: AlertContent,
}

pub struct Gateway {
    pub id: u64,
    pub rate: Option<Rate>,
    pub client: Client,
    pub kind: GatewayKind,
}

pub enum GatewayKind {
    Twilio(TwilioGateway),
    Http(HttpSmsGateway),
    Telegram {
        send_url: Box<str>,
    },
    Matrix {
        homeserver: Box<str>,
        auth: HeaderValue,
    },
    WhatsApp(WhatsAppGateway),
    Slack {
        post_url: Box<str>,
        auth: HeaderValue,
    },
}

pub struct TwilioGateway {
    pub url: Box<str>,
    pub auth: HeaderValue,
    pub sms_sender: Option<TwilioSender>,
    pub whatsapp: Option<TwilioWhatsAppSender>,
}

pub enum TwilioSender {
    Number(Box<str>),
    Service(Box<str>),
}

pub struct TwilioWhatsAppSender {
    pub from: Box<str>,
    pub content_sid: Box<str>,
}

pub struct HttpSmsGateway {
    pub url: Box<str>,
    pub timeout: Duration,
    pub encoding: HttpSmsEncoding,
    pub template: Box<[BodySegment]>,
    pub sender: Box<str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodySegment {
    Text(Box<str>),
    To,
    Sender,
    Message,
}

pub struct WhatsAppGateway {
    pub url: Box<str>,
    pub auth: HeaderValue,
    pub template_name: Box<str>,
    pub template_language: Box<str>,
}

#[derive(Clone)]
pub struct HttpChannel {
    pub url: Box<str>,
    pub client: Client,
    pub timeout: Duration,
}

#[derive(Clone)]
pub struct WebhookChannel {
    pub http: HttpChannel,
    pub format: AlertWebhookFormat,
    pub signature_key: Box<[u8]>,
    pub title: Option<AlertContent>,
    pub message: AlertContent,
}

#[derive(Clone)]
pub struct NtfyChannel {
    pub http: HttpChannel,
    pub topic: Box<str>,
    pub severity: AlertSeverity,
    pub title: Option<AlertContent>,
    pub message: AlertContent,
}

#[derive(Clone)]
pub struct GotifyChannel {
    pub http: HttpChannel,
    pub app_token: HeaderValue,
    pub severity: AlertSeverity,
    pub title: Option<AlertContent>,
    pub message: AlertContent,
}

#[derive(Clone)]
pub struct PagerDutyChannel {
    pub client: Client,
    pub region: PagerDutyRegion,
    pub routing_key: Box<str>,
    pub severity: AlertSeverity,
    pub message: AlertContent,
}

#[derive(Default)]
pub struct AlertChannelBuilder {
    gateways: AHashMap<Id, Option<Arc<Gateway>>>,
    client: Option<Client>,
}

impl AlertChannelBuilder {
    pub async fn build(
        &mut self,
        bp: &mut Bootstrap,
        id: ObjectId,
        channel: AlertChannel,
    ) -> Option<AlertMethod> {
        let result = match channel {
            AlertChannel::Disabled => return None,
            AlertChannel::Sms(c) => {
                self.gateway(bp, c.gateway_id, GatewayChannelKind::Sms, c.to, &c.message)
                    .await
            }
            AlertChannel::WhatsApp(c) => {
                self.gateway(
                    bp,
                    c.gateway_id,
                    GatewayChannelKind::WhatsApp,
                    c.to,
                    &c.message,
                )
                .await
            }
            AlertChannel::Telegram(c) => {
                self.gateway(
                    bp,
                    c.gateway_id,
                    GatewayChannelKind::Telegram,
                    c.chat_ids,
                    &c.message,
                )
                .await
            }
            AlertChannel::Matrix(c) => {
                self.gateway(
                    bp,
                    c.gateway_id,
                    GatewayChannelKind::Matrix,
                    c.room_ids,
                    &c.message,
                )
                .await
            }
            AlertChannel::Slack(c) => {
                self.gateway(
                    bp,
                    c.gateway_id,
                    GatewayChannelKind::Slack,
                    c.channel_ids,
                    &c.message,
                )
                .await
            }
            other => self.direct(other).await,
        };

        result
            .map_err(|err| bp.build_error(id, format!("Unable to build alert channel: {err}")))
            .ok()
    }

    async fn direct(&mut self, channel: AlertChannel) -> Result<AlertMethod, String> {
        Ok(match channel {
            AlertChannel::Email(email) => AlertMethod::Email {
                from_name: email.from_name,
                from_addr: email.from_address,
                to: email.to.into_inner(),
                subject: AlertContent::new(&email.subject),
                body: AlertContent::new(&email.body),
            },
            AlertChannel::Webhook(hook) => AlertMethod::Webhook(Box::new(WebhookChannel {
                http: HttpChannel::new(
                    hook.url,
                    &hook.http_auth,
                    hook.http_headers,
                    hook.timeout,
                    hook.allow_invalid_certs,
                )
                .await?,
                format: hook.format,
                signature_key: hook
                    .signature_key
                    .secret()
                    .await?
                    .map(|key| Box::from(key.as_bytes()))
                    .unwrap_or_default(),
                title: hook.title.as_deref().map(AlertContent::new),
                message: AlertContent::new(&hook.message),
            })),
            AlertChannel::Ntfy(ntfy) => AlertMethod::Ntfy(Box::new(NtfyChannel {
                http: HttpChannel::new(
                    ntfy.url,
                    &ntfy.http_auth,
                    ntfy.http_headers,
                    ntfy.timeout,
                    ntfy.allow_invalid_certs,
                )
                .await?,
                topic: ntfy.topic.into_boxed_str(),
                severity: ntfy.severity,
                title: ntfy.title.as_deref().map(AlertContent::new),
                message: AlertContent::new(&ntfy.message),
            })),
            AlertChannel::Gotify(gotify) => AlertMethod::Gotify(Box::new(GotifyChannel {
                http: HttpChannel::new(
                    format!("{}/message", gotify.url.trim_end_matches('/')),
                    &gotify.http_auth,
                    gotify.http_headers,
                    gotify.timeout,
                    gotify.allow_invalid_certs,
                )
                .await?,
                app_token: sensitive_header(&gotify.app_token.secret().await?)?,
                severity: gotify.severity,
                title: gotify.title.as_deref().map(AlertContent::new),
                message: AlertContent::new(&gotify.message),
            })),
            AlertChannel::PagerDuty(pd) => AlertMethod::PagerDuty(Box::new(PagerDutyChannel {
                client: self.shared_client(),
                region: pd.region,
                routing_key: pd.routing_key.secret().await?.into(),
                severity: pd.severity,
                message: AlertContent::new(&pd.message),
            })),
            AlertChannel::Disabled
            | AlertChannel::Sms(_)
            | AlertChannel::WhatsApp(_)
            | AlertChannel::Telegram(_)
            | AlertChannel::Matrix(_)
            | AlertChannel::Slack(_) => return Err("unsupported alert channel".into()),
        })
    }

    async fn gateway(
        &mut self,
        bp: &mut Bootstrap,
        gateway_id: Id,
        kind: GatewayChannelKind,
        recipients: Map<String>,
        message: &str,
    ) -> Result<AlertMethod, String> {
        let gateway = match self.gateways.get(&gateway_id) {
            Some(gateway) => gateway.clone(),
            None => {
                let gateway = match bp.get_infallible::<MessagingGateway>(gateway_id).await {
                    Some(gateway) => {
                        let gateway_oid = ObjectId::new(ObjectType::MessagingGateway, gateway_id);
                        match Gateway::build(gateway_id.id(), gateway, self.shared_client()).await {
                            Ok(Some(gateway)) => Some(Arc::new(gateway)),
                            Ok(None) => None,
                            Err(err) => {
                                bp.build_error(
                                    gateway_oid,
                                    format!("Unable to build messaging gateway: {err}"),
                                );
                                None
                            }
                        }
                    }
                    None => None,
                };
                self.gateways.insert(gateway_id, gateway.clone());
                gateway
            }
        };

        let Some(gateway) = gateway else {
            return Err("its messaging gateway is missing or disabled".into());
        };
        if !gateway.supports(kind) {
            return Err("its messaging gateway cannot send this kind of message".into());
        }

        Ok(AlertMethod::Gateway(Box::new(GatewayChannel {
            gateway,
            kind,
            recipients: recipients
                .into_inner()
                .into_iter()
                .take(MAX_GATEWAY_RECIPIENTS)
                .map(|recipient| {
                    if kind == GatewayChannelKind::WhatsApp
                        && let Some(number) = recipient.strip_prefix("whatsapp:")
                    {
                        number.into()
                    } else {
                        recipient.into_boxed_str()
                    }
                })
                .collect(),
            message: AlertContent::new(message),
        })))
    }

    fn shared_client(&mut self) -> Client {
        self.client
            .get_or_insert_with(|| {
                utils::http::http_client_builder(false)
                    .timeout(ALERT_HTTP_TIMEOUT)
                    .build()
                    .unwrap_or_default()
            })
            .clone()
    }
}

impl Gateway {
    async fn build(
        id: u64,
        gateway: MessagingGateway,
        shared_client: Client,
    ) -> Result<Option<Self>, String> {
        let enable = match &gateway {
            MessagingGateway::Twilio(g) => g.enable,
            MessagingGateway::Http(g) => g.enable,
            MessagingGateway::Telegram(g) => g.enable,
            MessagingGateway::Matrix(g) => g.enable,
            MessagingGateway::WhatsApp(g) => g.enable,
            MessagingGateway::Slack(g) => g.enable,
        };
        if !enable {
            return Ok(None);
        }
        let (rate, client, kind) = match gateway {
            MessagingGateway::Twilio(twilio) => {
                let credentials = format!(
                    "{}:{}",
                    twilio.account_sid,
                    twilio.auth_token.secret().await?
                );
                (
                    twilio.rate_limit,
                    shared_client,
                    GatewayKind::Twilio(TwilioGateway {
                        url: format!(
                            "{TWILIO_API_URL}/2010-04-01/Accounts/{}/Messages.json",
                            twilio.account_sid
                        )
                        .into_boxed_str(),
                        auth: sensitive_header(&format!(
                            "Basic {}",
                            STANDARD.encode(credentials.as_bytes())
                        ))?,
                        sms_sender: twilio.sender.map(TwilioSender::new),
                        whatsapp: match twilio.whats_app {
                            TwilioWhatsApp::Enabled(wa) => Some(TwilioWhatsAppSender {
                                from: format!(
                                    "whatsapp:{}",
                                    wa.sender.strip_prefix("whatsapp:").unwrap_or(&wa.sender)
                                )
                                .into_boxed_str(),
                                content_sid: wa.content_sid.into_boxed_str(),
                            }),
                            TwilioWhatsApp::Disabled => None,
                        },
                    }),
                )
            }
            MessagingGateway::Http(http) => {
                let content_type = match http.encoding {
                    HttpSmsEncoding::Form => "application/x-www-form-urlencoded",
                    HttpSmsEncoding::Json => "application/json",
                };
                (
                    http.rate_limit,
                    http.http_auth
                        .build_http_client(
                            http.http_headers,
                            Some(content_type),
                            http.timeout,
                            http.allow_invalid_certs,
                        )
                        .await?,
                    GatewayKind::Http(HttpSmsGateway {
                        url: http.url.into_boxed_str(),
                        timeout: http.timeout.into_inner(),
                        encoding: http.encoding,
                        template: BodySegment::parse(&http.body_template),
                        sender: http.sender.unwrap_or_default().into_boxed_str(),
                    }),
                )
            }
            MessagingGateway::Telegram(tg) => (
                tg.rate_limit,
                shared_client,
                GatewayKind::Telegram {
                    send_url: format!(
                        "{}/bot{}/sendMessage",
                        tg.api_url.trim_end_matches('/'),
                        tg.bot_token.secret().await?
                    )
                    .into_boxed_str(),
                },
            ),
            MessagingGateway::Matrix(mx) => (
                mx.rate_limit,
                shared_client,
                GatewayKind::Matrix {
                    homeserver: mx
                        .homeserver_url
                        .trim_end_matches('/')
                        .to_string()
                        .into_boxed_str(),
                    auth: bearer_header(&mx.access_token).await?,
                },
            ),
            MessagingGateway::WhatsApp(wa) => (
                wa.rate_limit,
                shared_client,
                GatewayKind::WhatsApp(WhatsAppGateway {
                    url: format!(
                        "{}/{GRAPH_API_VERSION}/{}/messages",
                        wa.api_url.trim_end_matches('/'),
                        wa.phone_number_id
                    )
                    .into_boxed_str(),
                    auth: bearer_header(&wa.access_token).await?,
                    template_name: wa.template_name.into_boxed_str(),
                    template_language: wa.template_language.into_boxed_str(),
                }),
            ),
            MessagingGateway::Slack(slack) => (
                slack.rate_limit,
                shared_client,
                GatewayKind::Slack {
                    post_url: format!("{}/chat.postMessage", slack.api_url.trim_end_matches('/'))
                        .into_boxed_str(),
                    auth: bearer_header(&slack.bot_token).await?,
                },
            ),
        };

        Ok(Some(Gateway {
            id,
            rate,
            client,
            kind,
        }))
    }

    pub fn supports(&self, kind: GatewayChannelKind) -> bool {
        match (&self.kind, kind) {
            (GatewayKind::Twilio(twilio), GatewayChannelKind::Sms) => twilio.sms_sender.is_some(),
            (GatewayKind::Twilio(twilio), GatewayChannelKind::WhatsApp) => {
                twilio.whatsapp.is_some()
            }
            (GatewayKind::Http(_), GatewayChannelKind::Sms)
            | (GatewayKind::WhatsApp(_), GatewayChannelKind::WhatsApp)
            | (GatewayKind::Telegram { .. }, GatewayChannelKind::Telegram)
            | (GatewayKind::Matrix { .. }, GatewayChannelKind::Matrix)
            | (GatewayKind::Slack { .. }, GatewayChannelKind::Slack) => true,
            _ => false,
        }
    }
}

impl GatewayChannelKind {
    pub const ALL: [GatewayChannelKind; 5] = [
        GatewayChannelKind::Sms,
        GatewayChannelKind::WhatsApp,
        GatewayChannelKind::Telegram,
        GatewayChannelKind::Matrix,
        GatewayChannelKind::Slack,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            GatewayChannelKind::Sms => "sms",
            GatewayChannelKind::WhatsApp => "whatsApp",
            GatewayChannelKind::Telegram => "telegram",
            GatewayChannelKind::Matrix => "matrix",
            GatewayChannelKind::Slack => "slack",
        }
    }

    pub fn supported_by(self, gateway: &MessagingGateway) -> bool {
        match (gateway, self) {
            (MessagingGateway::Twilio(twilio), GatewayChannelKind::Sms) => twilio.sender.is_some(),
            (MessagingGateway::Twilio(twilio), GatewayChannelKind::WhatsApp) => {
                matches!(twilio.whats_app, TwilioWhatsApp::Enabled(_))
            }
            (MessagingGateway::Http(_), GatewayChannelKind::Sms)
            | (MessagingGateway::WhatsApp(_), GatewayChannelKind::WhatsApp)
            | (MessagingGateway::Telegram(_), GatewayChannelKind::Telegram)
            | (MessagingGateway::Matrix(_), GatewayChannelKind::Matrix)
            | (MessagingGateway::Slack(_), GatewayChannelKind::Slack) => true,
            _ => false,
        }
    }

    pub fn of(channel: &AlertChannel) -> Option<(Self, Id)> {
        match channel {
            AlertChannel::Sms(sms) => Some((GatewayChannelKind::Sms, sms.gateway_id)),
            AlertChannel::WhatsApp(wa) => Some((GatewayChannelKind::WhatsApp, wa.gateway_id)),
            AlertChannel::Telegram(tg) => Some((GatewayChannelKind::Telegram, tg.gateway_id)),
            AlertChannel::Matrix(mx) => Some((GatewayChannelKind::Matrix, mx.gateway_id)),
            AlertChannel::Slack(slack) => Some((GatewayChannelKind::Slack, slack.gateway_id)),
            AlertChannel::Disabled
            | AlertChannel::Email(_)
            | AlertChannel::Webhook(_)
            | AlertChannel::Ntfy(_)
            | AlertChannel::Gotify(_)
            | AlertChannel::PagerDuty(_) => None,
        }
    }
}

impl TwilioSender {
    fn new(sender: String) -> Self {
        if sender.starts_with("MG") {
            TwilioSender::Service(sender.into_boxed_str())
        } else {
            TwilioSender::Number(sender.into_boxed_str())
        }
    }
}

impl BodySegment {
    pub fn parse(template: &str) -> Box<[BodySegment]> {
        let mut segments = Vec::new();
        let mut text = String::new();
        let mut rest = template;

        while let Some((before, after)) = rest.split_once('{') {
            text.push_str(before);
            let placeholder = after.split_once('}').and_then(|(name, tail)| {
                hashify::map!(
                    name.as_bytes(),
                    BodySegment,
                    "to" => BodySegment::To,
                    "sender" => BodySegment::Sender,
                    "message" => BodySegment::Message,
                )
                .map(|segment| (segment.clone(), tail))
            });
            match placeholder {
                Some((segment, tail)) => {
                    if !text.is_empty() {
                        segments.push(BodySegment::Text(std::mem::take(&mut text).into()));
                    }
                    segments.push(segment);
                    rest = tail;
                }
                None => {
                    text.push('{');
                    rest = after;
                }
            }
        }
        text.push_str(rest);
        if !text.is_empty() {
            segments.push(BodySegment::Text(text.into()));
        }

        segments.into_boxed_slice()
    }
}

impl HttpChannel {
    async fn new(
        url: String,
        http_auth: &HttpAuth,
        http_headers: VecMap<String, String>,
        timeout: RegistryDuration,
        allow_invalid_certs: bool,
    ) -> Result<Self, String> {
        Ok(HttpChannel {
            url: url.into_boxed_str(),
            client: http_auth
                .build_http_client(
                    http_headers,
                    Some("application/json"),
                    timeout,
                    allow_invalid_certs,
                )
                .await?,
            timeout: timeout.into_inner(),
        })
    }
}

async fn bearer_header(secret: &SecretKey) -> Result<HeaderValue, String> {
    sensitive_header(&format!("Bearer {}", secret.secret().await?))
}

fn sensitive_header(value: &str) -> Result<HeaderValue, String> {
    let mut header =
        HeaderValue::from_str(value).map_err(|_| "Secret contains invalid characters")?;
    header.set_sensitive(true);
    Ok(header)
}

impl fmt::Debug for Gateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gateway").field("id", &self.id).finish()
    }
}

macro_rules! redacted_debug {
    ($($name:ident),*) => {
        $(impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(stringify!($name))
            }
        })*
    };
}

redacted_debug!(WebhookChannel, NtfyChannel, GotifyChannel, PagerDutyChannel);

#[cfg(not(stalwart_tests))]
pub const TWILIO_API_URL: &str = "https://api.twilio.com";
#[cfg(stalwart_tests)]
pub const TWILIO_API_URL: &str = "http://127.0.0.1:8822/twilio";

#[cfg(not(stalwart_tests))]
pub const PAGERDUTY_US_URL: &str = "https://events.pagerduty.com/v2/enqueue";
#[cfg(stalwart_tests)]
pub const PAGERDUTY_US_URL: &str = "http://127.0.0.1:8822/pagerduty/us";

#[cfg(not(stalwart_tests))]
pub const PAGERDUTY_EU_URL: &str = "https://events.eu.pagerduty.com/v2/enqueue";
#[cfg(stalwart_tests)]
pub const PAGERDUTY_EU_URL: &str = "http://127.0.0.1:8822/pagerduty/eu";

pub const GRAPH_API_VERSION: &str = "v26.0";
