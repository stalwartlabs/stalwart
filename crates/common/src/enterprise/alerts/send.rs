/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use super::Delivery;
use super::channel::{
    BodySegment, Gateway, GatewayChannel, GatewayChannelKind, GatewayKind, GotifyChannel,
    HttpChannel, HttpSmsGateway, NtfyChannel, PAGERDUTY_EU_URL, PAGERDUTY_US_URL, PagerDutyChannel,
    TwilioSender, WebhookChannel,
};
use crate::{KV_RATE_LIMIT_GATEWAY, Server, telemetry::webhooks::sign_body};
use compact_str::{CompactString, format_compact};
use mail_parser::DateTime;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use registry::schema::enums::{
    AlertSeverity, AlertWebhookFormat, HttpSmsEncoding, PagerDutyRegion,
};
use reqwest::{
    RequestBuilder, Response,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue},
};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    hash::{DefaultHasher, Hash, Hasher},
};
use store::write::now;
use tokio::time::Instant;
use trc::TelemetryEvent;

const MAX_ERROR_BODY: usize = 256;
const MAX_RESPONSE_BODY: usize = 64 * 1024;
const TELEGRAM_MAX_UNITS: usize = 4096;
const SLACK_MAX_CHARS: usize = 4000;
const WHATSAPP_MAX_CHARS: usize = 1024;
const PAGERDUTY_MAX_CHARS: usize = 1024;
const DISCORD_TITLE_MAX_CHARS: usize = 256;
const DISCORD_DESCRIPTION_MAX_CHARS: usize = 4096;
const FORM_CONTENT_TYPE: HeaderValue =
    HeaderValue::from_static("application/x-www-form-urlencoded");

pub type SendResult = Result<(), SendError>;

#[derive(Debug)]
pub struct SendError {
    pub message: CompactString,
    pub permanent: bool,
}

impl From<CompactString> for SendError {
    fn from(message: CompactString) -> Self {
        SendError {
            message,
            permanent: false,
        }
    }
}

impl SendError {
    fn permanent(message: CompactString) -> Self {
        SendError {
            message,
            permanent: true,
        }
    }
}

#[derive(Clone, Copy)]
pub enum PagerDutyAction {
    Trigger,
    Resolve,
}

pub struct AlertSource<'x> {
    pub server: &'x Server,
    pub alert_id: u64,
}

impl AlertSource<'_> {
    fn node_id(&self) -> u64 {
        self.server.core.network.node_id
    }
}

impl GatewayChannel {
    pub async fn send(
        &self,
        source: &AlertSource<'_>,
        deadline: Instant,
        delivery: &mut Delivery,
    ) -> bool {
        let recipients = self.fingerprint();
        if delivery.recipients != recipients {
            delivery.delivered = 0;
            delivery.recipients = recipients;
        }
        let mut message = self.message.build();
        match self.kind {
            GatewayChannelKind::Telegram => truncate_utf16(&mut message, TELEGRAM_MAX_UNITS),
            GatewayChannelKind::Slack => {
                truncate_chars(&mut message, SLACK_MAX_CHARS);
                if let Cow::Owned(escaped) = escape_slack(&message) {
                    message = escaped;
                }
            }
            GatewayChannelKind::WhatsApp => {
                message = flatten_template_param(&message);
                truncate_chars(&mut message, WHATSAPP_MAX_CHARS);
            }
            GatewayChannelKind::Sms | GatewayChannelKind::Matrix => {}
        }

        let mut complete = true;
        for (idx, recipient) in self.recipients.iter().enumerate() {
            let bit = 1u32 << idx;
            if delivery.delivered & bit != 0 {
                continue;
            }
            let sent = match until(deadline, self.gateway.allow(source.server)).await {
                Ok(()) => {
                    until(
                        deadline,
                        self.send_one(source, delivery, idx, recipient, &message),
                    )
                    .await
                }
                Err(err) => {
                    complete = false;
                    self.report_error(source, recipient, err);
                    break;
                }
            };
            match sent {
                Ok(()) => {
                    delivery.delivered |= bit;
                    trc::event!(
                        Telemetry(TelemetryEvent::AlertMessage),
                        Id = source.alert_id,
                        Type = self.kind.as_str(),
                        DocumentId = self.gateway.id,
                        To = CompactString::from(recipient.as_ref()),
                    );
                }
                Err(err) => {
                    if err.permanent {
                        delivery.delivered |= bit;
                    } else {
                        complete = false;
                    }
                    self.report_error(source, recipient, err);
                }
            }
        }
        complete
    }

    fn fingerprint(&self) -> u32 {
        let mut hasher = DefaultHasher::new();
        self.recipients.hash(&mut hasher);
        hasher.finish() as u32
    }

    fn report_error(&self, source: &AlertSource<'_>, recipient: &str, err: SendError) {
        trc::event!(
            Telemetry(TelemetryEvent::AlertError),
            Id = source.alert_id,
            Type = self.kind.as_str(),
            DocumentId = self.gateway.id,
            To = CompactString::from(recipient),
            Details = err.message
        );
    }

    async fn send_one(
        &self,
        source: &AlertSource<'_>,
        delivery: &Delivery,
        idx: usize,
        recipient: &str,
        message: &str,
    ) -> SendResult {
        let gateway = &self.gateway;
        let client = &gateway.client;
        match (&gateway.kind, self.kind) {
            (GatewayKind::Twilio(twilio), GatewayChannelKind::Sms) => {
                let sender = twilio.sms_sender.as_ref().ok_or_else(|| {
                    SendError::permanent(CompactString::const_new("Twilio SMS sender not set"))
                })?;
                let body = {
                    let mut form = form_urlencoded::Serializer::new(String::new());
                    form.append_pair("To", recipient);
                    match sender {
                        TwilioSender::Number(number) => form.append_pair("From", number),
                        TwilioSender::Service(sid) => form.append_pair("MessagingServiceSid", sid),
                    };
                    form.append_pair("Body", message);
                    form.finish()
                };
                post(
                    client
                        .post(twilio.url.as_ref())
                        .header(AUTHORIZATION, twilio.auth.clone())
                        .header(CONTENT_TYPE, FORM_CONTENT_TYPE)
                        .body(body),
                )
                .await
                .map(drop)
            }
            (GatewayKind::Twilio(twilio), GatewayChannelKind::WhatsApp) => {
                let whatsapp = twilio.whatsapp.as_ref().ok_or_else(|| {
                    SendError::permanent(CompactString::const_new("Twilio WhatsApp not enabled"))
                })?;
                let variables = serde_json::to_string(&TwilioVariables { param: message })
                    .map_err(|err| {
                        SendError::permanent(format_compact!(
                            "Failed to serialize variables: {err}"
                        ))
                    })?;
                let mut to = String::with_capacity(recipient.len() + 9);
                to.push_str("whatsapp:");
                to.push_str(recipient);
                let body = form_urlencoded::Serializer::new(String::new())
                    .append_pair("To", &to)
                    .append_pair("From", &whatsapp.from)
                    .append_pair("ContentSid", &whatsapp.content_sid)
                    .append_pair("ContentVariables", &variables)
                    .finish();
                post(
                    client
                        .post(twilio.url.as_ref())
                        .header(AUTHORIZATION, twilio.auth.clone())
                        .header(CONTENT_TYPE, FORM_CONTENT_TYPE)
                        .body(body),
                )
                .await
                .map(drop)
            }
            (GatewayKind::Http(http), GatewayChannelKind::Sms) => post(
                client
                    .post(http.url.as_ref())
                    .timeout(http.timeout)
                    .body(http.render(recipient, message)),
            )
            .await
            .map(drop),
            (GatewayKind::Telegram { send_url }, GatewayChannelKind::Telegram) => {
                post(client.post(send_url.as_ref()).json(&TelegramMessage {
                    chat_id: recipient,
                    text: message,
                }))
                .await
                .map(drop)
            }
            (GatewayKind::Matrix { homeserver, auth }, GatewayChannelKind::Matrix) => {
                let room_id = if recipient.starts_with('#') {
                    let url = format!(
                        "{homeserver}/_matrix/client/v3/directory/room/{}",
                        utf8_percent_encode(recipient, NON_ALPHANUMERIC)
                    );
                    let response =
                        post(client.get(url).header(AUTHORIZATION, auth.clone())).await?;
                    let body = read_capped(response, MAX_RESPONSE_BODY).await;
                    serde_json::from_slice::<MatrixAlias>(&body)
                        .map_err(|_| {
                            SendError::from(CompactString::const_new(
                                "Invalid Matrix alias response",
                            ))
                        })?
                        .room_id
                } else {
                    recipient.to_string()
                };
                let url = format!(
                    "{homeserver}/_matrix/client/v3/rooms/{}/send/m.room.message/{}-{}-{}-{:x}-{idx}",
                    utf8_percent_encode(&room_id, NON_ALPHANUMERIC),
                    source.alert_id,
                    source.node_id(),
                    delivery.episode,
                    delivery.recipients,
                );
                post(
                    client
                        .put(url)
                        .header(AUTHORIZATION, auth.clone())
                        .json(&MatrixMessage {
                            msgtype: "m.text",
                            body: message,
                        }),
                )
                .await
                .map(drop)
            }
            (GatewayKind::WhatsApp(wa), GatewayChannelKind::WhatsApp) => post_with(
                client
                    .post(wa.url.as_ref())
                    .header(AUTHORIZATION, wa.auth.clone())
                    .json(&WhatsAppMessage {
                        messaging_product: "whatsapp",
                        recipient_type: "individual",
                        to: recipient,
                        r#type: "template",
                        template: WhatsAppTemplate {
                            name: &wa.template_name,
                            language: WhatsAppLanguage {
                                code: &wa.template_language,
                            },
                            components: [WhatsAppComponent {
                                r#type: "body",
                                parameters: [WhatsAppParameter {
                                    r#type: "text",
                                    text: message,
                                }],
                            }],
                        },
                    }),
                MAX_RESPONSE_BODY,
                is_permanent_graph_error,
            )
            .await
            .map(drop),
            (GatewayKind::Slack { post_url, auth }, GatewayChannelKind::Slack) => {
                let response = post(
                    client
                        .post(post_url.as_ref())
                        .header(AUTHORIZATION, auth.clone())
                        .json(&SlackMessage {
                            channel: recipient,
                            text: message,
                        }),
                )
                .await?;
                let body = read_capped(response, MAX_RESPONSE_BODY).await;
                match serde_json::from_slice::<SlackResponse>(&body) {
                    Ok(SlackResponse { ok: true, .. }) => Ok(()),
                    Ok(SlackResponse { error, .. }) => {
                        let error = error.as_deref().unwrap_or("unknown error");
                        let message = format_compact!("Slack rejected the message: {error}");
                        Err(SendError {
                            message,
                            permanent: !is_transient_slack_error(error),
                        })
                    }
                    Err(_) => Err(CompactString::const_new("Invalid Slack response").into()),
                }
            }
            _ => Err(SendError::permanent(CompactString::const_new(
                "Messaging gateway does not support this channel",
            ))),
        }
    }
}

impl Gateway {
    async fn allow(&self, server: &Server) -> SendResult {
        let Some(rate) = &self.rate else {
            return Ok(());
        };
        match server
            .core
            .storage
            .memory
            .is_rate_allowed(KV_RATE_LIMIT_GATEWAY, &self.id.to_be_bytes(), rate)
            .await
        {
            Ok(None) => Ok(()),
            Ok(Some(_)) => {
                Err(CompactString::const_new("Messaging gateway rate limit reached").into())
            }
            Err(err) => {
                trc::error!(err.details("Failed to check messaging gateway rate limit"));
                Ok(())
            }
        }
    }
}

impl HttpSmsGateway {
    pub fn render(&self, to: &str, message: &str) -> String {
        let mut body = String::with_capacity(
            self.template
                .iter()
                .map(|segment| match segment {
                    BodySegment::Text(text) => text.len(),
                    BodySegment::To => to.len(),
                    BodySegment::Sender => self.sender.len(),
                    BodySegment::Message => message.len(),
                })
                .sum::<usize>()
                + 16,
        );
        for segment in &self.template {
            let value = match segment {
                BodySegment::Text(text) => {
                    body.push_str(text);
                    continue;
                }
                BodySegment::To => to,
                BodySegment::Sender => &self.sender,
                BodySegment::Message => message,
            };
            match self.encoding {
                HttpSmsEncoding::Form => {
                    body.extend(form_urlencoded::byte_serialize(value.as_bytes()))
                }
                HttpSmsEncoding::Json => escape_json_into(&mut body, value),
            }
        }
        body
    }
}

impl WebhookChannel {
    pub async fn send(&self, source: &AlertSource<'_>) -> SendResult {
        let title = self.title.as_ref().map(|title| title.build());
        let message = self.message.build();
        let body = match self.format {
            AlertWebhookFormat::Slack => serde_json::to_vec(&TextMessage {
                text: &bold_title(
                    title.as_deref().map(escape_slack).as_deref(),
                    &escape_slack(&message),
                ),
            }),
            AlertWebhookFormat::GoogleChat => serde_json::to_vec(&TextMessage {
                text: &bold_title(title.as_deref(), &message),
            }),
            AlertWebhookFormat::Discord => {
                let mut title = title;
                if let Some(title) = &mut title {
                    truncate_chars(title, DISCORD_TITLE_MAX_CHARS);
                }
                let mut message = message;
                truncate_chars(&mut message, DISCORD_DESCRIPTION_MAX_CHARS);
                serde_json::to_vec(&DiscordMessage {
                    embeds: [DiscordEmbed {
                        title: title.as_deref(),
                        description: &message,
                    }],
                })
            }
            AlertWebhookFormat::Teams => {
                let mut blocks = Vec::with_capacity(2);
                if let Some(title) = &title {
                    blocks.push(TeamsTextBlock {
                        r#type: "TextBlock",
                        text: title,
                        weight: Some("Bolder"),
                        wrap: true,
                    });
                }
                blocks.push(TeamsTextBlock {
                    r#type: "TextBlock",
                    text: &message,
                    weight: None,
                    wrap: true,
                });
                serde_json::to_vec(&TeamsMessage {
                    r#type: "message",
                    attachments: [TeamsAttachment {
                        content_type: "application/vnd.microsoft.card.adaptive",
                        content: TeamsCard {
                            schema: "http://adaptivecards.io/schemas/adaptive-card.json",
                            r#type: "AdaptiveCard",
                            version: "1.4",
                            body: blocks,
                        },
                    }],
                })
            }
            AlertWebhookFormat::Json => serde_json::to_vec(&JsonAlert {
                alert_id: source.alert_id,
                node_id: source.node_id(),
                hostname: &source.server.core.network.server_name,
                title: title.as_deref(),
                message: &message,
                timestamp: DateTime::from_timestamp(now() as i64).to_rfc3339(),
            }),
        }
        .map_err(|err| {
            SendError::permanent(format_compact!("Failed to serialize webhook: {err}"))
        })?;

        let mut request = self.http.post();
        if let Some(signature) = sign_body(&self.signature_key, &body) {
            request = request.header("X-Signature", signature);
        }
        post(request.body(body)).await.map(drop)
    }
}

impl NtfyChannel {
    pub async fn send(&self) -> SendResult {
        let title = self.title.as_ref().map(|title| title.build());
        let message = self.message.build();
        post(self.http.post().json(&NtfyMessage {
            topic: &self.topic,
            title: title.as_deref(),
            message: &message,
            priority: ntfy_priority(self.severity),
        }))
        .await
        .map(drop)
    }
}

impl GotifyChannel {
    pub async fn send(&self) -> SendResult {
        let title = self.title.as_ref().map(|title| title.build());
        let message = self.message.build();
        post(
            self.http
                .post()
                .header("X-Gotify-Key", self.app_token.clone())
                .json(&GotifyMessage {
                    title: title.as_deref(),
                    message: &message,
                    priority: gotify_priority(self.severity),
                }),
        )
        .await
        .map(drop)
    }
}

impl PagerDutyChannel {
    pub async fn send(&self, source: &AlertSource<'_>, action: PagerDutyAction) -> SendResult {
        let dedup_key = format!("stalwart-{}-{}", source.alert_id, source.node_id());
        let url = match self.region {
            PagerDutyRegion::Us => PAGERDUTY_US_URL,
            PagerDutyRegion::Eu => PAGERDUTY_EU_URL,
        };
        let request = match action {
            PagerDutyAction::Trigger => {
                let mut summary = self.message.build();
                truncate_chars(&mut summary, PAGERDUTY_MAX_CHARS);
                self.client.post(url).json(&PagerDutyEvent {
                    routing_key: &self.routing_key,
                    event_action: "trigger",
                    dedup_key: &dedup_key,
                    payload: Some(PagerDutyPayload {
                        summary: &summary,
                        source: &source.server.core.network.server_name,
                        severity: pagerduty_severity(self.severity),
                    }),
                })
            }
            PagerDutyAction::Resolve => self.client.post(url).json(&PagerDutyEvent {
                routing_key: &self.routing_key,
                event_action: "resolve",
                dedup_key: &dedup_key,
                payload: None,
            }),
        };
        post(request).await.map(drop)
    }
}

impl HttpChannel {
    fn post(&self) -> RequestBuilder {
        self.client.post(self.url.as_ref()).timeout(self.timeout)
    }
}

async fn post(request: RequestBuilder) -> Result<Response, SendError> {
    post_with(request, MAX_ERROR_BODY, |status, _| {
        is_permanent_status(status)
    })
    .await
}

async fn post_with(
    request: RequestBuilder,
    body_limit: usize,
    is_permanent: fn(u16, &[u8]) -> bool,
) -> Result<Response, SendError> {
    match request.send().await {
        Ok(response) if response.status().is_success() => Ok(response),
        Ok(response) => {
            let status = response.status().as_u16();
            let body = read_capped(response, body_limit).await;
            Err(SendError {
                message: format_compact!(
                    "Request failed with code {status}: {}",
                    String::from_utf8_lossy(body.get(..MAX_ERROR_BODY).unwrap_or(&body))
                ),
                permanent: is_permanent(status, &body),
            })
        }
        Err(err) => Err(format_compact!("Request failed: {}", err.without_url()).into()),
    }
}

pub async fn until(deadline: Instant, request: impl Future<Output = SendResult>) -> SendResult {
    if Instant::now() < deadline
        && let Ok(result) = tokio::time::timeout_at(deadline, request).await
    {
        result
    } else {
        Err(CompactString::const_new("Alert run deadline reached").into())
    }
}

pub fn is_permanent_status(status: u16) -> bool {
    (400..500).contains(&status) && status != 408 && status != 429
}

pub fn is_permanent_graph_error(status: u16, body: &[u8]) -> bool {
    is_permanent_status(status)
        && !serde_json::from_slice::<GraphErrorResponse>(body).is_ok_and(|response| {
            matches!(
                response.error.code,
                1 | 2 | 4 | 80007 | 130429 | 131000 | 131016 | 131056
            )
        })
}

pub fn is_transient_slack_error(error: &str) -> bool {
    hashify::set!(
        error.as_bytes(),
        "ratelimited",
        "rate_limited",
        "internal_error",
        "fatal_error",
        "service_unavailable",
    )
}

async fn read_capped(mut response: Response, limit: usize) -> Vec<u8> {
    let mut body = Vec::new();
    while let Ok(Some(chunk)) = response.chunk().await {
        let remaining = limit - body.len();
        if chunk.len() >= remaining {
            body.extend_from_slice(chunk.get(..remaining).unwrap_or_default());
            break;
        }
        body.extend_from_slice(&chunk);
    }
    body
}

pub fn truncate_utf16(text: &mut String, max_units: usize) {
    let mut units = 0;
    for (pos, ch) in text.char_indices() {
        units += ch.len_utf16();
        if units > max_units {
            text.truncate(pos);
            return;
        }
    }
}

pub fn truncate_chars(text: &mut String, max_chars: usize) {
    if let Some((pos, _)) = text.char_indices().nth(max_chars) {
        text.truncate(pos);
    }
}

pub fn flatten_template_param(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending_space = false;
    for ch in text.chars() {
        if ch.is_whitespace() {
            pending_space = !out.is_empty();
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
        }
    }
    if out.is_empty() {
        out.push('-');
    }
    out
}

pub fn escape_slack(text: &str) -> Cow<'_, str> {
    if !text.contains(['&', '<', '>']) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    Cow::Owned(out)
}

fn escape_json_into(out: &mut String, value: &str) {
    if let Ok(quoted) = serde_json::to_string(value)
        && let Some(inner) = quoted.strip_prefix('"').and_then(|q| q.strip_suffix('"'))
    {
        out.push_str(inner);
    }
}

fn bold_title(title: Option<&str>, message: &str) -> String {
    match title {
        Some(title) => {
            let mut text = String::with_capacity(title.len() + message.len() + 3);
            text.push('*');
            text.push_str(title);
            text.push_str("*\n");
            text.push_str(message);
            text
        }
        None => message.to_string(),
    }
}

pub fn ntfy_priority(severity: AlertSeverity) -> u8 {
    match severity {
        AlertSeverity::Info => 2,
        AlertSeverity::Warning => 3,
        AlertSeverity::Error => 4,
        AlertSeverity::Critical => 5,
    }
}

pub fn gotify_priority(severity: AlertSeverity) -> u8 {
    match severity {
        AlertSeverity::Info => 2,
        AlertSeverity::Warning => 5,
        AlertSeverity::Error => 8,
        AlertSeverity::Critical => 10,
    }
}

pub fn pagerduty_severity(severity: AlertSeverity) -> &'static str {
    match severity {
        AlertSeverity::Info => "info",
        AlertSeverity::Warning => "warning",
        AlertSeverity::Error => "error",
        AlertSeverity::Critical => "critical",
    }
}

#[derive(Serialize)]
struct TwilioVariables<'x> {
    #[serde(rename = "1")]
    param: &'x str,
}

#[derive(Serialize)]
struct TelegramMessage<'x> {
    chat_id: &'x str,
    text: &'x str,
}

#[derive(Serialize)]
struct MatrixMessage<'x> {
    msgtype: &'static str,
    body: &'x str,
}

#[derive(Deserialize)]
struct MatrixAlias {
    room_id: String,
}

#[derive(Serialize)]
struct WhatsAppMessage<'x> {
    messaging_product: &'static str,
    recipient_type: &'static str,
    to: &'x str,
    r#type: &'static str,
    template: WhatsAppTemplate<'x>,
}

#[derive(Serialize)]
struct WhatsAppTemplate<'x> {
    name: &'x str,
    language: WhatsAppLanguage<'x>,
    components: [WhatsAppComponent<'x>; 1],
}

#[derive(Serialize)]
struct WhatsAppLanguage<'x> {
    code: &'x str,
}

#[derive(Serialize)]
struct WhatsAppComponent<'x> {
    r#type: &'static str,
    parameters: [WhatsAppParameter<'x>; 1],
}

#[derive(Serialize)]
struct WhatsAppParameter<'x> {
    r#type: &'static str,
    text: &'x str,
}

#[derive(Serialize)]
struct SlackMessage<'x> {
    channel: &'x str,
    text: &'x str,
}

#[derive(Deserialize)]
struct GraphErrorResponse {
    error: GraphError,
}

#[derive(Deserialize)]
struct GraphError {
    code: i64,
}

#[derive(Deserialize)]
struct SlackResponse {
    ok: bool,
    error: Option<String>,
}

#[derive(Serialize)]
struct TextMessage<'x> {
    text: &'x str,
}

#[derive(Serialize)]
struct DiscordMessage<'x> {
    embeds: [DiscordEmbed<'x>; 1],
}

#[derive(Serialize)]
struct DiscordEmbed<'x> {
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<&'x str>,
    description: &'x str,
}

#[derive(Serialize)]
struct TeamsMessage<'x> {
    r#type: &'static str,
    attachments: [TeamsAttachment<'x>; 1],
}

#[derive(Serialize)]
struct TeamsAttachment<'x> {
    #[serde(rename = "contentType")]
    content_type: &'static str,
    content: TeamsCard<'x>,
}

#[derive(Serialize)]
struct TeamsCard<'x> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    r#type: &'static str,
    version: &'static str,
    body: Vec<TeamsTextBlock<'x>>,
}

#[derive(Serialize)]
struct TeamsTextBlock<'x> {
    r#type: &'static str,
    text: &'x str,
    #[serde(skip_serializing_if = "Option::is_none")]
    weight: Option<&'static str>,
    wrap: bool,
}

#[derive(Serialize)]
struct JsonAlert<'x> {
    #[serde(rename = "alertId")]
    alert_id: u64,
    #[serde(rename = "nodeId")]
    node_id: u64,
    hostname: &'x str,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<&'x str>,
    message: &'x str,
    timestamp: String,
}

#[derive(Serialize)]
struct NtfyMessage<'x> {
    topic: &'x str,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<&'x str>,
    message: &'x str,
    priority: u8,
}

#[derive(Serialize)]
struct GotifyMessage<'x> {
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<&'x str>,
    message: &'x str,
    priority: u8,
}

#[derive(Serialize)]
struct PagerDutyEvent<'x> {
    routing_key: &'x str,
    event_action: &'static str,
    dedup_key: &'x str,
    #[serde(skip_serializing_if = "Option::is_none")]
    payload: Option<PagerDutyPayload<'x>>,
}

#[derive(Serialize)]
struct PagerDutyPayload<'x> {
    summary: &'x str,
    source: &'x str,
    severity: &'static str,
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/enterprise/alerts/send/tests.rs"]
mod tests;
