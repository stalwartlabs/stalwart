/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#![warn(clippy::large_futures)]

pub mod analysis;
pub mod modules;
mod texts;

use analysis::url::UrlParts;
use analysis::{ElementLocation, TrustAnswers};
use common::expr::Bump;
use compact_str::CompactString;
use mail_auth::{
    ArcOutput, DkimOutput, DmarcResult, IprevOutput, SpfOutput, dkim2::Dkim2Output, dmarc::Policy,
};
use mail_parser::{Message, PartId};
use modules::html::HtmlToken;
use nlp::tokenizers::types::TokenType;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr};
use std::ops::Deref;
use std::slice;
use store::ahash::AHashSet;
use sync_wrapper::SyncWrapper;
use texts::is_body_part;

pub use texts::{MessageTexts, PartText};

pub type ContextToken<'x> = TokenType<&'x str, Box<Email>, Box<UrlParts<'x>>, IpParts>;

#[derive(Debug, Default)]
pub struct TextTokens<'x> {
    tokens: Vec<ContextToken<'x>>,
    addresses: Vec<u32>,
}

pub struct SpamFilterInput<'x> {
    pub message: &'x Message<'x>,
    pub texts: &'x MessageTexts<'x>,
    pub span_id: u64,

    // Sender authentication
    pub arc_result: Option<&'x ArcOutput<'x>>,
    pub spf_ehlo_result: Option<&'x SpfOutput>,
    pub spf_mail_from_result: Option<&'x SpfOutput>,
    pub dkim_result: &'x [DkimOutput<'x>],
    pub dkim2_result: Option<&'x Dkim2Output<'x>>,
    pub dmarc_result: Option<&'x DmarcResult>,
    pub dmarc_policy: Option<&'x Policy>,
    pub iprev_result: Option<&'x IprevOutput>,

    // Session details
    pub remote_ip: IpAddr,
    pub ehlo_domain: Option<&'x str>,
    pub authenticated_as: Option<&'x str>,
    pub asn: Option<u32>,
    pub country: Option<&'x str>,

    // TLS
    pub is_tls: bool,

    // Envelope
    pub env_from: &'x str,
    pub env_from_flags: u64,
    pub env_rcpt_orig_to: Vec<&'x str>,
    pub env_rcpt_rewritten_to: Vec<&'x str>,

    pub is_train: bool,
    pub is_test: bool,
}

pub struct SpamFilterOutput<'x> {
    pub ehlo_host: Hostname,
    pub iprev_ptr: Option<String>,

    pub env_from_addr: Email,
    pub env_from_postmaster: bool,
    pub env_to_orig_addr: AHashSet<Email>,
    pub from: Recipient,
    pub recipients_to: Vec<Recipient>,
    pub recipients_cc: Vec<Recipient>,
    pub recipients_bcc: Vec<Recipient>,
    pub reply_to: Option<Recipient>,

    pub subject: String,
    pub subject_lc: String,
    pub subject_thread: String,
    pub subject_thread_lc: String,
    pub subject_tokens: TextTokens<'x>,

    pub ips: AHashSet<ElementLocation<IpAddr>>,
    pub urls: AHashSet<ElementLocation<UrlParts<'x>>>,
    pub emails: AHashSet<ElementLocation<Recipient>>,
    pub domains: AHashSet<ElementLocation<String>>,

    pub text_parts: Vec<TextPart<'x>>,
}

#[derive(Debug)]
pub struct IpParts {
    pub ip: Option<IpAddr>,
}

pub enum TextPart<'x> {
    Plain {
        text_body: &'x str,
        tokens: TextTokens<'x>,
    },
    Html {
        html_tokens: Vec<HtmlToken<'x>>,
        text_body: &'x str,
        tokens: TextTokens<'x>,
        hidden_tokens: Vec<ContextToken<'x>>,
    },
    None,
}

#[derive(Debug, Default)]
pub struct SpamFilterResult {
    pub tags: AHashSet<CompactString>,
    pub classifier_confidence: Vec<Option<f32>>,
    pub score: f32,
    pub rbl_ip_checks: usize,
    pub rbl_domain_checks: usize,
    pub rbl_url_checks: usize,
    pub rbl_email_checks: usize,
    pub ai: SpamFilterAiResult,
}

#[derive(Debug, Default)]
pub struct SpamFilterAiResult {
    pub gate: Option<AiGate>,
    pub facts: Option<String>,
    pub header: Option<String>,
    pub train_spam: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiGate {
    Run,
    Authenticated,
    Decided,
    Condition,
    NoContent,
    Unavailable,
}

impl<'x> TextTokens<'x> {
    fn with_capacity(capacity: usize) -> Self {
        TextTokens {
            tokens: Vec::with_capacity(capacity),
            addresses: Vec::new(),
        }
    }

    fn push(&mut self, token: ContextToken<'x>) {
        if is_address(&token) {
            self.addresses.push(self.tokens.len() as u32);
        }
        self.tokens.push(token);
    }

    pub fn addresses(&self) -> impl Iterator<Item = &ContextToken<'x>> {
        self.addresses
            .iter()
            .filter_map(|&pos| self.tokens.get(pos as usize))
    }
}

impl<'x> Deref for TextTokens<'x> {
    type Target = [ContextToken<'x>];

    fn deref(&self) -> &Self::Target {
        &self.tokens
    }
}

impl<'y, 'x> IntoIterator for &'y TextTokens<'x> {
    type Item = &'y ContextToken<'x>;
    type IntoIter = slice::Iter<'y, ContextToken<'x>>;

    fn into_iter(self) -> Self::IntoIter {
        self.tokens.iter()
    }
}

fn is_address<T, E, U, I>(token: &TokenType<T, E, U, I>) -> bool {
    matches!(
        token,
        TokenType::Url(_) | TokenType::UrlNoScheme(_) | TokenType::IpAddr(_) | TokenType::Email(_)
    )
}

impl AiGate {
    pub fn as_str(&self) -> &'static str {
        match self {
            AiGate::Run => "run",
            AiGate::Authenticated => "authenticated",
            AiGate::Decided => "decided",
            AiGate::Condition => "condition",
            AiGate::NoContent => "no-content",
            AiGate::Unavailable => "unavailable",
        }
    }
}

pub struct SpamFilterContext<'x> {
    pub input: SpamFilterInput<'x>,
    pub output: SpamFilterOutput<'x>,
    pub result: SpamFilterResult,
    pub trust_answers: TrustAnswers,
    pub arena: SyncWrapper<Bump>,
}

#[derive(Debug, Clone)]
pub struct Hostname {
    pub fqdn: String,
    pub ip: Option<IpAddr>,
    pub sld: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Email {
    pub address: String,
    pub local_part: String,
    pub domain_part: Hostname,
}

#[derive(Debug, Clone)]
pub struct Recipient {
    pub email: Email,
    pub name: Option<String>,
}

impl<'x> SpamFilterInput<'x> {
    pub fn from_message(
        message: &'x Message<'x>,
        texts: &'x MessageTexts<'x>,
        span_id: u64,
    ) -> Self {
        Self {
            message,
            texts,
            span_id,
            arc_result: None,
            spf_ehlo_result: None,
            spf_mail_from_result: None,
            dkim_result: &[],
            dkim2_result: None,
            dmarc_result: None,
            dmarc_policy: None,
            iprev_result: None,
            remote_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            ehlo_domain: None,
            authenticated_as: None,
            asn: None,
            country: None,
            is_tls: true,
            env_from: "",
            env_from_flags: 0,
            env_rcpt_rewritten_to: vec![],
            env_rcpt_orig_to: vec![],
            is_test: false,
            is_train: false,
        }
    }

    pub fn train_mode(mut self) -> Self {
        self.is_train = true;
        self
    }

    pub fn is_text_body(&self, part_id: PartId) -> bool {
        self.message
            .part(part_id)
            .is_some_and(|part| part.message().id() == 0 && part.in_text_body())
    }

    pub fn is_html_body(&self, part_id: PartId) -> bool {
        self.message
            .part(part_id)
            .is_some_and(|part| part.message().id() == 0 && part.in_html_body())
    }

    pub fn is_body(&self, part_id: PartId) -> bool {
        self.message.part(part_id).is_some_and(is_body_part)
    }

    pub fn first_body_part(&self) -> Option<PartId> {
        self.message
            .text_body()
            .next()
            .or_else(|| self.message.html_body().next())
            .map(|part| part.id())
    }
}

impl PartialEq for Hostname {
    fn eq(&self, other: &Self) -> bool {
        self.fqdn.eq(&other.fqdn)
    }
}

impl Eq for Hostname {}

impl PartialEq for Email {
    fn eq(&self, other: &Self) -> bool {
        self.local_part.eq(&other.local_part) && self.domain_part.eq(&other.domain_part)
    }
}

impl Eq for Email {}

impl Hash for Hostname {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.fqdn.hash(state)
    }
}

impl Hash for Email {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.local_part.hash(state);
        self.domain_part.hash(state);
    }
}

impl Email {
    pub fn classifier_parts(&self) -> Option<(&str, &str)> {
        // Returns (local@, @domain)
        if self.is_valid() {
            let at_pos = self.address.find('@')?;
            Some((&self.address[..=at_pos], &self.address[at_pos..]))
        } else {
            None
        }
    }

    pub fn is_valid(&self) -> bool {
        self.domain_part.sld.is_some() && !self.local_part.is_empty()
    }
}

impl PartialEq for Recipient {
    fn eq(&self, other: &Self) -> bool {
        self.email.eq(&other.email)
    }
}

impl Eq for Recipient {}

impl Hash for Recipient {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.email.hash(state)
    }
}

impl PartialOrd for Email {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialOrd for Recipient {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Email {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.local_part
            .cmp(&other.local_part)
            .then_with(|| self.domain_part.fqdn.cmp(&other.domain_part.fqdn))
    }
}

impl Ord for Recipient {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.email.cmp(&other.email)
    }
}
