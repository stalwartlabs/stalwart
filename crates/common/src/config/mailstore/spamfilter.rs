/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::expr::{
    Bump, Constant, ExpressionItem, Variable,
    functions::ResolveVariable,
    guard::ScopeRules,
    if_block::{BootstrapExprExt, IfBlock},
};
use ahash::AHashSet;
use compact_str::{CompactString, ToCompactString};
use mail_auth::dns::ToReverseName;
use nlp::classifier::model::{CcfhClassifier, FhClassifier};
use registry::schema::{
    enums::{ExpressionVariable, ModelSize},
    prelude::ObjectType,
    structs::{
        self, SpamDnsblServer, SpamDnsblSettings, SpamFileExtension, SpamPyzor, SpamRule,
        SpamSettings, SpamTag,
    },
};
use sieve::SpamStatus;
use std::{
    mem::size_of,
    net::{IpAddr, SocketAddr},
    sync::{Arc, OnceLock},
    thread::available_parallelism,
    time::Duration,
};
use store::registry::{RegistryObject, bootstrap::Bootstrap};
use tokio::{net::lookup_host, sync::Semaphore};
use utils::{
    cache::CacheItemWeight,
    glob::GlobMap,
    outbound::{OutboundClient, OutboundPolicy, Redirects},
};

#[derive(rkyv::Archive, rkyv::Deserialize, rkyv::Serialize, Debug, Default)]
pub enum SpamClassifier {
    FhClassifier {
        classifier: FhClassifier,
        last_trained_at: u64,
    },
    CcfhClassifier {
        classifier: CcfhClassifier,
        last_trained_at: u64,
    },
    #[default]
    Disabled,
}

impl store::write::ArchiveCompression for SpamClassifier {
    const COMPRESSION: store::write::Compression = store::write::Compression::Zstd(None);
}

#[derive(Debug, Clone, Default)]
pub struct SpamFilterConfig {
    pub enabled: bool,
    pub card_is_ham: bool,
    pub trusted_reply: bool,
    pub grey_list_expiry: Option<u64>,

    pub dnsbl: DnsBlConfig,
    pub rules: SpamFilterRules,
    pub lists: SpamFilterLists,
    pub pyzor: Option<PyzorConfig>,
    pub classifier: Option<ClassifierConfig>,
    pub scores: SpamFilterScoreConfig,
    pub spam_rules_url: Option<String>,
    pub url_client: OutboundClient,
    pub url_redirect: UrlRedirectConfig,
    pub qr_code: Option<QrCodeConfig>,
    pub text_limits: SpamTextLimits,
}

#[derive(Debug, Clone)]
pub struct QrCodeConfig {
    pub max_images: usize,
    pub max_image_size: usize,
    pub fetch_remote: bool,
    pub scan_limit: Arc<Semaphore>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpamTextLimits {
    pub max_body: usize,
    pub max_attachment: usize,
    pub max_message: usize,
}

#[derive(Debug, Clone, Default)]
pub struct UrlRedirectConfig {
    pub max_urls: usize,
    pub cache_ttl: Duration,
}

#[derive(Debug, Clone, Default)]
pub struct SpamFilterScoreConfig {
    pub reject_threshold: f32,
    pub discard_threshold: f32,
    pub spam_threshold: f32,
}

impl SpamFilterScoreConfig {
    pub fn spam_percentage(&self, score: f32) -> u8 {
        let spam_threshold = self.spam_threshold;
        if spam_threshold <= 0.0 {
            return if score >= spam_threshold { 100 } else { 0 };
        }

        let max_threshold = [self.reject_threshold, self.discard_threshold]
            .into_iter()
            .filter(|threshold| *threshold > spam_threshold)
            .min_by(f32::total_cmp)
            .unwrap_or(spam_threshold * 2.0);

        if score <= 0.0 {
            0
        } else if score < spam_threshold {
            ((50.0 * score / spam_threshold) as u8).min(49)
        } else {
            ((50.0 + 50.0 * (score - spam_threshold) / (max_threshold - spam_threshold)) as u8)
                .min(100)
        }
    }

    pub fn is_spam(&self, score: f32) -> bool {
        score >= self.spam_threshold
    }
}

pub fn spam_status(percentage: Option<u8>) -> SpamStatus {
    match percentage {
        Some(0) => SpamStatus::Ham,
        Some(100) => SpamStatus::Spam,
        Some(percentage) => SpamStatus::MaybeSpam(percentage as f64 / 100.0),
        None => SpamStatus::Unknown,
    }
}

#[derive(Debug, Clone, Default)]
pub struct DnsBlConfig {
    pub ip: DnsBlScope,
    pub domain: DnsBlScope,
    pub email: DnsBlScope,
    pub url: DnsBlScope,
}

#[derive(Debug, Clone, Default)]
pub struct DnsBlScope {
    pub max_checks: usize,
    pub servers: Vec<DnsBlServer>,
    pub is_repeatable: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SpamFilterLists {
    pub file_extensions: GlobMap<FileExtension>,
    pub scores: GlobMap<SpamFilterAction<f32>>,
}

#[derive(Debug, Clone)]
pub enum SpamFilterAction<T> {
    Allow(T),
    Discard,
    Reject,
    Disabled,
}

#[derive(Debug, Clone, Default)]
pub struct ClassifierConfig {
    pub w_params: FtrlParameters,
    pub i_params: Option<FtrlParameters>,
    pub reservoir_capacity: usize,
    pub min_ham_samples: u64,
    pub min_spam_samples: u64,
    pub auto_learn_reply_ham: bool,
    pub auto_learn_card_is_ham: bool,
    pub auto_learn_spam_trap: bool,
    pub auto_learn_spam_rbl_count: u32,
    pub hold_samples_for: u64,
    pub train_interval: Option<u64>,
    pub log_scale: bool,
    pub l2_normalize: bool,
}

#[derive(Debug, Clone, Default)]
pub struct FtrlParameters {
    pub feature_hash_size: usize,
    pub alpha: f64,
    pub beta: f64,
    pub l1_ratio: f64,
    pub l2_ratio: f64,
}

#[derive(Debug, Clone)]
pub struct PyzorConfig {
    pub address: SocketAddr,
    pub timeout: Duration,
    pub min_count: u64,
    pub min_wl_count: u64,
    pub ratio: f64,
}

#[derive(Debug, Default, Clone)]
pub struct SpamFilterRules {
    pub before_ai: SpamFilterRuleSet,
    pub after_ai: SpamFilterRuleSet,
}

#[derive(Debug, Default, Clone)]
pub struct SpamFilterRuleSet {
    pub url: ScopeRules,
    pub domain: ScopeRules,
    pub email: ScopeRules,
    pub ip: ScopeRules,
    pub header: ScopeRules,
    pub body: ScopeRules,
    pub any: ScopeRules,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileExtension {
    pub known_types: AHashSet<String>,
    pub is_bad: bool,
    pub is_archive: bool,
    pub is_nz: bool,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Element {
    Url,
    Domain,
    Email,
    Ip,
    Header,
    Body,
    #[default]
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Location {
    EnvelopeFrom,
    EnvelopeTo,
    HeaderDkimPass,
    HeaderReceived,
    HeaderFrom,
    HeaderReplyTo,
    HeaderSubject,
    HeaderTo,
    HeaderCc,
    HeaderBcc,
    HeaderMid,
    HeaderDnt,
    Ehlo,
    BodyText,
    BodyHtml,
    Attachment,
    QrCode,
    Tcp,
}

#[derive(Debug, Clone)]
pub struct DnsBlServer {
    pub id: String,
    pub zone: IfBlock,
    pub scope: Element,
    pub tags: IfBlock,
}

impl SpamFilterConfig {
    pub async fn parse(bp: &mut Bootstrap) -> Self {
        let spam = bp.setting_infallible::<SpamSettings>().await;

        SpamFilterConfig {
            enabled: spam.enable,
            card_is_ham: spam.trust_contacts,
            trusted_reply: spam.trust_replies,
            text_limits: SpamTextLimits::from(&spam),
            dnsbl: DnsBlConfig::parse(bp).await,
            rules: SpamFilterRules::parse(bp).await,
            lists: SpamFilterLists::parse(bp).await,
            pyzor: PyzorConfig::parse(bp).await,
            classifier: ClassifierConfig::parse(bp).await,
            scores: SpamFilterScoreConfig {
                reject_threshold: spam.score_reject.into_inner() as f32,
                discard_threshold: spam.score_discard.into_inner() as f32,
                spam_threshold: spam.score_spam.into_inner() as f32,
            },
            grey_list_expiry: spam.greylist_for.map(|d| d.into_inner().as_secs()),
            spam_rules_url: spam.spam_filter_rules_url,
            url_client: OutboundClient::new(
                utils::http::http_client_builder(false)
                    .pool_max_idle_per_host(0)
                    .timeout(spam.redirect_timeout.into_inner())
                    .user_agent(
                        "Mozilla/5.0 (X11; Linux i686; rv:109.0) Gecko/20100101 Firefox/118.0",
                    ),
                OutboundPolicy::PublicOnly,
                Redirects::None,
            ),
            url_redirect: UrlRedirectConfig {
                max_urls: spam.max_redirect_urls as usize,
                cache_ttl: spam.redirect_cache_ttl.into_inner(),
            },
            qr_code: (spam.qr_code_scan && spam.qr_code_max_images > 0).then(|| QrCodeConfig {
                max_images: usize::try_from(spam.qr_code_max_images).unwrap_or(usize::MAX),
                max_image_size: usize::try_from(spam.qr_code_max_image_size).unwrap_or(usize::MAX),
                fetch_remote: spam.qr_code_fetch_remote,
                scan_limit: Arc::new(Semaphore::new(
                    available_parallelism().map_or(1, |cores| cores.get().div_ceil(2)),
                )),
            }),
        }
    }
}

impl From<&SpamSettings> for SpamTextLimits {
    fn from(settings: &SpamSettings) -> Self {
        SpamTextLimits {
            max_body: usize::try_from(settings.max_body_text).unwrap_or(usize::MAX),
            max_attachment: usize::try_from(settings.max_attachment_text).unwrap_or(usize::MAX),
            max_message: usize::try_from(settings.max_message_text).unwrap_or(usize::MAX),
        }
    }
}

impl Default for SpamTextLimits {
    fn default() -> Self {
        SpamTextLimits::from(&SpamSettings::default())
    }
}

impl SpamFilterRules {
    pub async fn parse(bp: &mut Bootstrap) -> SpamFilterRules {
        let mut rules = vec![];
        for rule in bp.list_infallible::<SpamRule>().await {
            if let Some(rule) = SpamFilterRule::parse(bp, rule) {
                rules.push(rule);
            }
        }
        rules.sort_by_key(|a| a.priority);

        let after_ai = rules_after_ai(rules.iter().map(|rule| &rule.rule));
        let (after, before): (Vec<_>, Vec<_>) = rules
            .into_iter()
            .zip(after_ai)
            .partition(|(_, is_after)| *is_after);

        SpamFilterRules {
            before_ai: SpamFilterRuleSet::new(before.into_iter().map(|(rule, _)| rule)),
            after_ai: SpamFilterRuleSet::new(after.into_iter().map(|(rule, _)| rule)),
        }
    }
}

impl SpamFilterRuleSet {
    fn new(rules: impl Iterator<Item = SpamFilterRule>) -> Self {
        let mut url = Vec::new();
        let mut domain = Vec::new();
        let mut email = Vec::new();
        let mut ip = Vec::new();
        let mut header = Vec::new();
        let mut body = Vec::new();
        let mut any = Vec::new();

        for rule in rules {
            match rule.scope {
                Element::Url => url.push(rule.rule),
                Element::Domain => domain.push(rule.rule),
                Element::Email => email.push(rule.rule),
                Element::Ip => ip.push(rule.rule),
                Element::Header => header.push(rule.rule),
                Element::Body => body.push(rule.rule),
                Element::Any => any.push(rule.rule),
            }
        }

        let location = Some(ExpressionVariable::Location);
        SpamFilterRuleSet {
            url: ScopeRules::new(url, location),
            domain: ScopeRules::new(domain, location),
            email: ScopeRules::new(email, location),
            ip: ScopeRules::new(ip, location),
            header: ScopeRules::new(header, Some(ExpressionVariable::NameLower)),
            body: ScopeRules::new(body, location),
            any: ScopeRules::new(any, None),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.url.is_empty()
            && self.domain.is_empty()
            && self.email.is_empty()
            && self.ip.is_empty()
            && self.header.is_empty()
            && self.body.is_empty()
            && self.any.is_empty()
    }
}

pub const AI_TAG_PREFIX: &str = "AI_";

pub fn rules_after_ai<'x>(rules: impl Iterator<Item = &'x IfBlock>) -> Vec<bool> {
    let rules = rules.collect::<Vec<_>>();
    let mut after = rules
        .iter()
        .map(|rule| rule_globals(rule).any(|tag| tag.starts_with(AI_TAG_PREFIX)))
        .collect::<Vec<_>>();
    let mut tainted: AHashSet<&str> = AHashSet::new();
    let mut emitted = vec![false; rules.len()];

    loop {
        for ((rule, is_after), is_emitted) in rules.iter().zip(&after).zip(emitted.iter_mut()) {
            if *is_after && !*is_emitted {
                *is_emitted = true;
                tainted.extend(rule_constant_tags(rule));
            }
        }

        let mut changed = false;
        for (rule, is_after) in rules.iter().zip(after.iter_mut()) {
            if !*is_after && rule_globals(rule).any(|tag| tainted.contains(tag)) {
                *is_after = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    after
}

fn rule_globals(rule: &IfBlock) -> impl Iterator<Item = &str> {
    rule.all_items().filter_map(|item| match item {
        ExpressionItem::Global(name) => Some(name.as_str()),
        _ => None,
    })
}

fn rule_constant_tags(rule: &IfBlock) -> impl Iterator<Item = &str> {
    rule.if_then
        .iter()
        .map(|if_then| if_then.then.items())
        .chain([rule.default.items()])
        .filter_map(|items| match items {
            [ExpressionItem::Constant(Constant::String(tag))] => Some(tag.as_str()),
            _ => None,
        })
}

struct SpamFilterRule {
    rule: IfBlock,
    priority: i32,
    scope: Element,
}

impl SpamFilterRule {
    pub fn parse(bp: &mut Bootstrap, obj: RegistryObject<SpamRule>) -> Option<Self> {
        match obj.object {
            SpamRule::Any(rule) if rule.enable => SpamFilterRule {
                rule: bp.compile_expr(obj.id, &rule.ctx_condition()),
                scope: Element::Any,
                priority: rule.priority as i32,
            }
            .into(),
            SpamRule::Url(rule) if rule.enable => SpamFilterRule {
                rule: bp.compile_expr(obj.id, &rule.ctx_condition()),
                scope: Element::Url,
                priority: rule.priority as i32,
            }
            .into(),
            SpamRule::Domain(rule) if rule.enable => SpamFilterRule {
                rule: bp.compile_expr(obj.id, &rule.ctx_condition()),
                scope: Element::Domain,
                priority: rule.priority as i32,
            }
            .into(),
            SpamRule::Email(rule) if rule.enable => SpamFilterRule {
                rule: bp.compile_expr(obj.id, &rule.ctx_condition()),
                scope: Element::Email,
                priority: rule.priority as i32,
            }
            .into(),
            SpamRule::Ip(rule) if rule.enable => SpamFilterRule {
                rule: bp.compile_expr(obj.id, &rule.ctx_condition()),
                scope: Element::Ip,
                priority: rule.priority as i32,
            }
            .into(),
            SpamRule::Header(rule) if rule.enable => SpamFilterRule {
                rule: bp.compile_expr(obj.id, &rule.ctx_condition()),
                scope: Element::Header,
                priority: rule.priority as i32,
            }
            .into(),
            SpamRule::Body(rule) if rule.enable => SpamFilterRule {
                rule: bp.compile_expr(obj.id, &rule.ctx_condition()),
                scope: Element::Body,
                priority: rule.priority as i32,
            }
            .into(),
            _ => None,
        }
    }
}

impl DnsBlConfig {
    pub async fn parse(bp: &mut Bootstrap) -> Self {
        let mut ip = vec![];
        let mut domain = vec![];
        let mut email = vec![];
        let mut url = vec![];
        for server in bp.list_infallible::<SpamDnsblServer>().await {
            if let Some(server) = DnsBlServer::parse(bp, server) {
                match server.scope {
                    Element::Ip => ip.push(server),
                    Element::Domain => domain.push(server),
                    Element::Email => email.push(server),
                    Element::Url => url.push(server),
                    Element::Header | Element::Body | Element::Any => (),
                }
            }
        }

        let dnsbl = bp.setting_infallible::<SpamDnsblSettings>().await;
        DnsBlConfig {
            ip: DnsBlScope::new(ip, dnsbl.ip_limit),
            domain: DnsBlScope::new(domain, dnsbl.domain_limit),
            email: DnsBlScope::new(email, dnsbl.email_limit),
            url: DnsBlScope::new(url, dnsbl.url_limit),
        }
    }
}

impl DnsBlScope {
    fn new(servers: Vec<DnsBlServer>, max_checks: u64) -> Self {
        DnsBlScope {
            max_checks: max_checks as usize,
            is_repeatable: servers
                .iter()
                .all(|server| server.zone.is_repeatable() && server.tags.is_repeatable()),
            servers,
        }
    }
}

impl DnsBlServer {
    pub fn parse(bp: &mut Bootstrap, obj: RegistryObject<SpamDnsblServer>) -> Option<Self> {
        match obj.object {
            SpamDnsblServer::Any(server) if server.enable => DnsBlServer {
                zone: bp.compile_expr(obj.id, &server.ctx_zone()),
                tags: bp.compile_expr(obj.id, &server.ctx_tag()),
                scope: Element::Any,
                id: server.name,
            }
            .into(),
            SpamDnsblServer::Url(server) if server.enable => DnsBlServer {
                zone: bp.compile_expr(obj.id, &server.ctx_zone()),
                tags: bp.compile_expr(obj.id, &server.ctx_tag()),
                scope: Element::Url,
                id: server.name,
            }
            .into(),
            SpamDnsblServer::Domain(server) if server.enable => DnsBlServer {
                zone: bp.compile_expr(obj.id, &server.ctx_zone()),
                tags: bp.compile_expr(obj.id, &server.ctx_tag()),
                scope: Element::Domain,
                id: server.name,
            }
            .into(),
            SpamDnsblServer::Email(server) if server.enable => DnsBlServer {
                zone: bp.compile_expr(obj.id, &server.ctx_zone()),
                tags: bp.compile_expr(obj.id, &server.ctx_tag()),
                scope: Element::Email,
                id: server.name,
            }
            .into(),
            SpamDnsblServer::Ip(server) if server.enable => DnsBlServer {
                zone: bp.compile_expr(obj.id, &server.ctx_zone()),
                tags: bp.compile_expr(obj.id, &server.ctx_tag()),
                scope: Element::Ip,
                id: server.name,
            }
            .into(),
            SpamDnsblServer::Header(server) if server.enable => DnsBlServer {
                zone: bp.compile_expr(obj.id, &server.ctx_zone()),
                tags: bp.compile_expr(obj.id, &server.ctx_tag()),
                scope: Element::Header,
                id: server.name,
            }
            .into(),
            SpamDnsblServer::Body(server) if server.enable => DnsBlServer {
                zone: bp.compile_expr(obj.id, &server.ctx_zone()),
                tags: bp.compile_expr(obj.id, &server.ctx_tag()),
                scope: Element::Body,
                id: server.name,
            }
            .into(),
            _ => None,
        }
    }
}

impl SpamFilterLists {
    pub async fn parse(bp: &mut Bootstrap) -> Self {
        let mut lists = SpamFilterLists {
            file_extensions: GlobMap::default(),
            scores: GlobMap::default(),
        };

        for tag in bp.list_infallible::<SpamTag>().await {
            match tag.object {
                SpamTag::Score(tag) => lists.scores.insert_pattern(
                    &tag.tag,
                    SpamFilterAction::Allow(tag.score.into_inner() as f32),
                ),
                SpamTag::Discard(tag) => lists
                    .scores
                    .insert_pattern(&tag.tag, SpamFilterAction::Discard),
                SpamTag::Reject(tag) => lists
                    .scores
                    .insert_pattern(&tag.tag, SpamFilterAction::Reject),
            }
        }

        for ext in bp.list_infallible::<SpamFileExtension>().await {
            let ext = ext.object;
            lists.file_extensions.insert_pattern(
                &ext.extension,
                FileExtension {
                    known_types: ext.content_types.into_iter().collect(),
                    is_bad: ext.is_bad,
                    is_archive: ext.is_archive,
                    is_nz: ext.is_nz,
                },
            );
        }

        lists
    }
}

impl PyzorConfig {
    pub async fn parse(bp: &mut Bootstrap) -> Option<Self> {
        let pyzor = bp.setting_infallible::<SpamPyzor>().await;

        if !pyzor.enable {
            return None;
        }

        let port = pyzor.port;
        let host = pyzor.host;
        let address = match lookup_host(format!("{host}:{port}"))
            .await
            .map(|mut a| a.next())
        {
            Ok(Some(address)) => address,
            Ok(None) => {
                bp.build_error(
                    ObjectType::SpamPyzor.singleton(),
                    "Invalid address: No addresses found.",
                );
                return None;
            }
            Err(err) => {
                bp.build_error(
                    ObjectType::SpamPyzor.singleton(),
                    format!("Invalid address: {}", err),
                );
                return None;
            }
        };

        PyzorConfig {
            address,
            timeout: pyzor.timeout.into_inner(),
            min_count: pyzor.block_count,
            min_wl_count: pyzor.allow_count,
            ratio: pyzor.ratio.into_inner(),
        }
        .into()
    }
}

impl ClassifierConfig {
    pub async fn parse(bp: &mut Bootstrap) -> Option<Self> {
        let classifier = bp.setting_infallible::<structs::SpamClassifier>().await;
        let (log_scale, l2_normalize, w_params, i_params) = match classifier.model {
            structs::SpamClassifierModel::FtrlFh(model) => (
                model.feature_log_scale,
                model.feature_l2_normalize,
                FtrlParameters::parse(&model.parameters),
                None,
            ),
            structs::SpamClassifierModel::FtrlCcfh(model) => (
                model.feature_log_scale,
                model.feature_l2_normalize,
                FtrlParameters::parse(&model.parameters),
                Some(FtrlParameters::parse(&model.indicator_parameters)),
            ),
            structs::SpamClassifierModel::Disabled => return None,
        };

        ClassifierConfig {
            w_params,
            i_params,
            reservoir_capacity: classifier.reservoir_capacity as usize,
            auto_learn_card_is_ham: classifier.learn_ham_from_card,
            auto_learn_reply_ham: classifier.learn_ham_from_reply,
            auto_learn_spam_trap: classifier.learn_spam_from_traps,
            auto_learn_spam_rbl_count: classifier.learn_spam_from_rbl_hits as u32,
            hold_samples_for: classifier.hold_samples_for.into_inner().as_secs(),
            min_ham_samples: classifier.min_ham_samples,
            min_spam_samples: classifier.min_spam_samples,
            train_interval: classifier.train_interval.map(|d| d.into_inner().as_secs()),
            log_scale,
            l2_normalize,
        }
        .into()
    }
}

impl FtrlParameters {
    pub fn parse(params: &structs::FtrlParameters) -> Self {
        let hash_size = match params.num_features {
            ModelSize::V16 => 16,
            ModelSize::V17 => 17,
            ModelSize::V18 => 18,
            ModelSize::V19 => 19,
            ModelSize::V20 => 20,
            ModelSize::V21 => 21,
            ModelSize::V22 => 22,
            ModelSize::V23 => 23,
            ModelSize::V24 => 24,
            ModelSize::V25 => 25,
            ModelSize::V26 => 26,
            ModelSize::V27 => 27,
            ModelSize::V28 => 28,
        };
        FtrlParameters {
            feature_hash_size: 1 << hash_size,
            alpha: params.alpha.into_inner(),
            beta: params.beta.into_inner(),
            l1_ratio: params.l1_ratio.into_inner(),
            l2_ratio: params.l2_ratio.into_inner(),
        }
    }
}

impl SpamClassifier {
    pub fn is_active(&self) -> bool {
        !matches!(self, SpamClassifier::Disabled)
    }
}

impl Location {
    pub fn as_str(&self) -> &'static str {
        match self {
            Location::EnvelopeFrom => "env_from",
            Location::EnvelopeTo => "env_to",
            Location::HeaderDkimPass => "dkim_pass",
            Location::HeaderReceived => "received",
            Location::HeaderFrom => "from",
            Location::HeaderReplyTo => "reply_to",
            Location::HeaderSubject => "subject",
            Location::HeaderTo => "to",
            Location::HeaderCc => "cc",
            Location::HeaderBcc => "bcc",
            Location::HeaderMid => "message_id",
            Location::HeaderDnt => "dnt",
            Location::Ehlo => "ehlo",
            Location::BodyText => "body_text",
            Location::BodyHtml => "body_html",
            Location::Attachment => "attachment",
            Location::QrCode => "qr_code",
            Location::Tcp => "tcp",
        }
    }
}

impl Element {
    pub fn as_str(&self) -> &'static str {
        match self {
            Element::Url => "url",
            Element::Domain => "domain",
            Element::Email => "email",
            Element::Ip => "ip",
            Element::Header => "header",
            Element::Body => "body",
            Element::Any => "any",
        }
    }
}

const IPV6_TEXT_MAX_LEN: usize = 39;
const IPV6_REVERSE_LEN: usize = 63;

pub struct IpResolver {
    ip: IpAddr,
    text: OnceLock<CompactString>,
    reverse: OnceLock<CompactString>,
}

impl ResolveVariable for IpResolver {
    fn resolve_variable<'a>(
        &'a self,
        variable: ExpressionVariable,
        arena: &'a Bump,
    ) -> Variable<'a> {
        match variable {
            ExpressionVariable::Ip | ExpressionVariable::Value => self.text().into(),
            ExpressionVariable::IpReverse => self.reverse().into(),
            ExpressionVariable::Octets => {
                let octets = |octets: &[u8]| {
                    arena.alloc_slice_fill_iter(
                        octets
                            .iter()
                            .map(|octet| Variable::Integer(i64::from(*octet))),
                    )
                };
                Variable::Array(match self.ip {
                    IpAddr::V4(ip) => octets(&ip.octets()),
                    IpAddr::V6(ip) => octets(&ip.octets()),
                })
            }
            ExpressionVariable::IsV4 => Variable::Integer(self.ip.is_ipv4() as _),
            ExpressionVariable::IsV6 => Variable::Integer(self.ip.is_ipv6() as _),
            _ => Variable::Integer(0),
        }
    }
}

impl IpResolver {
    pub fn new(ip: IpAddr) -> Self {
        Self {
            ip,
            text: OnceLock::new(),
            reverse: OnceLock::new(),
        }
    }

    pub fn text(&self) -> &str {
        self.text.get_or_init(|| self.ip.to_compact_string())
    }

    pub fn reverse(&self) -> &str {
        self.reverse
            .get_or_init(|| self.ip.to_reverse_name().into())
    }
}

impl CacheItemWeight for IpResolver {
    fn weight(&self) -> u64 {
        let heap = match self.ip {
            IpAddr::V4(_) => 0,
            IpAddr::V6(_) => IPV6_TEXT_MAX_LEN + IPV6_REVERSE_LEN,
        };
        (size_of::<IpResolver>() + heap) as u64
    }
}

#[derive(Clone)]
pub enum SpamLookup {
    None,
    Dnsbl(Arc<[IpResolver]>),
    Redirect(Arc<str>),
    QrCode(Arc<str>),
}

impl CacheItemWeight for SpamLookup {
    fn weight(&self) -> u64 {
        let heap = match self {
            SpamLookup::None => 0,
            SpamLookup::Dnsbl(codes) => codes.iter().map(IpResolver::weight).sum(),
            SpamLookup::Redirect(url) => url.len() as u64,
            SpamLookup::QrCode(payload) => payload.len() as u64,
        };
        size_of::<SpamLookup>() as u64 + heap
    }
}

impl<T> SpamFilterAction<T> {
    pub fn as_score(&self) -> Option<&T> {
        match self {
            SpamFilterAction::Allow(value) => Some(value),
            _ => None,
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/config/mailstore/spamfilter/tests.rs"]
mod tests;
