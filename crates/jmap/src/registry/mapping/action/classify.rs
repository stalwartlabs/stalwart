/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{Diagnose, session::MailSession};
use common::{Server, config::mailstore::spamfilter::SpamFilterAction};
use jmap_proto::error::set::SetError;
use mail_auth::AuthenticatedMessage;
use mail_parser::MessageParser;
use registry::schema::{
    enums::{SpamClassifyParameters, SpamClassifyResult, SpamClassifyTagDisposition},
    prelude::Property,
    structs::{SpamClassify, SpamClassifyTag},
};
use smtp_proto::{MAIL_BODY_7BIT, MAIL_BODY_8BITMIME, MAIL_BODY_BINARYMIME, MAIL_SMTPUTF8};
use spam_filter::{
    MessageTexts, SpamFilterInput,
    analysis::{init::SpamFilterInit, score::SpamFilterAnalyzeScore},
};
use utils::map::vec_map::VecMap;

impl Diagnose for SpamClassify {
    const REQUEST_FIELDS: &[Property] = &[
        Property::Message,
        Property::RemoteIp,
        Property::EhloDomain,
        Property::AuthenticatedAs,
        Property::IsTls,
        Property::MailFrom,
        Property::MailFromParameters,
        Property::RcptTo,
    ];

    fn parse_error() -> SetError<Property> {
        SetError::invalid_properties()
            .with_property(Property::Message)
            .with_description("Failed to parse the message for spam classification")
    }

    async fn diagnose(mut self, server: &Server) -> Option<Self> {
        let raw_message = self.message.as_bytes();
        let message = MessageParser::new()
            .parse(raw_message)
            .filter(|m| m.headers().has_known())?;

        let session = MailSession::new(
            server,
            self.remote_ip.into_inner(),
            &self.ehlo_domain,
            self.mail_from.as_deref(),
        );
        let session_auth = session.verify().await;
        let auth_message = AuthenticatedMessage::from_parsed(&message, raw_message, true);
        let auth = session
            .verify_message(
                &auth_message,
                self.rcpt_to.iter(),
                &session_auth.spf_mail_from,
            )
            .await;
        let dmarc_result = auth.dmarc.result();
        let dmarc_policy = auth.dmarc.policy();

        let asn_geo = server.lookup_asn_country(session.remote_ip).await;

        let texts = MessageTexts::new(&message, server.core.spam.text_limits);
        let input = SpamFilterInput {
            message: &message,
            texts: &texts,
            span_id: 0,
            arc_result: Some(&auth.arc),
            spf_ehlo_result: Some(&session_auth.spf_ehlo),
            spf_mail_from_result: Some(&session_auth.spf_mail_from),
            dkim_result: auth.dkim.as_slice(),
            dkim2_result: Some(&auth.dkim2),
            dmarc_result: Some(&dmarc_result),
            dmarc_policy: Some(&dmarc_policy),
            iprev_result: Some(&session_auth.iprev),
            remote_ip: session.remote_ip,
            ehlo_domain: Some(session.ehlo_domain.as_str()),
            authenticated_as: self.authenticated_as.as_deref(),
            asn: asn_geo.asn.as_ref().map(|a| a.id),
            country: asn_geo.country.as_deref(),
            is_tls: self.is_tls,
            env_from: &session.mail_from,
            env_from_flags: match self.mail_from_parameters {
                Some(SpamClassifyParameters::Bit7) => MAIL_BODY_7BIT,
                Some(SpamClassifyParameters::Bit8Mime) => MAIL_BODY_8BITMIME,
                Some(SpamClassifyParameters::BinaryMime) => MAIL_BODY_BINARYMIME,
                Some(SpamClassifyParameters::SmtpUtf8) => MAIL_SMTPUTF8,
                None => 0,
            },
            env_rcpt_orig_to: self.rcpt_to.iter().map(String::as_str).collect(),
            env_rcpt_rewritten_to: self.rcpt_to.iter().map(String::as_str).collect(),
            is_test: true,
            is_train: false,
        };

        let mut ctx = server.spam_filter_init(input);
        let result = server.spam_filter_classify(&mut ctx).await;

        self.result = match result {
            SpamFilterAction::Allow(result) => {
                self.score = (result.score as f64).into();
                if result.is_spam {
                    SpamClassifyResult::Spam
                } else {
                    SpamClassifyResult::Ham
                }
            }
            SpamFilterAction::Discard => SpamClassifyResult::Discard,
            SpamFilterAction::Reject | SpamFilterAction::Disabled => SpamClassifyResult::Reject,
        };

        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        {
            let ai = ctx.result.ai;
            self.ai_gate = ai.gate.map(|gate| gate.as_str().to_string());
            self.ai_facts = ai.facts;
            self.ai_verdict = ai.header.map(|header| {
                let mut verdict = String::with_capacity(header.len());
                for word in header
                    .strip_prefix("X-Spam-AI:")
                    .unwrap_or(&header)
                    .split_ascii_whitespace()
                {
                    if !verdict.is_empty() {
                        verdict.push(' ');
                    }
                    verdict.push_str(word);
                }
                verdict
            });
        }
        // SPDX-SnippetEnd

        self.tags = VecMap::with_capacity(ctx.result.tags.len());
        for tag in ctx.result.tags {
            let (score, disposition) = match server.core.spam.lists.scores.get(&tag) {
                Some(SpamFilterAction::Allow(score)) => (*score, SpamClassifyTagDisposition::Score),
                Some(SpamFilterAction::Discard) => (0.0, SpamClassifyTagDisposition::Discard),
                Some(SpamFilterAction::Reject) => (0.0, SpamClassifyTagDisposition::Reject),
                None | Some(SpamFilterAction::Disabled) => (0.0, SpamClassifyTagDisposition::Score),
            };
            self.tags.append(
                tag.into_string(),
                SpamClassifyTag {
                    disposition,
                    score: (score as f64).into(),
                },
            );
        }

        Some(self)
    }
}
