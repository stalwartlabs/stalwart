/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    core::{Session, SessionAddress},
    inbound::FilterResponse,
    queue::{RCPT_NOTIFY_MASK, RCPT_REWRITTEN},
    scripts::ScriptResult,
};
use ahash::AHashSet;
use common::{
    KV_GREYLIST,
    config::smtp::session::Stage,
    network::{RcptResolution, SessionStream},
    scripts::ScriptModification,
};
use compact_str::CompactString;
use smtp_proto::{
    RCPT_NOTIFY_DELAY, RCPT_NOTIFY_FAILURE, RCPT_NOTIFY_NEVER, RCPT_NOTIFY_SUCCESS, RcptTo,
    request::parser::POSTMASTER,
};
use std::borrow::Cow;
use store::dispatch::lookup::KeyValue;
use trc::{SecurityEvent, SmtpEvent};
use utils::DomainPart;

const LINEAR_DEDUP_MAX: usize = 16;

impl<T: SessionStream> Session<T> {
    pub async fn handle_rcpt_to(&mut self, to: RcptTo<Cow<'_, str>>) -> Result<(), ()> {
        #[cfg(stalwart_tests)]
        if self.instance.id.ends_with("-debug") {
            if to.address.contains("fail@") {
                return self.write(b"503 5.5.1 Invalid recipient.\r\n").await;
            } else if (to.address.contains("delay-random@") && rand::random())
                || to.address.contains("delay@")
            {
                return self.write(b"451 4.5.3 Try again later.\r\n").await;
            } else if to.address.contains("slow@") {
                tokio::time::sleep(std::time::Duration::from_secs(
                    rand::random::<u64>() % 5 + 5,
                ))
                .await;
            }
        }

        if self.data.mail_from.is_none() {
            trc::event!(
                Smtp(SmtpEvent::MailFromMissing),
                SpanId = self.data.session_id,
            );
            return self.write(b"503 5.5.1 MAIL is required first.\r\n").await;
        } else if self.has_chunks() {
            trc::event!(
                Smtp(SmtpEvent::InvalidCommand),
                SpanId = self.data.session_id,
                Details = "RCPT used after BDAT",
            );
            return self
                .write(b"503 5.5.1 RCPT is not allowed after BDAT.\r\n")
                .await;
        } else if std::cmp::min(self.data.rcpt_to.len(), self.data.rcpt_oks) >= self.params.rcpt_max
        {
            trc::event!(
                Smtp(SmtpEvent::TooManyRecipients),
                SpanId = self.data.session_id,
                Limit = self.params.rcpt_max,
            );
            return self.write(b"455 4.5.3 Too many recipients.\r\n").await;
        }

        // Verify parameters
        if ((to.flags
            & (RCPT_NOTIFY_DELAY | RCPT_NOTIFY_NEVER | RCPT_NOTIFY_SUCCESS | RCPT_NOTIFY_FAILURE)
            != 0)
            || to.orcpt.is_some())
            && !self.params.rcpt_dsn
        {
            trc::event!(Smtp(SmtpEvent::DsnDisabled), SpanId = self.data.session_id,);
            return self
                .write(b"501 5.5.4 DSN extension has been disabled.\r\n")
                .await;
        }

        if to.address.is_empty() {
            trc::event!(
                Smtp(SmtpEvent::InvalidRecipientAddress),
                SpanId = self.data.session_id,
            );
            return self
                .write(b"501 5.1.3 Bad destination mailbox address syntax.\r\n")
                .await;
        }

        // Build RCPT
        let default_domain = &self.server.core.email.default_domain_name;
        let received: Box<str> = to.address.as_ref().into();
        let address = if to.address.eq_ignore_ascii_case(POSTMASTER) && !default_domain.is_empty() {
            format!("{POSTMASTER}@{default_domain}")
        } else {
            to.address.into_owned()
        };
        let address_lcase = address.to_lowercase_address(true);
        let rcpt = SessionAddress {
            domain: address_lcase.domain_part().into(),
            address_lcase,
            address,
            flags: to.flags,
            dsn_info: to.orcpt.map(|e| e.into_owned()),
            received,
        };

        if self.data.rcpt_to.contains(&rcpt) {
            trc::event!(
                Smtp(SmtpEvent::RcptToDuplicate),
                SpanId = self.data.session_id,
                To = rcpt.address_lcase,
            );
            self.data.rcpt_oks += 1;
            return self.write(b"250 2.1.5 OK\r\n").await;
        }
        self.data.rcpt_to.push(rcpt);

        // Address rewriting and Sieve filtering
        let rcpt_config = &self.server.core.smtp.session.rcpt;
        let rcpt_script = self
            .eval_if::<String>(&rcpt_config.script)
            .await
            .and_then(|name| {
                self.server
                    .get_trusted_sieve_script(&name, self.data.session_id)
                    .map(|s| (s, name))
            });

        let session_config = &self.server.core.smtp.session;
        if rcpt_script.is_some()
            || !rcpt_config.rewrite.is_empty()
            || session_config
                .milters
                .iter()
                .any(|m| m.run_on_stage.contains(&Stage::Rcpt))
            || session_config
                .hooks
                .iter()
                .any(|h| h.run_on_stage.contains(&Stage::Rcpt))
        {
            let received = self
                .data
                .rcpt_to
                .last()
                .map(|rcpt| rcpt.address_lcase.clone())
                .unwrap_or_default();

            // Sieve filtering
            if let Some((script, script_id)) = rcpt_script {
                match self
                    .run_script(script_id, script, self.build_script_parameters("rcpt"))
                    .await
                {
                    ScriptResult::Accept { modifications, .. } if !modifications.is_empty() => {
                        for modification in modifications {
                            if let ScriptModification::SetEnvelope { name, value } = modification {
                                self.data.apply_envelope_modification(name, value);
                            }
                        }
                    }
                    ScriptResult::Reject(message) => {
                        self.data.rcpt_to.pop();
                        return self.write(message.as_bytes()).await;
                    }
                    _ => (),
                }
            }

            // Milter filtering
            if let Err(message) = self.run_milters(Stage::Rcpt, None, None).await {
                return self.drop_filtered_recipient(message).await;
            }

            // MTAHook filtering
            if let Err(message) = self.run_mta_hooks(Stage::Rcpt, None, None).await {
                return self.drop_filtered_recipient(message).await;
            }

            // Address rewriting
            if let Some(new_address) = self.eval_if::<String>(&rcpt_config.rewrite).await {
                let rcpt = self.data.rcpt_to.last_mut().unwrap();

                trc::event!(
                    Smtp(SmtpEvent::RcptToRewritten),
                    SpanId = self.data.session_id,
                    Address = rcpt.address_lcase.clone(),
                    To = new_address.clone(),
                );

                if new_address.contains('@') {
                    rcpt.address_lcase = new_address.to_lowercase_address(true);
                    rcpt.domain = rcpt.address_lcase.domain_part().into();
                    rcpt.address = new_address;
                }
            }

            if let Some(rcpt) = self.data.rcpt_to.last_mut()
                && rcpt.address_lcase != received
            {
                rcpt.mark_rewritten(received);
            }

            // Check for duplicates
            let (rcpt, previous) = self.data.rcpt_to.split_last().unwrap();
            if previous.contains(rcpt) {
                trc::event!(
                    Smtp(SmtpEvent::RcptToDuplicate),
                    SpanId = self.data.session_id,
                    To = rcpt.address_lcase.clone(),
                );
                self.data.rcpt_to.pop();
                self.data.rcpt_oks += 1;
                return self.write(b"250 2.1.5 OK\r\n").await;
            }
        }

        // Verify address
        let rcpt = self.data.rcpt_to.last().unwrap();
        let mut rcpt_members = None;

        match self
            .server
            .rcpt_resolve(&rcpt.address_lcase, true, self.data.session_id)
            .await
        {
            Ok(RcptResolution::Accept) => {}
            Ok(RcptResolution::Rewrite(address)) => {
                let orig_addr = self.data.rcpt_to.pop().unwrap();
                let mut new_addr = SessionAddress::new(address);

                if !self.data.rcpt_to.contains(&new_addr) {
                    new_addr.flags = orig_addr.flags;
                    new_addr.dsn_info = orig_addr.dsn_info;
                    new_addr.received = orig_addr.received;
                    new_addr.mark_rewritten(orig_addr.address_lcase);
                    self.data.rcpt_to.push(new_addr);
                } else {
                    trc::event!(
                        Smtp(SmtpEvent::RcptToDuplicate),
                        SpanId = self.data.session_id,
                        To = new_addr.address_lcase.clone(),
                    );
                    self.data.rcpt_oks += 1;
                    return self.write(b"250 2.1.5 OK\r\n").await;
                }
            }
            Ok(RcptResolution::Expand(members)) => {
                rcpt_members = Some(members);
            }
            Ok(RcptResolution::UnknownRecipient) => {
                trc::event!(
                    Smtp(SmtpEvent::MailboxDoesNotExist),
                    SpanId = self.data.session_id,
                    To = rcpt.address_lcase.clone(),
                );

                let rcpt_to = self.data.rcpt_to.pop().unwrap().address_lcase;
                return self
                    .rcpt_error(b"550 5.1.1 Mailbox does not exist.\r\n", rcpt_to)
                    .await;
            }
            Ok(RcptResolution::UnknownDomain) => {
                if !self.eval_if(&rcpt_config.relay).await.unwrap_or(false) {
                    trc::event!(
                        Smtp(SmtpEvent::RelayNotAllowed),
                        SpanId = self.data.session_id,
                        To = rcpt.address_lcase.clone(),
                    );

                    let rcpt_to = self.data.rcpt_to.pop().unwrap().address_lcase;
                    return self
                        .rcpt_error(b"550 5.7.1 Relay not allowed.\r\n", rcpt_to)
                        .await;
                }
            }
            Err(err) => {
                trc::error!(
                    err.span_id(self.data.session_id)
                        .caused_by(trc::location!())
                        .details("Failed to verify address.")
                );

                self.data.rcpt_to.pop();
                return self
                    .write(b"451 4.4.3 Unable to verify address at this time.\r\n")
                    .await;
            }
        }

        if self.is_allowed().await {
            // Greylist
            if let Some(greylist_duration) = self
                .server
                .core
                .spam
                .grey_list_expiry
                .filter(|_| self.data.authenticated_as.is_none())
            {
                let from_addr = self
                    .data
                    .mail_from
                    .as_ref()
                    .unwrap()
                    .address_lcase
                    .as_bytes();
                let to_addr = self.data.rcpt_to.last().unwrap().address_lcase.as_bytes();
                let mut hasher = blake3::Hasher::new();
                hasher.update(&(from_addr.len() as u64).to_be_bytes());
                hasher.update(from_addr);
                hasher.update(to_addr);
                let mut key = Vec::with_capacity(blake3::OUT_LEN + 1);
                key.push(KV_GREYLIST);
                key.extend_from_slice(hasher.finalize().as_bytes());

                match self
                    .server
                    .in_memory_store()
                    .key_exists(key.as_slice())
                    .await
                {
                    Ok(true) => (),
                    Ok(false) => {
                        match self
                            .server
                            .in_memory_store()
                            .key_set(KeyValue::new(key, vec![]).expires(greylist_duration))
                            .await
                        {
                            Ok(_) => {
                                let rcpt = self.data.rcpt_to.pop().unwrap();

                                trc::event!(
                                    Smtp(SmtpEvent::RcptToGreylisted),
                                    SpanId = self.data.session_id,
                                    To = rcpt.address_lcase,
                                );

                                return self
                                    .write(
                                        concat!(
                                            "452 4.2.2 Greylisted, please try ",
                                            "again in a few moments.\r\n"
                                        )
                                        .as_bytes(),
                                    )
                                    .await;
                            }
                            Err(err) => {
                                trc::error!(
                                    err.span_id(self.data.session_id)
                                        .caused_by(trc::location!())
                                        .details("Failed to set greylist.")
                                );
                            }
                        }
                    }
                    Err(err) => {
                        trc::error!(
                            err.span_id(self.data.session_id)
                                .caused_by(trc::location!())
                                .details("Failed to check greylist.")
                        );
                    }
                }
            }

            trc::event!(
                Smtp(SmtpEvent::RcptTo),
                SpanId = self.data.session_id,
                To = self.data.rcpt_to.last().unwrap().address_lcase.clone(),
            );
        } else {
            trc::event!(
                Smtp(SmtpEvent::RateLimitExceeded),
                SpanId = self.data.session_id,
                To = self.data.rcpt_to.last().unwrap().address_lcase.clone(),
            );

            self.data.rcpt_to.pop();
            return self
                .write(b"452 4.4.5 Rate limit exceeded, try again later.\r\n")
                .await;
        }

        // Expand list
        if let Some(members) = rcpt_members {
            let list_addr = self.data.rcpt_to.pop().unwrap();
            let list_received = if list_addr.flags & RCPT_REWRITTEN != 0 {
                list_addr.orig_address()
            } else {
                list_addr.address_lcase.as_str()
            };
            let mut expanded = Vec::with_capacity(members.len());
            for member in members.as_ref() {
                let member_lcase = member.to_lowercase();
                let is_local = match self
                    .server
                    .account_id_from_email(&member_lcase, false)
                    .await
                {
                    Ok(account_id) => account_id.is_some(),
                    Err(err) => {
                        trc::error!(
                            err.span_id(self.data.session_id)
                                .caused_by(trc::location!())
                                .details("Failed to look up mailing list member.")
                                .ctx(trc::Key::To, CompactString::from(member.as_ref()))
                        );
                        false
                    }
                };

                let rewritten = if is_local {
                    None
                } else {
                    match self
                        .server
                        .rcpt_resolve(&member_lcase, false, self.data.session_id)
                        .await
                    {
                        Ok(RcptResolution::Rewrite(address)) => Some(address),
                        Ok(_) => None,
                        Err(err) => {
                            trc::error!(
                                err.span_id(self.data.session_id)
                                    .caused_by(trc::location!())
                                    .details("Failed to resolve mailing list member.")
                                    .ctx(trc::Key::To, CompactString::from(member.as_ref()))
                            );
                            None
                        }
                    }
                };

                let mut member_addr = match rewritten {
                    Some(address) => SessionAddress::new(address),
                    None => SessionAddress::with_lcase(member.to_string(), member_lcase),
                };
                if member_addr != list_addr {
                    member_addr.dsn_info = Some(list_received.to_string());
                    member_addr.received = list_addr.received.clone();
                    member_addr.flags =
                        (list_addr.flags & !RCPT_NOTIFY_MASK) | RCPT_NOTIFY_NEVER | RCPT_REWRITTEN;
                    expanded.push(member_addr);
                }
            }

            if expanded.is_empty() {
                trc::event!(
                    Smtp(SmtpEvent::MailboxDoesNotExist),
                    SpanId = self.data.session_id,
                    To = list_addr.address_lcase.clone(),
                );

                return self
                    .rcpt_error(
                        b"550 5.1.1 Mailbox does not exist.\r\n",
                        list_addr.address_lcase,
                    )
                    .await;
            }

            if self.data.rcpt_to.len() + expanded.len() <= LINEAR_DEDUP_MAX {
                for member_addr in expanded {
                    if !self.data.rcpt_to.contains(&member_addr) {
                        self.data.rcpt_to.push(member_addr);
                    }
                }
            } else {
                let mut envelope: AHashSet<&str> =
                    AHashSet::with_capacity(self.data.rcpt_to.len() + expanded.len());
                envelope.extend(
                    self.data
                        .rcpt_to
                        .iter()
                        .map(|rcpt| rcpt.address_lcase.as_str()),
                );
                let mut is_new = Vec::with_capacity(expanded.len());
                is_new.extend(
                    expanded
                        .iter()
                        .map(|member_addr| envelope.insert(member_addr.address_lcase.as_str())),
                );
                self.data.rcpt_to.extend(
                    expanded
                        .into_iter()
                        .zip(is_new)
                        .filter_map(|(member_addr, is_new)| is_new.then_some(member_addr)),
                );
            }
        }

        self.data.rcpt_oks += 1;
        self.write(b"250 2.1.5 OK\r\n").await
    }

    async fn drop_filtered_recipient(&mut self, response: FilterResponse) -> Result<(), ()> {
        self.data.rcpt_to.pop();
        if response.is_accepted() {
            self.data.rcpt_oks += 1;
        }
        self.write_filter_response(response).await
    }

    async fn rcpt_error(&mut self, response: &[u8], rcpt: String) -> Result<(), ()> {
        tokio::time::sleep(self.params.rcpt_errors_wait).await;
        self.data.rcpt_errors += 1;
        let has_too_many_errors = self.data.rcpt_errors >= self.params.rcpt_errors_max;

        match self.server.is_rcpt_fail2banned(self.data.remote_ip).await {
            Ok(true) => {
                trc::event!(
                    Security(SecurityEvent::AbuseBan),
                    SpanId = self.data.session_id,
                    RemoteIp = self.data.remote_ip,
                    To = rcpt,
                );
            }
            Ok(false) => {
                if has_too_many_errors {
                    trc::event!(
                        Smtp(SmtpEvent::TooManyInvalidRcpt),
                        SpanId = self.data.session_id,
                        Limit = self.params.rcpt_errors_max,
                        To = rcpt,
                    );
                }
            }
            Err(err) => {
                trc::error!(
                    err.span_id(self.data.session_id)
                        .caused_by(trc::location!())
                        .details("Failed to check if IP should be banned.")
                );
            }
        }

        if !has_too_many_errors {
            self.write(response).await
        } else {
            self.write(b"451 4.3.0 Too many errors, disconnecting.\r\n")
                .await?;
            Err(())
        }
    }
}
