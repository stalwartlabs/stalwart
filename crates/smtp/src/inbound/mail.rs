/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    core::{Session, SessionAddress},
    scripts::ScriptResult,
};
use common::{config::smtp::session::Stage, network::SessionStream, scripts::ScriptModification};
use compact_str::CompactString;
use mail_auth::{IprevOutput, IprevResult, SpfOutput, SpfResult, spf::verify::SpfParameters};
use mail_parser::DateTime;
use registry::schema::structs::Rate;
use smtp_proto::{
    MAIL_BODY_BINARYMIME, MAIL_BY_NOTIFY, MAIL_BY_RETURN, MAIL_REQUIRETLS, MAIL_RET_FULL,
    MAIL_RET_HDRS, MailFrom, MtPriority,
};
use std::{
    borrow::Cow,
    time::{Duration, Instant, SystemTime},
};
use trc::SmtpEvent;
use utils::DomainPart;

impl<T: SessionStream> Session<T> {
    pub async fn handle_mail_from(&mut self, from: MailFrom<Cow<'_, str>>) -> Result<(), ()> {
        self.assert_session_access().await?;

        if self.data.helo_domain.is_empty()
            && (self.params.ehlo_require
                || self.params.spf_ehlo.verify()
                || self.params.spf_mail_from.verify())
        {
            trc::event!(
                Smtp(SmtpEvent::DidNotSayEhlo),
                SpanId = self.data.session_id,
            );

            return self
                .write(b"503 5.5.1 Polite people say EHLO first.\r\n")
                .await;
        } else if self.data.mail_from.is_some() {
            trc::event!(
                Smtp(SmtpEvent::MultipleMailFrom),
                SpanId = self.data.session_id,
            );

            return self
                .write(b"503 5.5.1 Multiple MAIL commands not allowed.\r\n")
                .await;
        } else if self.params.auth_require && !self.is_authenticated() {
            trc::event!(
                Smtp(SmtpEvent::MailFromUnauthenticated),
                SpanId = self.data.session_id,
            );

            return self
                .write(b"503 5.5.1 You must authenticate first.\r\n")
                .await;
        } else if self.data.iprev.is_none() && self.params.iprev.verify() {
            let time = Instant::now();
            let iprev = self
                .server
                .core
                .smtp
                .resolvers
                .dns
                .verify_iprev(
                    self.server
                        .inner
                        .cache
                        .build_auth_parameters(self.data.remote_ip),
                )
                .await;

            trc::event!(
                Smtp(if matches!(iprev.result(), IprevResult::Pass) {
                    SmtpEvent::IprevPass
                } else {
                    SmtpEvent::IprevFail
                }),
                SpanId = self.data.session_id,
                Domain = self.data.helo_domain.clone(),
                Result = trc::Error::from(&iprev),
                Elapsed = time.elapsed(),
            );

            self.data.iprev = iprev.into();
        }

        // In strict mode reject messages from hosts that fail the reverse DNS lookup check
        if self.params.iprev.is_strict()
            && !matches!(
                &self.data.iprev,
                Some(IprevOutput {
                    result: IprevResult::Pass,
                    ..
                })
            )
        {
            let message = if matches!(
                &self.data.iprev,
                Some(IprevOutput {
                    result: IprevResult::TempError(_),
                    ..
                })
            ) {
                &b"451 4.7.25 Temporary error validating reverse DNS.\r\n"[..]
            } else {
                &b"550 5.7.25 Reverse DNS validation failed.\r\n"[..]
            };

            return self.write(message).await;
        }

        let (address, address_lcase, domain) = if !from.address.is_empty() {
            let address_lcase = from.address.to_lowercase_address(true);
            let domain = address_lcase.domain_part().into();
            (from.address.into_owned(), address_lcase, domain)
        } else {
            (String::new(), String::new(), String::new())
        };

        let has_dsn = from.env_id.is_some() || from.flags & (MAIL_RET_FULL | MAIL_RET_HDRS) != 0;
        self.data.message_size = from.size;
        self.data.rcpt_oks = 0;
        self.data.priority = 0;
        self.data.delivery_by = 0;
        self.data.future_release = 0;
        self.data.mail_from = SessionAddress {
            received: address.as_str().into(),
            address,
            address_lcase,
            domain,
            flags: from.flags,
            dsn_info: from.env_id.map(|e| e.into_owned()),
        }
        .into();

        // Check whether the address is allowed
        if !self
            .eval_if::<bool>(&self.server.core.smtp.session.mail.is_allowed)
            .await
            .unwrap_or(true)
        {
            let mail_from = self.data.mail_from.take().unwrap();
            trc::event!(
                Smtp(SmtpEvent::MailFromNotAllowed),
                From = mail_from.address_lcase,
                SpanId = self.data.session_id,
            );
            return self
                .write(b"550 5.7.1 Sender address not allowed.\r\n")
                .await;
        }

        // Sieve filtering
        if let Some((script, script_id)) = self
            .eval_if::<String>(&self.server.core.smtp.session.mail.script)
            .await
            .and_then(|name| {
                self.server
                    .get_trusted_sieve_script(&name, self.data.session_id)
                    .map(|s| (s, name))
            })
        {
            match self
                .run_script(script_id, script, self.build_script_parameters("mail"))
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
                    self.data.mail_from = None;
                    return self.write(message.as_bytes()).await;
                }
                _ => (),
            }
        }

        // Milter filtering
        if let Err(message) = self.run_milters(Stage::Mail, None, None).await {
            self.data.mail_from = None;
            return self.write_filter_response(message).await;
        }

        // MTAHook filtering
        if let Err(message) = self.run_mta_hooks(Stage::Mail, None, None).await {
            self.data.mail_from = None;
            return self.write_filter_response(message).await;
        }

        // Address rewriting
        if let Some(new_address) = self
            .eval_if::<String>(&self.server.core.smtp.session.mail.rewrite)
            .await
        {
            let mail_from = self.data.mail_from.as_mut().unwrap();

            trc::event!(
                Smtp(SmtpEvent::MailFromRewritten),
                SpanId = self.data.session_id,
                Address = mail_from.address_lcase.clone(),
                From = new_address.clone(),
            );

            if new_address.contains('@') {
                mail_from.address_lcase = new_address.to_lowercase_address(true);
                mail_from.domain = mail_from.address_lcase.domain_part().into();
                mail_from.address = new_address;
            } else if new_address.is_empty() {
                mail_from.address_lcase.clear();
                mail_from.domain.clear();
                mail_from.address.clear();
            }
        }

        // Make sure that the authenticated user is allowed to send from this address
        let must_match_sender = self.is_authenticated()
            && self
                .eval_if(&self.server.core.smtp.session.auth.must_match_sender)
                .await
                .unwrap_or(true);
        if must_match_sender && let Err(err) = self.refresh_authenticated_as().await {
            trc::error!(
                err.span_id(self.data.session_id)
                    .caused_by(trc::location!())
                    .details("Failed to obtain the addresses of the account.")
            );
            self.data.mail_from = None;
            return self
                .write(b"451 4.4.3 Unable to verify address at this time.\r\n")
                .await;
        }
        match self.authenticated_as() {
            Some(authenticated_as) if must_match_sender => {
                let address_lcase = self.data.mail_from.as_ref().unwrap().address_lcase.as_str();
                let is_own_address = |address: &str| {
                    authenticated_as == address
                        || self.authenticated_emails().iter().any(|e| e == address)
                };
                let is_allowed = is_own_address(address_lcase)
                    || match self
                        .server
                        .sub_address_base(address_lcase, self.data.session_id)
                        .await
                    {
                        Ok(base) => base.is_some_and(|base| is_own_address(&base)),
                        Err(err) => {
                            trc::error!(
                                err.span_id(self.data.session_id)
                                    .caused_by(trc::location!())
                                    .details("Failed to resolve sender sub-address.")
                            );
                            self.data.mail_from = None;
                            return self
                                .write(b"451 4.4.3 Unable to verify address at this time.\r\n")
                                .await;
                        }
                    };
                if !is_allowed {
                    trc::event!(
                        Smtp(SmtpEvent::MailFromUnauthorized),
                        SpanId = self.data.session_id,
                        From = CompactString::from(address_lcase),
                        Address = [trc::Value::String(authenticated_as.into())]
                            .into_iter()
                            .chain(
                                self.authenticated_emails()
                                    .iter()
                                    .map(|e| trc::Value::String(e.into()))
                            )
                            .collect::<Vec<_>>()
                    );
                    self.data.mail_from = None;
                    return self
                        .write(b"501 5.5.4 You are not allowed to send from this address.\r\n")
                        .await;
                }
            }
            _ => (),
        }

        // Validate parameters
        let config = &self.server.core.smtp.session.extensions;
        let config_data = &self.server.core.smtp.session.data;
        if (from.flags & MAIL_REQUIRETLS) != 0 {
            let is_tls = self.stream.is_tls();
            if !is_tls || !self.eval_if(&config.requiretls).await.unwrap_or(true) {
                let (details, response): (_, &[u8]) = if is_tls {
                    (
                        "REQUIRETLS extension is disabled",
                        b"501 5.5.4 REQUIRETLS has been disabled.\r\n",
                    )
                } else {
                    (
                        "REQUIRETLS requested without TLS",
                        b"501 5.5.4 REQUIRETLS is only available over TLS.\r\n",
                    )
                };
                trc::event!(
                    Smtp(SmtpEvent::RequireTlsDisabled),
                    SpanId = self.data.session_id,
                    Details = details,
                );
                self.data.mail_from = None;
                return self.write(response).await;
            }
        }
        if (from.flags & MAIL_BODY_BINARYMIME) != 0 && !self.is_chunking_enabled().await {
            trc::event!(
                Smtp(SmtpEvent::UnsupportedParameter),
                SpanId = self.data.session_id,
                Value = "BODY=BINARYMIME",
            );
            self.data.mail_from = None;
            return self
                .write(b"501 5.5.4 BINARYMIME extension has been disabled.\r\n")
                .await;
        }
        if (from.flags & (MAIL_BY_NOTIFY | MAIL_BY_RETURN)) != 0 {
            if let Some(duration) = self.eval_if::<Duration>(&config.deliver_by).await {
                if from.by.checked_abs().unwrap_or(0) as u64 <= duration.as_secs()
                    && (from.by.is_positive() || (from.flags & MAIL_BY_NOTIFY) != 0)
                {
                    self.data.delivery_by = from.by;
                } else {
                    self.data.mail_from = None;

                    trc::event!(
                        Smtp(SmtpEvent::DeliverByInvalid),
                        SpanId = self.data.session_id,
                        Value = from.by,
                    );

                    return self
                        .write(
                            format!(
                                "501 5.5.4 BY parameter exceeds maximum of {} seconds.\r\n",
                                duration.as_secs()
                            )
                            .as_bytes(),
                        )
                        .await;
                }
            } else {
                trc::event!(
                    Smtp(SmtpEvent::DeliverByDisabled),
                    SpanId = self.data.session_id,
                );
                self.data.mail_from = None;
                return self
                    .write(b"501 5.5.4 DELIVERBY extension has been disabled.\r\n")
                    .await;
            }
        }
        if from.mt_priority != 0 {
            if self
                .eval_if::<MtPriority>(&config.mt_priority)
                .await
                .is_some()
            {
                if (-9..=9).contains(&from.mt_priority) {
                    self.data.priority = from.mt_priority as i16;
                } else {
                    trc::event!(
                        Smtp(SmtpEvent::MtPriorityInvalid),
                        SpanId = self.data.session_id,
                        Value = from.mt_priority,
                    );
                    self.data.mail_from = None;
                    return self.write(b"501 5.5.4 Invalid priority value.\r\n").await;
                }
            } else {
                trc::event!(
                    Smtp(SmtpEvent::MtPriorityDisabled),
                    SpanId = self.data.session_id,
                );
                self.data.mail_from = None;
                return self
                    .write(b"501 5.5.4 MT-PRIORITY extension has been disabled.\r\n")
                    .await;
            }
        }
        if from.size > 0 {
            let max_message_size = self
                .eval_if::<usize>(&config_data.max_message_size)
                .await
                .unwrap_or(25 * 1024 * 1024);

            if max_message_size > 0 && from.size > max_message_size {
                trc::event!(
                    Smtp(SmtpEvent::MessageTooLarge),
                    SpanId = self.data.session_id,
                    Size = from.size,
                    Limit = max_message_size,
                );

                self.data.mail_from = None;
                return self
                    .write(b"552 5.3.4 Message too big for system.\r\n")
                    .await;
            }
        }

        if from.hold_for != 0 || from.hold_until != 0 {
            if from.hold_for != 0 && from.hold_until != 0 {
                trc::event!(
                    Smtp(SmtpEvent::FutureReleaseInvalid),
                    SpanId = self.data.session_id,
                    Details = "Both HOLDFOR and HOLDUNTIL were specified",
                );
                self.data.mail_from = None;
                return self
                    .write(b"501 5.5.4 Only one of HOLDFOR or HOLDUNTIL may be specified.\r\n")
                    .await;
            }
            if let Some(max_hold) = self.eval_if::<Duration>(&config.future_release).await {
                let max_hold = max_hold.as_secs();
                let now = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let hold_for = if from.hold_for != 0 {
                    from.hold_for
                } else if from.hold_until > now {
                    from.hold_until - now
                } else {
                    trc::event!(
                        Smtp(SmtpEvent::FutureReleaseInvalid),
                        SpanId = self.data.session_id,
                        Value = from.hold_until,
                    );
                    self.data.mail_from = None;
                    return self
                        .write(b"501 5.5.4 HOLDUNTIL must be a date and time in the future.\r\n")
                        .await;
                };
                if hold_for <= max_hold {
                    self.data.future_release = hold_for;
                } else {
                    trc::event!(
                        Smtp(SmtpEvent::FutureReleaseInvalid),
                        SpanId = self.data.session_id,
                        Value = hold_for,
                    );
                    self.data.mail_from = None;
                    let response = if from.hold_for != 0 {
                        format!(
                            "501 5.5.4 Requested hold time exceeds maximum of {max_hold} seconds.\r\n"
                        )
                    } else {
                        format!(
                            "501 5.5.4 Requested release time exceeds maximum of {}.\r\n",
                            DateTime::from_timestamp((now + max_hold) as i64).to_rfc3339()
                        )
                    };
                    return self.write(response.as_bytes()).await;
                }
            } else {
                trc::event!(
                    Smtp(SmtpEvent::FutureReleaseDisabled),
                    SpanId = self.data.session_id,
                );
                self.data.mail_from = None;
                return self
                    .write(b"501 5.5.4 FUTURERELEASE extension has been disabled.\r\n")
                    .await;
            }
        }
        if has_dsn && !self.eval_if(&config.dsn).await.unwrap_or(false) {
            trc::event!(Smtp(SmtpEvent::DsnDisabled), SpanId = self.data.session_id,);
            self.data.mail_from = None;
            return self
                .write(b"501 5.5.4 DSN extension has been disabled.\r\n")
                .await;
        }

        if self.is_allowed().await {
            // Verify SPF
            if self.params.spf_mail_from.verify() {
                let time = Instant::now();
                let mail_from = self.data.mail_from.as_ref().unwrap();
                let spf_output = if !mail_from.address.is_empty() {
                    self.server
                        .core
                        .smtp
                        .resolvers
                        .dns
                        .check_host(self.server.inner.cache.build_auth_parameters(
                            SpfParameters::new(
                                self.data.remote_ip,
                                &mail_from.domain,
                                &self.data.helo_domain,
                                &self.hostname,
                                &mail_from.address_lcase,
                            ),
                        ))
                        .await
                } else {
                    self.server
                        .core
                        .smtp
                        .resolvers
                        .dns
                        .check_host(self.server.inner.cache.build_auth_parameters(
                            SpfParameters::new(
                                self.data.remote_ip,
                                &self.data.helo_domain,
                                &self.data.helo_domain,
                                &self.hostname,
                                &format!("postmaster@{}", self.data.helo_domain),
                            ),
                        ))
                        .await
                };

                trc::event!(
                    Smtp(if matches!(spf_output.result(), SpfResult::Pass) {
                        SmtpEvent::SpfFromPass
                    } else {
                        SmtpEvent::SpfFromFail
                    }),
                    SpanId = self.data.session_id,
                    Domain = self.data.helo_domain.clone(),
                    From = CompactString::from(if !mail_from.address.is_empty() {
                        mail_from.address.as_str()
                    } else {
                        "<>"
                    }),
                    Result = trc::Error::from(&spf_output),
                    Elapsed = time.elapsed(),
                );

                if self
                    .handle_spf(&spf_output, self.params.spf_mail_from.is_strict())
                    .await?
                {
                    self.data.spf_mail_from = spf_output.into();
                } else {
                    self.data.mail_from = None;
                    return Ok(());
                }
            }

            trc::event!(
                Smtp(SmtpEvent::MailFrom),
                SpanId = self.data.session_id,
                From = self.data.mail_from.as_ref().unwrap().address_lcase.clone(),
            );

            self.eval_rcpt_params().await;
            self.write(b"250 2.1.0 OK\r\n").await
        } else {
            trc::event!(
                Smtp(SmtpEvent::RateLimitExceeded),
                SpanId = self.data.session_id,
                From = self.data.mail_from.as_ref().unwrap().address_lcase.clone(),
            );

            self.data.mail_from = None;
            self.write(b"452 4.4.5 Rate limit exceeded, try again later.\r\n")
                .await
        }
    }

    pub async fn handle_spf(&mut self, spf_output: &SpfOutput, strict: bool) -> Result<bool, ()> {
        let result = match spf_output.result() {
            SpfResult::Pass => true,
            SpfResult::TempError if strict => {
                self.write(b"451 4.7.24 Temporary SPF validation error.\r\n")
                    .await?;
                false
            }
            result => {
                if strict {
                    self.write(
                        format!("550 5.7.23 SPF validation failed, status: {result}.\r\n")
                            .as_bytes(),
                    )
                    .await?;
                    false
                } else {
                    true
                }
            }
        };

        // Send report
        if let (Some(recipient), Some(rate)) = (
            spf_output.report_address(),
            self.eval_if::<Rate>(&self.server.core.smtp.report.spf.send)
                .await,
        ) {
            // Do not send SPF auth failures to local domains, as they are likely relay attempts (which are blocked later on)
            match self.server.domain(recipient.domain_part()).await {
                Ok(Some(_)) => return Ok(result),
                Ok(None) => (),
                Err(err) => {
                    trc::error!(
                        err.caused_by(trc::location!())
                            .span_id(self.data.session_id)
                            .details("Failed to lookup local domain")
                    );
                }
            }

            self.send_spf_report(recipient, &rate, !result, spf_output)
                .await;
        }

        Ok(result)
    }
}
