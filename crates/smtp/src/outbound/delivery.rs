/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{NextHop, lookup::ToNextHop, mta_sts, session::SessionParams};
use crate::outbound::DeliveryResult;
use crate::outbound::client::{
    SmtpClient, from_error_details, from_error_status, from_mail_send_error,
};
use crate::outbound::dane::dnssec::{DnssecStatus, TlsaLookup, TlsaResult};
use crate::outbound::lookup::{DnsLookup, SourceIp};
use crate::outbound::mta_sts::lookup::MtaStsLookup;
use crate::outbound::mta_sts::verify::VerifyPolicy;
use crate::outbound::{client::StartTlsResult, dane::verify::TlsaVerify};
use crate::queue::dsn::{DsnStatus, SendDsn};
use crate::queue::lease::{FinalWrite, QueueLease};
use crate::queue::spool::{DSN_RETRY, EventLock, SmtpSpool};
use crate::queue::throttle::IsAllowed;
use crate::queue::{
    Error, FROM_REPORT, FROM_TLS_REPORT, HostResponse, Message, MessageWrapper, Metadata,
    QueueEnvelope, QueuedMessage, RecipientBlob, Status, eval_strategy,
};
use crate::reporting::send::MtaReportSend;
use crate::{queue::ErrorDetails, reporting::tls::TlsRptOptions};
use ahash::AHashMap;
use common::config::smtp::queue::RoutingStrategy;
use common::config::smtp::resolver::MtaStsFailureKind;
use common::config::{server::ServerProtocol, smtp::report::AggregateFrequency};
use common::ipc::{PolicyType, QueueEvent, QueueEventStatus, TlsEvent};
use common::{Server, expr::Bump};
use compact_str::{CompactString, ToCompactString, format_compact};
use mail_auth::RecordSet;
use mail_auth::mta_sts::TlsRptRecord;
use smtp_proto::MAIL_REQUIRETLS;
use smtp_report::tlsrpt::{FailureDetails, FailureType};
use std::sync::Arc;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Instant,
};
use store::write::{BatchBuilder, QueueClass, ValueClass, now};
use tokio::sync::OnceCell;
use trc::{DaneEvent, DeliveryEvent, MtaStsEvent, ServerEvent, TlsRptEvent};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum RcptCopy<'x> {
    Headers(&'x [u8]),
    Blob(&'x RecipientBlob),
}

impl QueuedMessage {
    pub fn try_deliver(self, server: Server) {
        #[cfg(stalwart_tests)]
        let probe_started = crate::queue::probe::DispatchProbe::dispatched();

        tokio::spawn(async move {
            // Lock queue event
            let queue_id = self.queue_id;
            let locked_at = Instant::now();
            let status = match server.try_lock_event(queue_id, self.queue_name).await {
                EventLock::Acquired => match server
                    .read_message_archive_fresh(queue_id)
                    .await
                    .and_then(|archive| {
                        archive
                            .map(|archive| {
                                archive.deserialize::<Message>().map(|message| {
                                    (
                                        MessageWrapper::new(message, queue_id, self.queue_name),
                                        archive.version,
                                    )
                                })
                            })
                            .transpose()
                    }) {
                    Ok(Some((mut message, version))) => {
                        // Generate span id
                        message.span_id = server.inner.data.span_id_gen.generate();
                        let span_id = message.span_id;

                        trc::event!(
                            Delivery(DeliveryEvent::AttemptStart),
                            SpanId = message.span_id,
                            QueueId = message.queue_id,
                            QueueName = message.queue_name.to_compact_string(),
                            From = if !message.message.return_path.is_empty() {
                                trc::Value::String(message.message.return_path.as_ref().into())
                            } else {
                                trc::Value::String("<>".into())
                            },
                            To = message
                                .message
                                .recipients
                                .iter()
                                .filter_map(|r| {
                                    if matches!(
                                        r.status,
                                        Status::Scheduled | Status::TemporaryFailure(_)
                                    ) && r.queue == message.queue_name
                                    {
                                        Some(trc::Value::String(r.address().into()))
                                    } else {
                                        None
                                    }
                                })
                                .collect::<Vec<_>>(),
                            Size = message.message.size,
                            Total = message.message.recipients.len(),
                        );

                        // Attempt delivery
                        let start_time = Instant::now();
                        let queue_event = self
                            .deliver_task(
                                server.clone(),
                                message,
                                QueueLease::new(locked_at, version),
                            )
                            .await;

                        trc::event!(
                            Delivery(DeliveryEvent::AttemptEnd),
                            SpanId = span_id,
                            Elapsed = start_time.elapsed(),
                        );

                        if !matches!(queue_event, QueueEventStatus::Locked) {
                            server.unlock_event(queue_id, self.queue_name).await;
                        }

                        queue_event
                    }
                    Ok(None) => {
                        // Message no longer exists, delete queue event.
                        let mut batch = BatchBuilder::new();
                        batch.clear(ValueClass::Queue(QueueClass::MessageEvent(
                            store::write::QueueEvent {
                                due: self.due,
                                queue_id: self.queue_id,
                                queue_name: self.queue_name.into_inner(),
                            },
                        )));

                        if let Err(err) = server.store().write_batch(&mut batch).await {
                            trc::error!(
                                err.details("Failed to delete queue event.")
                                    .caused_by(trc::location!())
                            );
                        }

                        // Unlock event
                        server.unlock_event(queue_id, self.queue_name).await;

                        QueueEventStatus::Completed
                    }
                    Err(err) => {
                        trc::error!(
                            err.details("Failed to read message.")
                                .ctx(trc::Key::QueueId, queue_id)
                                .caused_by(trc::location!())
                        );

                        server.unlock_event(queue_id, self.queue_name).await;

                        QueueEventStatus::Failed
                    }
                },
                EventLock::Held => QueueEventStatus::Locked,
                EventLock::Failed => QueueEventStatus::Failed,
            };

            #[cfg(stalwart_tests)]
            crate::queue::probe::DispatchProbe::completed(probe_started);

            // Notify queue manager
            if server
                .inner
                .ipc
                .queue_tx
                .send(QueueEvent::WorkerDone {
                    queue_id,
                    queue_name: self.queue_name,
                    status,
                })
                .await
                .is_err()
            {
                trc::event!(
                    Server(ServerEvent::ThreadError),
                    Reason = "Channel closed.",
                    CausedBy = trc::location!(),
                );
            }
        });
    }

    #[allow(clippy::type_complexity)]
    async fn deliver_task(
        self,
        server: Server,
        mut message: MessageWrapper,
        lease: QueueLease,
    ) -> QueueEventStatus {
        // Check that the message still has recipients to be delivered
        let has_pending_delivery = message.has_pending_delivery();
        let span_id = message.span_id;

        // Send any due Delivery Status Notifications
        let dsn_status = server.send_dsn(&mut message).await;

        match has_pending_delivery {
            PendingDelivery::Yes(true)
                if message
                    .message
                    .next_delivery_event(self.queue_name.into())
                    .is_some_and(|due| due <= now()) => {}
            PendingDelivery::No if dsn_status == DsnStatus::Completed => {
                trc::event!(
                    Delivery(DeliveryEvent::Completed),
                    SpanId = span_id,
                    Elapsed = trc::Value::Duration((now() - message.message.created) * 1000)
                );

                // All message recipients expired, do not re-queue.
                if message
                    .remove_with_lease(&server, self.due.into(), &lease)
                    .await
                    == FinalWrite::Pending
                {
                    return QueueEventStatus::Locked;
                }

                return QueueEventStatus::Completed;
            }
            PendingDelivery::No => {
                if message
                    .save_changes_with_lease(
                        &server,
                        self.due.into(),
                        Some(now() + DSN_RETRY),
                        &lease,
                    )
                    .await
                    == FinalWrite::Pending
                {
                    return QueueEventStatus::Locked;
                }
                return QueueEventStatus::Deferred;
            }
            _ => {
                // Re-queue the message if its not yet due for delivery
                if message
                    .save_changes_with_lease(&server, self.due.into(), None, &lease)
                    .await
                    == FinalWrite::Pending
                {
                    return QueueEventStatus::Locked;
                }
                return QueueEventStatus::Deferred;
            }
        }

        // Throttle sender
        for throttle in &server.core.smtp.queue.outbound_limiters.sender {
            if let Err(retry_at) = server.is_allowed(throttle, &message, message.span_id).await {
                trc::event!(
                    Delivery(DeliveryEvent::RateLimitExceeded),
                    Name = throttle.id.to_compact_string(),
                    SpanId = span_id,
                    NextRetry = trc::Value::Timestamp(retry_at)
                );

                let now = now();
                for rcpt in message.message.recipients.iter_mut() {
                    if matches!(
                        &rcpt.status,
                        Status::Scheduled | Status::TemporaryFailure(_)
                    ) && rcpt.retry.due <= now
                        && rcpt.queue == message.queue_name
                    {
                        rcpt.retry.due = retry_at;
                        rcpt.status = Status::TemporaryFailure(Box::new(ErrorDetails {
                            entity: "localhost".into(),
                            details: Error::RateLimited,
                        }));
                    }
                }

                if message
                    .save_changes_with_lease(&server, self.due.into(), None, &lease)
                    .await
                    == FinalWrite::Pending
                {
                    return QueueEventStatus::Locked;
                }

                return QueueEventStatus::Deferred;
            }
        }

        // Group recipients by route
        let queue_config = &server.core.smtp.queue;
        let now_ = now();
        let mut arena = Bump::new();
        let mut routes: AHashMap<(&str, &RoutingStrategy, Option<RcptCopy>), Vec<usize>> =
            AHashMap::new();
        let mut default_copy = None;
        let mut rcpt_copies: Vec<Option<RcptCopy>> = Vec::new();
        for metadata in message.message.metadata.iter() {
            let (rcpt_idx, copy) = match metadata {
                Metadata::Blob(blob) => (blob.rcpt_idx, RcptCopy::Blob(blob)),
                Metadata::Headers {
                    value,
                    id: u64::MAX,
                } => {
                    default_copy.get_or_insert(RcptCopy::Headers(value));
                    continue;
                }
                Metadata::Headers { value, id } => (*id, RcptCopy::Headers(value)),
                _ => continue,
            };
            if rcpt_copies.is_empty() {
                rcpt_copies.resize(message.message.recipients.len(), None);
            }
            if let Some(slot) = usize::try_from(rcpt_idx)
                .ok()
                .and_then(|idx| rcpt_copies.get_mut(idx))
                && (slot.is_none() || matches!(copy, RcptCopy::Blob(_)))
            {
                *slot = Some(copy);
            }
        }
        for (rcpt_idx, rcpt) in message.message.recipients.iter().enumerate() {
            if matches!(
                &rcpt.status,
                Status::Scheduled | Status::TemporaryFailure(_)
            ) && rcpt.retry.due <= now_
                && rcpt.queue == message.queue_name
            {
                let envelope = QueueEnvelope::new(&message.message, rcpt);
                let route = eval_strategy(
                    &server,
                    &queue_config.route,
                    &envelope,
                    &mut arena,
                    message.span_id,
                    Server::get_route_or_default,
                )
                .await;

                let rcpt_copy = rcpt_copies
                    .get(rcpt_idx)
                    .copied()
                    .flatten()
                    .or(default_copy);

                routes
                    .entry((rcpt.domain_part(), route, rcpt_copy))
                    .or_default()
                    .push(rcpt_idx);
            }
        }

        let no_ip = IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0));
        let mut delivery_results: Vec<DeliveryResult> = Vec::new();
        let message_blob = OnceCell::new();
        'next_route: for ((domain, route, rcpt_copy), rcpt_idxs) in routes {
            let (rcpt_headers, recipient_blob) = match rcpt_copy {
                Some(RcptCopy::Headers(headers)) => (Some(headers), None),
                Some(RcptCopy::Blob(blob)) => (None, Some(blob)),
                None => (None, None),
            };

            trc::event!(
                Delivery(DeliveryEvent::DomainDeliveryStart),
                SpanId = message.span_id,
                Domain = CompactString::from(domain),
            );

            // Build envelope
            let mut envelope =
                QueueEnvelope::new(&message.message, &message.message.recipients[rcpt_idxs[0]]);

            // Throttle recipient domain
            for throttle in &queue_config.outbound_limiters.rcpt {
                if let Err(retry_at) = server
                    .is_allowed(throttle, &envelope, message.span_id)
                    .await
                {
                    trc::event!(
                        Delivery(DeliveryEvent::RateLimitExceeded),
                        Name = throttle.id.to_compact_string(),
                        SpanId = span_id,
                        Domain = CompactString::from(domain),
                    );

                    delivery_results.push(DeliveryResult::rate_limited(rcpt_idxs, retry_at));
                    continue 'next_route;
                }
            }

            // Obtain next hop
            let (mut remote_hosts, mx_config, is_smtp) = match route {
                RoutingStrategy::Local => {
                    // Deliver message locally
                    message
                        .deliver_local(&rcpt_idxs, &mut delivery_results, &server)
                        .await;
                    continue 'next_route;
                }
                RoutingStrategy::Mx(mx_config) => (Vec::with_capacity(0), Some(mx_config), true),
                RoutingStrategy::Relay(relay_config) => (
                    vec![NextHop::Relay(relay_config)],
                    None,
                    relay_config.protocol == ServerProtocol::Smtp,
                ),
            };

            // Prepare TLS strategy
            let mut tls_strategy = eval_strategy(
                &server,
                &queue_config.tls,
                &envelope,
                &mut arena,
                message.span_id,
                Server::get_tls_or_default,
            )
            .await;

            // Obtain TLS reporting
            let tls_report = if is_smtp
                && mx_config.is_some()
                && (message.message.flags & FROM_REPORT == 0)
            {
                match server
                    .eval_if(
                        &server.core.smtp.report.tls.send,
                        &envelope,
                        &mut arena,
                        message.span_id,
                    )
                    .await
                    .unwrap_or(AggregateFrequency::Never)
                {
                    interval @ (AggregateFrequency::Hourly
                    | AggregateFrequency::Daily
                    | AggregateFrequency::Weekly) => {
                        let time = Instant::now();
                        match server
                            .core
                            .smtp
                            .resolvers
                            .dns
                            .txt_lookup::<TlsRptRecord>(
                                format!("_smtp._tls.{domain}."),
                                Some(&server.inner.cache.dns_txt),
                            )
                            .await
                        {
                            Ok(record) => {
                                trc::event!(
                                    TlsRpt(TlsRptEvent::RecordFetch),
                                    SpanId = message.span_id,
                                    Domain = CompactString::from(domain),
                                    Details = record
                                        .rua
                                        .iter()
                                        .map(|uri| trc::Value::from(match uri {
                                            mail_auth::mta_sts::ReportUri::Mail(uri)
                                            | mail_auth::mta_sts::ReportUri::Http(uri) =>
                                                CompactString::from(uri),
                                        }))
                                        .collect::<Vec<_>>(),
                                    Elapsed = time.elapsed(),
                                );

                                TlsRptOptions { record, interval }.into()
                            }
                            Err(mail_auth::Error::Dns(mail_auth::DnsError::RecordNotFound(_))) => {
                                trc::event!(
                                    TlsRpt(TlsRptEvent::RecordNotFound),
                                    SpanId = message.span_id,
                                    Domain = CompactString::from(domain),
                                    Elapsed = time.elapsed(),
                                );
                                None
                            }
                            Err(err) => {
                                trc::event!(
                                    TlsRpt(TlsRptEvent::RecordFetchError),
                                    SpanId = message.span_id,
                                    Domain = CompactString::from(domain),
                                    CausedBy = trc::Error::from(err),
                                    Elapsed = time.elapsed(),
                                );
                                None
                            }
                        }
                    }
                    _ => None,
                }
            } else {
                None
            };

            let ignore_tls_policy =
                mx_config.is_some() && message.message.flags & FROM_TLS_REPORT != 0;
            let is_tls_retry = ignore_tls_policy
                && matches!(
                    &envelope.rcpt.status,
                    Status::TemporaryFailure(err) if matches!(err.details, Error::TlsError(_))
                );

            // Obtain MTA-STS policy for domain
            let mta_sts_policy = if mx_config.is_some()
                && !ignore_tls_policy
                && tls_strategy.try_mta_sts()
                && is_smtp
            {
                let time = Instant::now();
                match server
                    .lookup_mta_sts_policy(domain, tls_strategy.timeout_mta_sts)
                    .await
                {
                    Ok(mta_sts_policy) => {
                        trc::event!(
                            MtaSts(MtaStsEvent::PolicyFetch),
                            SpanId = message.span_id,
                            Domain = CompactString::from(domain),
                            Strict = mta_sts_policy.enforce(),
                            Hostname = mta_sts_policy
                                .mx
                                .iter()
                                .map(|mx| trc::Value::String(mx.to_compact_string()))
                                .collect::<Vec<_>>(),
                            Elapsed = time.elapsed(),
                        );

                        mta_sts_policy.into()
                    }
                    Err(err) => {
                        // Report MTA-STS error
                        let strict = tls_strategy.is_mta_sts_required();
                        if let Some(tls_report) = &tls_report {
                            match &err {
                                mta_sts::Error::Dns(mail_auth::Error::Dns(
                                    mail_auth::DnsError::RecordNotFound(_),
                                )) => {
                                    if strict {
                                        server.schedule_report(TlsEvent {
                                            policy: PolicyType::Sts(None),
                                            domain: domain.to_string(),
                                            failure: FailureDetails {
                                                failure_reason_code: Some("MTA-STS is required and no policy was found.".into()),
                                                ..FailureDetails::new(FailureType::Other)
                                            }
                                            .into(),
                                            tls_record: tls_report.record.clone(),
                                            interval: tls_report.interval,
                                            span_id: message.span_id,
                                        })
                                        .await;
                                    }
                                }
                                mta_sts::Error::Dns(mail_auth::Error::Dns(
                                    mail_auth::DnsError::Resolver(_),
                                )) => (),
                                _ => {
                                    server
                                        .schedule_report(TlsEvent {
                                            policy: PolicyType::Sts(None),
                                            domain: domain.to_string(),
                                            failure: FailureDetails {
                                                failure_reason_code: Some(err.to_string()),
                                                ..FailureDetails::new(&err)
                                            }
                                            .into(),
                                            tls_record: tls_report.record.clone(),
                                            interval: tls_report.interval,
                                            span_id: message.span_id,
                                        })
                                        .await;
                                }
                            }
                        }

                        match &err {
                            mta_sts::Error::Dns(mail_auth::Error::Dns(
                                mail_auth::DnsError::RecordNotFound(_),
                            )) => {
                                trc::event!(
                                    MtaSts(MtaStsEvent::PolicyNotFound),
                                    SpanId = message.span_id,
                                    Domain = CompactString::from(domain),
                                    Strict = strict,
                                    Elapsed = time.elapsed(),
                                );
                            }
                            mta_sts::Error::Dns(err) => {
                                trc::event!(
                                    MtaSts(MtaStsEvent::PolicyFetchError),
                                    SpanId = message.span_id,
                                    Domain = CompactString::from(domain),
                                    CausedBy = trc::Error::from(err.clone()),
                                    Strict = strict,
                                    Elapsed = time.elapsed(),
                                );
                            }
                            mta_sts::Error::Http(err) => {
                                trc::event!(
                                    MtaSts(MtaStsEvent::PolicyFetchError),
                                    SpanId = message.span_id,
                                    Domain = CompactString::from(domain),
                                    Reason = err.to_compact_string(),
                                    Strict = strict,
                                    Elapsed = time.elapsed(),
                                );
                            }
                            mta_sts::Error::Destination(err) => {
                                trc::event!(
                                    MtaSts(MtaStsEvent::PolicyFetchError),
                                    SpanId = message.span_id,
                                    Domain = CompactString::from(domain),
                                    Reason = err.as_str(),
                                    Strict = strict,
                                    Elapsed = time.elapsed(),
                                );
                            }
                            mta_sts::Error::InvalidPolicy(reason) => {
                                trc::event!(
                                    MtaSts(MtaStsEvent::InvalidPolicy),
                                    SpanId = message.span_id,
                                    Domain = CompactString::from(domain),
                                    Reason = reason.clone(),
                                    Strict = strict,
                                    Elapsed = time.elapsed(),
                                );
                            }
                            mta_sts::Error::Backoff(failure) => {
                                trc::event!(
                                    MtaSts(if failure.kind == MtaStsFailureKind::InvalidPolicy {
                                        MtaStsEvent::InvalidPolicy
                                    } else {
                                        MtaStsEvent::PolicyFetchError
                                    }),
                                    SpanId = message.span_id,
                                    Domain = CompactString::from(domain),
                                    Reason = failure.reason.to_string(),
                                    Details = "Policy fetch skipped during back-off",
                                    Strict = strict,
                                    Elapsed = time.elapsed(),
                                );
                            }
                        }

                        if strict {
                            delivery_results.push(DeliveryResult::domain(
                                Status::from_mta_sts_error(domain, err),
                                rcpt_idxs,
                            ));
                            continue 'next_route;
                        }

                        None
                    }
                }
            } else {
                None
            };

            // Obtain remote hosts list
            let mx_unvalidated =
                mx_config.is_some() && (ignore_tls_policy || !tls_strategy.try_dane());
            let mx_list;
            if let Some(mx_config) = mx_config {
                // Lookup MX
                let time = Instant::now();
                let mx_lookup = if mx_unvalidated {
                    server
                        .core
                        .smtp
                        .resolvers
                        .dns
                        .mx_lookup(domain, Some(&server.inner.cache.dns_mx))
                        .await
                } else {
                    server.mx_lookup(domain).await
                };
                mx_list = match mx_lookup {
                    Ok(mx) => mx,
                    Err(mail_auth::Error::Dns(mail_auth::DnsError::RecordNotFound(_))) => {
                        trc::event!(
                            Delivery(DeliveryEvent::MxLookupFailed),
                            SpanId = message.span_id,
                            Domain = CompactString::from(domain),
                            Details = "No MX records were found, attempting implicit MX.",
                            Elapsed = time.elapsed(),
                        );

                        RecordSet {
                            records: Arc::new([]),
                            dnssec_status: DnssecStatus::Indeterminate,
                        }
                    }
                    Err(err) => {
                        trc::event!(
                            Delivery(DeliveryEvent::MxLookupFailed),
                            SpanId = message.span_id,
                            Domain = CompactString::from(domain),
                            CausedBy = trc::Error::from(err.clone()),
                            Elapsed = time.elapsed(),
                        );

                        delivery_results.push(DeliveryResult::domain(
                            Status::from_mail_auth_error(domain, err),
                            rcpt_idxs,
                        ));
                        continue 'next_route;
                    }
                };

                if let Some(remote_hosts_) = mx_list.to_remote_hosts(domain, mx_config) {
                    trc::event!(
                        Delivery(DeliveryEvent::MxLookup),
                        SpanId = message.span_id,
                        Domain = CompactString::from(domain),
                        Hostname = remote_hosts_
                            .iter()
                            .map(|h| trc::Value::String(h.hostname().into()))
                            .collect::<Vec<_>>(),
                        Elapsed = time.elapsed(),
                    );
                    remote_hosts = remote_hosts_;
                } else {
                    trc::event!(
                        Delivery(DeliveryEvent::NullMx),
                        SpanId = message.span_id,
                        Domain = CompactString::from(domain),
                        Elapsed = time.elapsed(),
                    );

                    delivery_results.push(DeliveryResult::domain(
                        Status::PermanentFailure(Box::new(ErrorDetails {
                            entity: domain.into(),
                            details: Error::DnsError(
                                "Domain does not accept messages (null MX)".into(),
                            ),
                        })),
                        rcpt_idxs,
                    ));
                    continue 'next_route;
                }
            }

            // Try delivering message
            let mut last_status: Status<HostResponse<Box<str>>, ErrorDetails> = Status::Scheduled;
            let mut report_tls_failure = None;
            'next_host: for remote_host in &remote_hosts {
                // Validate MTA-STS
                envelope.mx = remote_host.hostname();
                if let Some(mta_sts_policy) = &mta_sts_policy {
                    let strict = mta_sts_policy.enforce();
                    if !mta_sts_policy.verify(envelope.mx) {
                        // Report MTA-STS failed verification
                        if let Some(tls_report) = &tls_report {
                            server
                                .schedule_report(TlsEvent {
                                    policy: mta_sts_policy.into(),
                                    domain: domain.to_string(),
                                    failure: FailureDetails {
                                        receiving_mx_hostname: Some(envelope.mx.into()),
                                        failure_reason_code: Some(
                                            "MX not authorized by policy.".into(),
                                        ),
                                        ..FailureDetails::new(FailureType::ValidationFailure)
                                    }
                                    .into(),
                                    tls_record: tls_report.record.clone(),
                                    interval: tls_report.interval,
                                    span_id: message.span_id,
                                })
                                .await;
                        }

                        trc::event!(
                            MtaSts(MtaStsEvent::NotAuthorized),
                            SpanId = message.span_id,
                            Domain = CompactString::from(domain),
                            Hostname = CompactString::from(envelope.mx),
                            Details = mta_sts_policy
                                .mx
                                .iter()
                                .map(|mx| trc::Value::String(mx.to_compact_string()))
                                .collect::<Vec<_>>(),
                            Strict = strict,
                        );

                        if strict {
                            last_status = Status::PermanentFailure(Box::new(ErrorDetails {
                                entity: envelope.mx.into(),
                                details: Error::MtaStsError(
                                    format!("MX {:?} not authorized by policy.", envelope.mx)
                                        .into_boxed_str(),
                                ),
                            }));
                            continue 'next_host;
                        }
                    } else {
                        trc::event!(
                            MtaSts(MtaStsEvent::Authorized),
                            SpanId = message.span_id,
                            Domain = CompactString::from(domain),
                            Hostname = CompactString::from(envelope.mx),
                            Details = mta_sts_policy
                                .mx
                                .iter()
                                .map(|mx| trc::Value::String(mx.to_compact_string()))
                                .collect::<Vec<_>>(),
                            Strict = strict,
                        );
                    }
                }

                // Update TLS strategy
                tls_strategy = eval_strategy(
                    &server,
                    &queue_config.tls,
                    &envelope,
                    &mut arena,
                    message.span_id,
                    Server::get_tls_or_default,
                )
                .await;

                let try_dane = !ignore_tls_policy && tls_strategy.try_dane();
                let validated_host;
                let remote_host = if mx_unvalidated && try_dane {
                    let time = Instant::now();
                    let dnssec_status = match server.mx_lookup(domain).await {
                        Ok(mx) => mx.dnssec_status,
                        Err(mail_auth::Error::Dns(mail_auth::DnsError::RecordNotFound(_))) => {
                            DnssecStatus::Indeterminate
                        }
                        Err(err) => {
                            trc::event!(
                                Delivery(DeliveryEvent::MxLookupFailed),
                                SpanId = message.span_id,
                                Domain = domain.to_string(),
                                CausedBy = trc::Error::from(err.clone()),
                                Elapsed = time.elapsed(),
                            );

                            last_status = Status::from_mail_auth_error(domain, err);
                            continue 'next_host;
                        }
                    };
                    validated_host = remote_host.with_dnssec_status(dnssec_status);
                    &validated_host
                } else {
                    remote_host
                };

                // Obtain source and remote IPs
                let time = Instant::now();
                let validate_addresses = server.core.smtp.resolvers.dnssec_available
                    && try_dane
                    && is_smtp
                    && remote_host.dnssec_status() == DnssecStatus::Secure;
                let (remote_ips, addresses_dnssec_status) = match server
                    .resolve_host(remote_host, &envelope, validate_addresses)
                    .await
                {
                    Ok(resolved) => {
                        trc::event!(
                            Delivery(DeliveryEvent::IpLookup),
                            SpanId = message.span_id,
                            Domain = CompactString::from(domain),
                            Hostname = CompactString::from(envelope.mx),
                            Ip = resolved
                                .ips
                                .iter()
                                .map(|ip| trc::Value::from(*ip))
                                .collect::<Vec<_>>(),
                            Limit = remote_host.max_multi_homed(),
                            Elapsed = time.elapsed(),
                        );

                        (resolved.ips, resolved.dnssec_status)
                    }
                    Err(status) => {
                        trc::event!(
                            Delivery(DeliveryEvent::IpLookupFailed),
                            SpanId = message.span_id,
                            Domain = CompactString::from(domain),
                            Hostname = CompactString::from(envelope.mx),
                            Details = status.to_compact_string(),
                            Elapsed = time.elapsed(),
                        );

                        last_status = status;
                        continue 'next_host;
                    }
                };

                // Lookup DANE policy
                let mut dane_requires_encryption = false;
                let dane_policy = if try_dane
                    && is_smtp
                    && (matches!(remote_host, NextHop::MX { .. })
                        || tls_strategy.is_dane_required())
                {
                    let time = Instant::now();
                    let strict = tls_strategy.is_dane_required();

                    let (dnssec_status, dnssec_entity) =
                        remote_host.dane_status(addresses_dnssec_status);

                    match dnssec_status {
                        DnssecStatus::Secure => {
                            match server
                                .tlsa_lookup(format!("_25._tcp.{}.", envelope.mx))
                                .await
                            {
                                Ok(TlsaResult::Secure(tlsa)) => {
                                    if tlsa.has_end_entities || tlsa.has_intermediates {
                                        trc::event!(
                                            Dane(DaneEvent::TlsaRecordFetch),
                                            SpanId = message.span_id,
                                            Domain = CompactString::from(domain),
                                            Hostname = CompactString::from(envelope.mx),
                                            Details = format_compact!("{tlsa:?}"),
                                            Strict = strict,
                                            Elapsed = time.elapsed(),
                                        );

                                        tlsa.into()
                                    } else {
                                        trc::event!(
                                            Dane(DaneEvent::TlsaRecordInvalid),
                                            SpanId = message.span_id,
                                            Domain = CompactString::from(domain),
                                            Hostname = CompactString::from(envelope.mx),
                                            Details = format_compact!("{tlsa:?}"),
                                            Strict = strict,
                                            Elapsed = time.elapsed(),
                                        );

                                        // Report invalid TLSA record
                                        if let Some(tls_report) = &tls_report {
                                            server
                                                .schedule_report(TlsEvent {
                                                    policy: tlsa.into(),
                                                    domain: domain.to_string(),
                                                    failure: FailureDetails {
                                                        receiving_mx_hostname: Some(
                                                            envelope.mx.into(),
                                                        ),
                                                        failure_reason_code: Some(
                                                            "Invalid TLSA record.".into(),
                                                        ),
                                                        ..FailureDetails::new(
                                                            FailureType::TlsaInvalid,
                                                        )
                                                    }
                                                    .into(),
                                                    tls_record: tls_report.record.clone(),
                                                    interval: tls_report.interval,
                                                    span_id: message.span_id,
                                                })
                                                .await;
                                        }

                                        if strict {
                                            last_status =
                                                Status::TemporaryFailure(Box::new(ErrorDetails {
                                                    entity: envelope.mx.into(),
                                                    details: Error::DaneError(
                                                        "No valid TLSA records were found".into(),
                                                    ),
                                                }));
                                            continue 'next_host;
                                        }

                                        dane_requires_encryption = true;
                                        None
                                    }
                                }
                                Ok(TlsaResult::Bogus) => {
                                    trc::event!(
                                        Dane(DaneEvent::BogusDnssecRecord),
                                        SpanId = message.span_id,
                                        Domain = CompactString::from(domain),
                                        Hostname = CompactString::from(envelope.mx),
                                        Details = "TLSA",
                                        Strict = strict,
                                        Elapsed = time.elapsed(),
                                    );

                                    // Report bogus TLSA record
                                    if let Some(tls_report) = &tls_report {
                                        server
                                            .schedule_report(TlsEvent {
                                                policy: PolicyType::Tlsa(None),
                                                domain: domain.to_string(),
                                                failure: FailureDetails {
                                                    receiving_mx_hostname: Some(envelope.mx.into()),
                                                    failure_reason_code: Some(
                                                        "Bogus TLSA records were found.".into(),
                                                    ),
                                                    ..FailureDetails::new(
                                                        FailureType::DnssecInvalid,
                                                    )
                                                }
                                                .into(),
                                                tls_record: tls_report.record.clone(),
                                                interval: tls_report.interval,
                                                span_id: message.span_id,
                                            })
                                            .await;
                                    }

                                    last_status =
                                        Status::TemporaryFailure(Box::new(ErrorDetails {
                                            entity: envelope.mx.into(),
                                            details: Error::DaneError(
                                                "Bogus TLSA records were found".into(),
                                            ),
                                        }));
                                    continue 'next_host;
                                }
                                Ok(TlsaResult::Missing) => {
                                    trc::event!(
                                        Dane(DaneEvent::TlsaRecordNotDnssecSigned),
                                        SpanId = message.span_id,
                                        Domain = CompactString::from(domain),
                                        Hostname = CompactString::from(envelope.mx),
                                        Strict = strict,
                                        Elapsed = time.elapsed(),
                                    );

                                    if strict {
                                        // Report DANE required
                                        if let Some(tls_report) = &tls_report {
                                            server
                                                .schedule_report(TlsEvent {
                                                    policy: PolicyType::Tlsa(None),
                                                    domain: domain.to_string(),
                                                    failure: FailureDetails {
                                                        receiving_mx_hostname: Some(
                                                            envelope.mx.into(),
                                                        ),
                                                        failure_reason_code: Some(
                                                            "No TLSA DNSSEC records found.".into(),
                                                        ),
                                                        ..FailureDetails::new(
                                                            FailureType::DaneRequired,
                                                        )
                                                    }
                                                    .into(),
                                                    tls_record: tls_report.record.clone(),
                                                    interval: tls_report.interval,
                                                    span_id: message.span_id,
                                                })
                                                .await;
                                        }

                                        last_status =
                                            Status::TemporaryFailure(Box::new(ErrorDetails {
                                                entity: envelope.mx.into(),
                                                details: Error::DaneError(
                                                    "No TLSA DNSSEC records found".into(),
                                                ),
                                            }));
                                        continue 'next_host;
                                    }
                                    None
                                }
                                Err(err) => {
                                    let not_found = matches!(
                                        &err,
                                        mail_auth::Error::Dns(mail_auth::DnsError::RecordNotFound(
                                            _
                                        ))
                                    );

                                    if not_found {
                                        trc::event!(
                                            Dane(DaneEvent::TlsaRecordNotFound),
                                            SpanId = message.span_id,
                                            Domain = CompactString::from(domain),
                                            Hostname = CompactString::from(envelope.mx),
                                            Strict = strict,
                                            Elapsed = time.elapsed(),
                                        );

                                        if strict {
                                            // Report DANE required
                                            if let Some(tls_report) = &tls_report {
                                                server
                                                    .schedule_report(TlsEvent {
                                                        policy: PolicyType::Tlsa(None),
                                                        domain: domain.to_string(),
                                                        failure: FailureDetails {
                                                            receiving_mx_hostname: Some(
                                                                envelope.mx.into(),
                                                            ),
                                                            failure_reason_code: Some(
                                                                "No TLSA records found for MX."
                                                                    .into(),
                                                            ),
                                                            ..FailureDetails::new(
                                                                FailureType::DaneRequired,
                                                            )
                                                        }
                                                        .into(),
                                                        tls_record: tls_report.record.clone(),
                                                        interval: tls_report.interval,
                                                        span_id: message.span_id,
                                                    })
                                                    .await;
                                            }

                                            last_status =
                                                Status::TemporaryFailure(Box::new(ErrorDetails {
                                                    entity: envelope.mx.into(),
                                                    details: Error::DaneError(
                                                        "No TLSA records found".into(),
                                                    ),
                                                }));
                                            continue 'next_host;
                                        }
                                        None
                                    } else {
                                        trc::event!(
                                            Dane(DaneEvent::TlsaRecordFetchError),
                                            SpanId = message.span_id,
                                            Domain = CompactString::from(domain),
                                            Hostname = CompactString::from(envelope.mx),
                                            CausedBy = trc::Error::from(err.clone()),
                                            Strict = strict,
                                            Elapsed = time.elapsed(),
                                        );

                                        last_status =
                                            Status::from_mail_auth_error(envelope.mx, err);
                                        continue 'next_host;
                                    }
                                }
                            }
                        }
                        DnssecStatus::Bogus => {
                            trc::event!(
                                Dane(DaneEvent::BogusDnssecRecord),
                                SpanId = message.span_id,
                                Domain = CompactString::from(domain),
                                Hostname = CompactString::from(envelope.mx),
                                Details = dnssec_entity,
                                Strict = strict,
                                Elapsed = time.elapsed(),
                            );

                            // Report bogus DNS record
                            if let Some(tls_report) = &tls_report {
                                server
                                    .schedule_report(TlsEvent {
                                        policy: PolicyType::Tlsa(None),
                                        domain: domain.to_string(),
                                        failure: FailureDetails {
                                            receiving_mx_hostname: Some(envelope.mx.into()),
                                            failure_reason_code: Some(format!(
                                                "Bogus {dnssec_entity} records were found."
                                            )),
                                            ..FailureDetails::new(FailureType::DnssecInvalid)
                                        }
                                        .into(),
                                        tls_record: tls_report.record.clone(),
                                        interval: tls_report.interval,
                                        span_id: message.span_id,
                                    })
                                    .await;
                            }

                            last_status = Status::TemporaryFailure(Box::new(ErrorDetails {
                                entity: envelope.mx.into(),
                                details: Error::DaneError(
                                    format!("Bogus {dnssec_entity} records were found").into(),
                                ),
                            }));
                            continue 'next_host;
                        }
                        _ => {
                            trc::event!(
                                Dane(DaneEvent::TlsaRecordNotDnssecSigned),
                                SpanId = message.span_id,
                                Domain = CompactString::from(domain),
                                Hostname = CompactString::from(envelope.mx),
                                Strict = strict,
                                Elapsed = time.elapsed(),
                            );

                            if strict {
                                // Report DANE required
                                if let Some(tls_report) = &tls_report {
                                    server
                                        .schedule_report(TlsEvent {
                                            policy: PolicyType::Tlsa(None),
                                            domain: domain.to_string(),
                                            failure: FailureDetails {
                                                receiving_mx_hostname: Some(envelope.mx.into()),
                                                failure_reason_code: Some(
                                                    "MX host is not in a DNSSEC signed zone."
                                                        .into(),
                                                ),
                                                ..FailureDetails::new(FailureType::DaneRequired)
                                            }
                                            .into(),
                                            tls_record: tls_report.record.clone(),
                                            interval: tls_report.interval,
                                            span_id: message.span_id,
                                        })
                                        .await;
                                }

                                last_status = Status::TemporaryFailure(Box::new(ErrorDetails {
                                    entity: envelope.mx.into(),
                                    details: Error::DaneError(
                                        "No TLSA DNSSEC records found".into(),
                                    ),
                                }));
                                continue 'next_host;
                            }
                            None
                        }
                    }
                } else {
                    None
                };

                let credentials = match remote_host.relay_auth() {
                    Some(auth) => match auth.credentials().await {
                        Ok(credentials) => Some(credentials),
                        Err(err) => {
                            trc::event!(
                                Delivery(DeliveryEvent::AuthFailed),
                                SpanId = message.span_id,
                                Hostname = CompactString::from(envelope.mx),
                                Reason = CompactString::from(err.summary.as_ref()),
                                Details = CompactString::from(err.details.as_ref()),
                            );

                            last_status = Status::TemporaryFailure(Box::new(ErrorDetails {
                                entity: envelope.mx.into(),
                                details: Error::ConnectionError(err.summary.clone()),
                            }));
                            continue 'next_host;
                        }
                    },
                    None => None,
                };

                // Try each IP address
                'next_ip: for remote_ip in remote_ips {
                    envelope.remote_ip = remote_ip;

                    // Obtain connection parameters
                    let conn_strategy = eval_strategy(
                        &server,
                        &queue_config.connection,
                        &envelope,
                        &mut arena,
                        message.span_id,
                        Server::get_connection_or_default,
                    )
                    .await;

                    // Set source IP, if any
                    let ip_host = conn_strategy.source_ip(remote_ip.is_ipv4());
                    envelope.local_ip = ip_host.map_or(no_ip, |ip_host| ip_host.ip);

                    // Throttle remote host
                    for throttle in &queue_config.outbound_limiters.remote {
                        if let Err(retry_at) = server
                            .is_allowed(throttle, &envelope, message.span_id)
                            .await
                        {
                            trc::event!(
                                Delivery(DeliveryEvent::RateLimitExceeded),
                                SpanId = message.span_id,
                                Name = throttle.id.to_compact_string(),
                                RemoteIp = remote_ip,
                            );
                            delivery_results
                                .push(DeliveryResult::rate_limited(rcpt_idxs, retry_at));
                            continue 'next_route;
                        }
                    }

                    // Connect
                    let time = Instant::now();
                    let mut smtp_client = match if let Some(ip_host) = ip_host {
                        SmtpClient::connect_using(
                            ip_host.ip,
                            SocketAddr::new(remote_ip, remote_host.port()),
                            conn_strategy.timeout_connect,
                            span_id,
                        )
                        .await
                    } else {
                        SmtpClient::connect(
                            SocketAddr::new(remote_ip, remote_host.port()),
                            conn_strategy.timeout_connect,
                            span_id,
                        )
                        .await
                    } {
                        Ok(smtp_client) => {
                            trc::event!(
                                Delivery(DeliveryEvent::Connect),
                                SpanId = message.span_id,
                                Domain = CompactString::from(domain),
                                Hostname = CompactString::from(envelope.mx),
                                LocalIp = envelope.local_ip,
                                RemoteIp = remote_ip,
                                RemotePort = remote_host.port(),
                                Elapsed = time.elapsed(),
                            );

                            smtp_client
                        }
                        Err(err) => {
                            trc::event!(
                                Delivery(DeliveryEvent::ConnectError),
                                SpanId = message.span_id,
                                Domain = CompactString::from(domain),
                                Hostname = CompactString::from(envelope.mx),
                                LocalIp = envelope.local_ip,
                                RemoteIp = remote_ip,
                                RemotePort = remote_host.port(),
                                CausedBy = from_mail_send_error(&err),
                                Elapsed = time.elapsed(),
                            );

                            last_status = Status::from_smtp_error(envelope.mx, "", err);
                            continue 'next_ip;
                        }
                    };

                    // Obtain session parameters
                    let local_hostname = ip_host
                        .and_then(|ip| ip.host.as_deref())
                        .or(conn_strategy.ehlo_hostname.as_deref())
                        .unwrap_or(server.core.network.server_name.as_str());
                    let mut params = SessionParams {
                        session_id: message.span_id,
                        server: &server,
                        credentials: credentials.as_deref(),
                        relay_auth: remote_host.relay_auth(),
                        is_smtp: remote_host.is_smtp(),
                        hostname: envelope.mx,
                        local_hostname,
                        conn_strategy,
                        capabilities: None,
                        message_blob: &message_blob,
                        recipient_blob,
                    };

                    // Prepare TLS connector
                    let is_mta_sts_enforced = mta_sts_policy
                        .as_ref()
                        .is_some_and(|policy| policy.enforce());
                    let is_tls_required = if ignore_tls_policy {
                        tls_strategy.is_start_tls_required()
                    } else {
                        tls_strategy.is_tls_required()
                    };
                    let is_policy_tls = message.has_flag(MAIL_REQUIRETLS)
                        || is_mta_sts_enforced
                        || dane_policy.is_some()
                        || dane_requires_encryption;
                    let is_strict_tls = is_tls_required || is_policy_tls;
                    let tls_connectors = match remote_host.tls_connectors() {
                        Ok(Some(connectors)) => connectors,
                        Ok(None) => &server.inner.data.smtp_connectors,
                        Err(reason) => {
                            last_status = Status::TemporaryFailure(Box::new(ErrorDetails {
                                entity: envelope.mx.into(),
                                details: Error::TlsError(reason.into()),
                            }));
                            continue 'next_host;
                        }
                    };
                    let tls_connector = if dane_policy.is_some() {
                        &tls_connectors.dane_verify
                    } else if (dane_requires_encryption && !is_mta_sts_enforced)
                        || remote_host.allow_invalid_certs()
                        || (tls_strategy.allow_invalid_certs && !is_mta_sts_enforced)
                        || ignore_tls_policy
                    {
                        &tls_connectors.dummy_verify
                    } else {
                        &tls_connectors.pki_verify
                    };

                    if !remote_host.implicit_tls() {
                        // Read greeting
                        smtp_client.timeout = conn_strategy.timeout_greeting;
                        if let Err(status) = smtp_client.read_greeting(envelope.mx).await {
                            trc::event!(
                                Delivery(DeliveryEvent::GreetingFailed),
                                SpanId = message.span_id,
                                Domain = CompactString::from(domain),
                                Hostname = CompactString::from(envelope.mx),
                                Details = status.to_compact_string(),
                            );

                            last_status = status;
                            continue 'next_host;
                        }

                        // Say EHLO
                        let time = Instant::now();
                        let capabilities = match smtp_client.say_helo(&params).await {
                            Ok(capabilities) => {
                                trc::event!(
                                    Delivery(DeliveryEvent::Ehlo),
                                    SpanId = message.span_id,
                                    Domain = CompactString::from(domain),
                                    Hostname = CompactString::from(envelope.mx),
                                    Details = capabilities.capabilities(),
                                    Elapsed = time.elapsed(),
                                );

                                capabilities
                            }
                            Err(status) => {
                                trc::event!(
                                    Delivery(DeliveryEvent::EhloRejected),
                                    SpanId = message.span_id,
                                    Domain = CompactString::from(domain),
                                    Hostname = CompactString::from(envelope.mx),
                                    Details = status.to_compact_string(),
                                    Elapsed = time.elapsed(),
                                );

                                last_status = status;
                                continue 'next_host;
                            }
                        };

                        // Try starting TLS
                        if is_policy_tls
                            || (tls_strategy.try_start_tls() && (!is_tls_retry || is_tls_required))
                        {
                            let time = Instant::now();
                            smtp_client.timeout = tls_strategy.timeout_tls;
                            match smtp_client
                                .try_start_tls(tls_connector, envelope.mx, &capabilities)
                                .await
                            {
                                StartTlsResult::Success { smtp_client } => {
                                    trc::event!(
                                        Delivery(DeliveryEvent::StartTls),
                                        SpanId = message.span_id,
                                        Domain = CompactString::from(domain),
                                        Hostname = CompactString::from(envelope.mx),
                                        Version = format_compact!(
                                            "{:?}",
                                            smtp_client
                                                .tls_connection()
                                                .protocol_version()
                                                .unwrap()
                                        ),
                                        Cipher = format_compact!(
                                            "{:?}",
                                            smtp_client
                                                .tls_connection()
                                                .negotiated_cipher_suite()
                                                .unwrap()
                                        ),
                                        Elapsed = time.elapsed(),
                                    );

                                    // Verify DANE
                                    if let Some(dane_policy) = &dane_policy
                                        && let Err(status) = dane_policy.verify(
                                            message.span_id,
                                            envelope.mx,
                                            &[envelope.mx, domain],
                                            smtp_client.tls_connection().peer_certificates(),
                                        )
                                    {
                                        // Report DANE verification failure
                                        if let Some(tls_report) = &tls_report {
                                            server
                                                .schedule_report(TlsEvent {
                                                    policy: dane_policy.into(),
                                                    domain: domain.to_string(),
                                                    failure: FailureDetails {
                                                        receiving_mx_hostname: Some(
                                                            envelope.mx.into(),
                                                        ),
                                                        receiving_ip: Some(remote_ip),
                                                        failure_reason_code: Some(
                                                            "No matching certificates found."
                                                                .into(),
                                                        ),
                                                        ..FailureDetails::new(
                                                            FailureType::ValidationFailure,
                                                        )
                                                    }
                                                    .into(),
                                                    tls_record: tls_report.record.clone(),
                                                    interval: tls_report.interval,
                                                    span_id: message.span_id,
                                                })
                                                .await;
                                        }

                                        last_status = status;
                                        continue 'next_host;
                                    }

                                    // Report TLS success
                                    if let Some(tls_report) = &tls_report {
                                        server
                                            .schedule_report(TlsEvent {
                                                policy: (&mta_sts_policy, &dane_policy).into(),
                                                domain: domain.to_string(),
                                                failure: None,
                                                tls_record: tls_report.record.clone(),
                                                interval: tls_report.interval,
                                                span_id: message.span_id,
                                            })
                                            .await;
                                    }

                                    // Deliver message over TLS
                                    message
                                        .deliver(
                                            smtp_client,
                                            rcpt_idxs,
                                            rcpt_headers,
                                            &mut delivery_results,
                                            params,
                                        )
                                        .await
                                }
                                StartTlsResult::Unavailable {
                                    response,
                                    smtp_client,
                                } => {
                                    // Report unavailable STARTTLS
                                    let reason =
                                        response.as_ref().map(|r| r.to_string()).unwrap_or_else(
                                            || "STARTTLS was not advertised by host".to_string(),
                                        );

                                    trc::event!(
                                        Delivery(DeliveryEvent::StartTlsUnavailable),
                                        SpanId = message.span_id,
                                        Domain = CompactString::from(domain),
                                        Hostname = CompactString::from(envelope.mx),
                                        Code = response.as_ref().map(|r| r.code()),
                                        Details = CompactString::from(
                                            response
                                                .as_ref()
                                                .map(|r| r.message().as_ref())
                                                .unwrap_or("STARTTLS was not advertised by host")
                                        ),
                                        Elapsed = time.elapsed(),
                                    );

                                    if let Some(tls_report) = &tls_report {
                                        server
                                            .schedule_report(TlsEvent {
                                                policy: (&mta_sts_policy, &dane_policy).into(),
                                                domain: domain.to_string(),
                                                failure: FailureDetails {
                                                    receiving_mx_hostname: Some(envelope.mx.into()),
                                                    receiving_ip: Some(remote_ip),
                                                    failure_reason_code: Some(reason),
                                                    ..FailureDetails::new(
                                                        FailureType::StartTlsNotSupported,
                                                    )
                                                }
                                                .into(),
                                                tls_record: tls_report.record.clone(),
                                                interval: tls_report.interval,
                                                span_id: message.span_id,
                                            })
                                            .await;
                                    }

                                    if is_strict_tls {
                                        last_status =
                                            Status::from_starttls_error(envelope.mx, response);
                                        continue 'next_host;
                                    } else {
                                        // TLS is not required, proceed in plain-text
                                        params.capabilities = Some(capabilities);
                                        message
                                            .deliver(
                                                smtp_client,
                                                rcpt_idxs,
                                                rcpt_headers,
                                                &mut delivery_results,
                                                params,
                                            )
                                            .await
                                    }
                                }
                                StartTlsResult::Error { error } => {
                                    trc::event!(
                                        Delivery(DeliveryEvent::StartTlsError),
                                        SpanId = message.span_id,
                                        Domain = CompactString::from(domain),
                                        Hostname = CompactString::from(envelope.mx),
                                        Reason = from_mail_send_error(&error),
                                        Elapsed = time.elapsed(),
                                    );

                                    // Report TLS failure
                                    if let Some(tls_report) = &tls_report
                                        && let Some(failure) = error.tls_failure()
                                    {
                                        server
                                            .schedule_report(TlsEvent {
                                                policy: (&mta_sts_policy, &dane_policy).into(),
                                                domain: domain.to_string(),
                                                failure: FailureDetails {
                                                    receiving_mx_hostname: Some(envelope.mx.into()),
                                                    receiving_ip: Some(remote_ip),
                                                    ..failure
                                                }
                                                .into(),
                                                tls_record: tls_report.record.clone(),
                                                interval: tls_report.interval,
                                                span_id: message.span_id,
                                            })
                                            .await;
                                    }

                                    let status = if is_strict_tls {
                                        Status::from_tls_error(envelope.mx, error)
                                    } else {
                                        Status::from_tls_error(envelope.mx, error).into_temporary()
                                    };
                                    if ignore_tls_policy {
                                        report_tls_failure = Some(status);
                                    } else {
                                        last_status = status;
                                    }
                                    continue 'next_host;
                                }
                            }
                        } else {
                            // TLS has been disabled
                            trc::event!(
                                Delivery(DeliveryEvent::StartTlsDisabled),
                                SpanId = message.span_id,
                                Domain = CompactString::from(domain),
                                Hostname = CompactString::from(envelope.mx),
                            );

                            params.capabilities = Some(capabilities);
                            message
                                .deliver(
                                    smtp_client,
                                    rcpt_idxs,
                                    rcpt_headers,
                                    &mut delivery_results,
                                    params,
                                )
                                .await
                        }
                    } else {
                        // Start TLS
                        smtp_client.timeout = tls_strategy.timeout_tls;
                        let mut smtp_client =
                            match smtp_client.into_tls(tls_connector, envelope.mx).await {
                                Ok(smtp_client) => smtp_client,
                                Err(error) => {
                                    trc::event!(
                                        Delivery(DeliveryEvent::ImplicitTlsError),
                                        SpanId = message.span_id,
                                        Domain = CompactString::from(domain),
                                        Hostname = CompactString::from(envelope.mx),
                                        Reason = from_mail_send_error(&error),
                                    );

                                    last_status = Status::from_tls_error(envelope.mx, error);
                                    continue 'next_host;
                                }
                            };

                        // Read greeting
                        smtp_client.timeout = conn_strategy.timeout_greeting;
                        if let Err(status) = smtp_client.read_greeting(envelope.mx).await {
                            trc::event!(
                                Delivery(DeliveryEvent::GreetingFailed),
                                SpanId = message.span_id,
                                Domain = CompactString::from(domain),
                                Hostname = CompactString::from(envelope.mx),
                                Details = from_error_status(&status),
                            );

                            last_status = status;
                            continue 'next_host;
                        }

                        // Deliver message
                        message
                            .deliver(
                                smtp_client,
                                rcpt_idxs,
                                rcpt_headers,
                                &mut delivery_results,
                                params,
                            )
                            .await
                    }

                    // Continue with the next domain/route
                    continue 'next_route;
                }
            }

            // Update status
            delivery_results.push(DeliveryResult::domain(
                report_tls_failure.unwrap_or(last_status),
                rcpt_idxs,
            ));
        }
        drop(message_blob);

        // Apply status changes
        for delivery_result in delivery_results {
            match delivery_result {
                DeliveryResult::Domain { status, rcpt_idxs } => {
                    if let Some((&last_idx, rcpt_idxs)) = rcpt_idxs.split_last() {
                        for &rcpt_idx in rcpt_idxs {
                            message
                                .set_rcpt_status(status.clone(), rcpt_idx, &server)
                                .await;
                        }
                        message.set_rcpt_status(status, last_idx, &server).await;
                    }
                }
                DeliveryResult::Account { status, rcpt_idx } => {
                    message.set_rcpt_status(status, rcpt_idx, &server).await;
                }
                DeliveryResult::RateLimited {
                    rcpt_idxs,
                    retry_at,
                } => {
                    for rcpt_idx in rcpt_idxs {
                        message.set_rcpt_rate_limit(rcpt_idx, retry_at);
                    }
                }
            }
        }

        // Send Delivery Status Notifications
        let dsn_status = server.send_dsn(&mut message).await;

        // Notify queue manager
        if message.message.next_event(None).is_some() {
            trc::event!(
                Queue(trc::QueueEvent::Rescheduled),
                SpanId = span_id,
                NextRetry = message
                    .message
                    .next_delivery_event(None)
                    .map(trc::Value::Timestamp),
                NextDsn = message.message.next_dsn(None).map(trc::Value::Timestamp),
                Expires = message.message.expires(None).map(trc::Value::Timestamp),
            );

            // Save changes to disk
            if message
                .save_changes_with_lease(&server, self.due.into(), None, &lease)
                .await
                == FinalWrite::Pending
            {
                QueueEventStatus::Locked
            } else {
                QueueEventStatus::Deferred
            }
        } else if dsn_status == DsnStatus::Deferred {
            if message
                .save_changes_with_lease(&server, self.due.into(), Some(now() + DSN_RETRY), &lease)
                .await
                == FinalWrite::Pending
            {
                QueueEventStatus::Locked
            } else {
                QueueEventStatus::Deferred
            }
        } else {
            trc::event!(
                Delivery(DeliveryEvent::Completed),
                SpanId = span_id,
                Elapsed = trc::Value::Duration((now() - message.message.created) * 1000)
            );

            // Delete message from queue
            if message
                .remove_with_lease(&server, self.due.into(), &lease)
                .await
                == FinalWrite::Pending
            {
                QueueEventStatus::Locked
            } else {
                QueueEventStatus::Completed
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingDelivery {
    Yes(bool),
    No,
}

impl MessageWrapper {
    /// Marks as failed all domains that reached their expiration time
    pub fn has_pending_delivery(&mut self) -> PendingDelivery {
        let now = now();
        let mut has_pending_delivery = false;
        let mut matches_queue = false;

        for rcpt in self.message.recipients.iter_mut() {
            match &rcpt.status {
                Status::TemporaryFailure(err) if rcpt.is_expired(self.message.created, now) => {
                    trc::event!(
                        Delivery(DeliveryEvent::Failed),
                        SpanId = self.span_id,
                        QueueId = self.queue_id,
                        QueueName = CompactString::from(self.queue_name.as_str()),
                        To = CompactString::from(rcpt.address()),
                        Reason = from_error_details(&err.details),
                        Details = trc::Value::Timestamp(now),
                        Expires = rcpt
                            .expiration_time(self.message.created)
                            .map(trc::Value::Timestamp),
                        NextRetry = trc::Value::Timestamp(rcpt.retry.due),
                        NextDsn = trc::Value::Timestamp(rcpt.notify.due),
                    );

                    rcpt.status =
                        std::mem::replace(&mut rcpt.status, Status::Scheduled).into_permanent();
                }
                Status::Scheduled if rcpt.is_expired(self.message.created, now) => {
                    trc::event!(
                        Delivery(DeliveryEvent::Failed),
                        SpanId = self.span_id,
                        QueueId = self.queue_id,
                        QueueName = CompactString::from(self.queue_name.as_str()),
                        To = CompactString::from(rcpt.address()),
                        Reason = "Message expired without any delivery attempts made.",
                        Details = trc::Value::Timestamp(now),
                        Expires = rcpt
                            .expiration_time(self.message.created)
                            .map(trc::Value::Timestamp),
                        NextRetry = trc::Value::Timestamp(rcpt.retry.due),
                        NextDsn = trc::Value::Timestamp(rcpt.notify.due),
                    );

                    rcpt.status = Status::PermanentFailure(Box::new(ErrorDetails {
                        entity: rcpt.domain_part().into(),
                        details: Error::Io(
                            "Message expired without any delivery attempts made.".into(),
                        ),
                    }));
                }
                Status::Completed(_) | Status::PermanentFailure(_) => (),
                _ => {
                    has_pending_delivery = true;
                    matches_queue = matches_queue || rcpt.queue == self.queue_name;
                }
            }
        }

        if has_pending_delivery {
            PendingDelivery::Yes(matches_queue)
        } else {
            PendingDelivery::No
        }
    }

    pub async fn set_rcpt_status(
        &mut self,
        status: Status<HostResponse<Box<str>>, ErrorDetails>,
        rcpt_idx: usize,
        server: &Server,
    ) {
        let needs_retry = matches!(&status, Status::TemporaryFailure(_) | Status::Scheduled);
        self.message.recipients[rcpt_idx].status = status;

        if needs_retry {
            let mut arena = Bump::new();
            let envelope = QueueEnvelope::new(&self.message, &self.message.recipients[rcpt_idx]);
            let queue = eval_strategy(
                server,
                &server.core.smtp.queue.queue,
                &envelope,
                &mut arena,
                self.span_id,
                Server::get_queue_or_default,
            )
            .await;
            let rcpt = &mut self.message.recipients[rcpt_idx];
            rcpt.retry.due = now()
                + queue.retry[std::cmp::min(rcpt.retry.inner as usize, queue.retry.len() - 1)];
            rcpt.retry.inner += 1;
            rcpt.queue = queue.virtual_queue;
        }
    }

    pub fn set_rcpt_rate_limit(&mut self, rcpt_idx: usize, retry_at: u64) {
        let rcpt = &mut self.message.recipients[rcpt_idx];
        rcpt.retry.due = retry_at;
        rcpt.status = Status::TemporaryFailure(Box::new(ErrorDetails {
            entity: "localhost".into(),
            details: Error::RateLimited,
        }));
    }
}
