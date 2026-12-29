/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::set::{PendingCreates, RecordOutcome, SetFailure},
    changes::state::StateManager,
};
use common::{Server, network::ServerInstance, storage::quota::ObjectQuotaUsage};
use jmap_proto::{
    error::set::SetError,
    method::set::{SetRequest, SetResponse},
    object::email_submission::{self, EmailSubmissionProperty, EmailSubmissionSetArguments},
    request::{Call, MaybeInvalid, RequestMethod, reference::MaybeIdReference},
    types::state::State,
};
use queue::SubmissionQueue;
use registry::schema::enums::StorageQuota;
use std::{future::Future, sync::Arc};
use store::{ahash::AHashMap, write::BatchBuilder};
use trc::AddContext;
use types::{collection::SyncCollection, id::Id};
use writer::SubmissionWriter;

mod envelope;
mod queue;
mod writer;

type SubmissionError = SetError<EmailSubmissionProperty>;
type SubmissionFailure = SetFailure<EmailSubmissionProperty>;

#[cfg(stalwart_tests)]
pub static FAIL_NEXT_SUBMISSION_COMMIT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[derive(Default)]
struct SubmittedEmails {
    created: AHashMap<String, Id>,
    changed: AHashMap<Id, Id>,
}

pub trait EmailSubmissionSet: Sync + Send {
    fn email_submission_set<'x>(
        &self,
        request: SetRequest<'x, email_submission::EmailSubmission>,
        instance: &Arc<ServerInstance>,
        next_call: &mut Option<Call<RequestMethod<'x>>>,
    ) -> impl Future<Output = trc::Result<SetResponse<email_submission::EmailSubmission>>> + Send;

    fn apply_email_submission_set<'x>(
        &self,
        request: SetRequest<'x, email_submission::EmailSubmission>,
        instance: &Arc<ServerInstance>,
        next_call: &mut Option<Call<RequestMethod<'x>>>,
        queued_ids: &mut Vec<u64>,
    ) -> impl Future<Output = trc::Result<SetResponse<email_submission::EmailSubmission>>> + Send;
}

impl EmailSubmissionSet for Server {
    async fn email_submission_set<'x>(
        &self,
        request: SetRequest<'x, email_submission::EmailSubmission>,
        instance: &Arc<ServerInstance>,
        next_call: &mut Option<Call<RequestMethod<'x>>>,
    ) -> trc::Result<SetResponse<email_submission::EmailSubmission>> {
        let account_id = request.account_id.document_id();
        let mut queued_ids = Vec::new();
        let result = self
            .apply_email_submission_set(request, instance, next_call, &mut queued_ids)
            .await;
        if result.is_err() {
            self.rollback_queued(account_id, queued_ids).await;
        }
        result
    }

    async fn apply_email_submission_set<'x>(
        &self,
        mut request: SetRequest<'x, email_submission::EmailSubmission>,
        instance: &Arc<ServerInstance>,
        next_call: &mut Option<Call<RequestMethod<'x>>>,
        queued_ids: &mut Vec<u64>,
    ) -> trc::Result<SetResponse<email_submission::EmailSubmission>> {
        let account_id = request.account_id.document_id();
        let mut response = SetResponse::from_request(&request, self.core.jmap.set_max_objects)?
            .with_state(
                self.assert_state(
                    account_id,
                    SyncCollection::EmailSubmission,
                    &request.if_in_state,
                )
                .await?,
            );
        let will_destroy = response.collect_will_destroy(request.unwrap_destroy());

        let limit = if request.has_creates() {
            let account = self.account(account_id).await.caused_by(trc::location!())?;
            self.object_quota_limit(&account, StorageQuota::MaxEmailSubmissions)
        } else {
            None
        };
        let quota = match limit {
            Some(limit) => ObjectQuotaUsage {
                used: self
                    .object_count(account_id, StorageQuota::MaxEmailSubmissions)
                    .await?,
                limit,
            },
            None => ObjectQuotaUsage::unlimited(),
        };

        let mut writer = SubmissionWriter {
            server: self,
            instance,
            account_id,
            quota,
            queued_ids,
            batch: BatchBuilder::new(),
        };
        let mut created = PendingCreates::new();
        let mut submitted = SubmittedEmails::default();

        for (id, object) in request.unwrap_create() {
            let result = writer.create(object, created.len(), &response).await;
            if let Some((id, (slot, submission))) = response.record_create(id, result)? {
                submitted.created.insert(id.clone(), submission.email_id);
                created.push(id, slot, submission);
            }
        }

        for (id, object) in request.unwrap_update() {
            if let Some(id) = response.accept_update(id, &will_destroy) {
                let result = writer.update(id, object, &response).await;
                response.record_update(id, submitted.record_change(id, result).map(|()| None))?;
            }
        }

        for id in will_destroy {
            let result = writer.destroy(id).await;
            response.record_destroy(id, submitted.record_change(id, result))?;
        }

        let SubmissionWriter {
            batch, queued_ids, ..
        } = writer;
        if !batch.is_empty() {
            #[cfg(stalwart_tests)]
            let _failure = FAIL_NEXT_SUBMISSION_COMMIT
                .swap(false, std::sync::atomic::Ordering::Relaxed)
                .then(|| store::dispatch::StoreOps::fail_commits(0, 1));
            let assigned_ids = self.commit_batch(batch).await.caused_by(trc::location!())?;
            queued_ids.clear();

            response.new_state = State::Exact(
                assigned_ids.last_change_id(account_id, SyncCollection::EmailSubmission),
            )
            .into();
            for create in created {
                response.created_with_properties(
                    create.id,
                    assigned_ids.slot(create.slot),
                    create.values.server_set(),
                );
            }
        }

        if let Some(call) = submitted.on_success(request.account_id, request.arguments) {
            *next_call = Some(call);
        }

        Ok(response)
    }
}

impl SubmittedEmails {
    fn record_change(
        &mut self,
        id: Id,
        result: Result<Id, SubmissionFailure>,
    ) -> Result<(), SubmissionFailure> {
        result.map(|email_id| {
            self.changed.insert(id, email_id);
        })
    }

    fn resolve(&self, id: MaybeIdReference<Id>) -> Option<MaybeInvalid<Id>> {
        match id {
            MaybeIdReference::Id(id) => self.changed.get(&id),
            MaybeIdReference::Reference(id) => self.created.get(&id),
            MaybeIdReference::Invalid(_) => None,
        }
        .copied()
        .map(MaybeInvalid::Value)
    }

    fn on_success<'x>(
        &self,
        account_id: Id,
        arguments: EmailSubmissionSetArguments<'x>,
    ) -> Option<Call<RequestMethod<'x>>> {
        Call::implicit_email_set(
            account_id,
            arguments
                .on_success_update_email
                .into_iter()
                .flatten()
                .filter_map(|(id, patch)| Some((self.resolve(id)?, patch)))
                .collect(),
            arguments
                .on_success_destroy_email
                .into_iter()
                .flatten()
                .filter_map(|id| self.resolve(id))
                .collect(),
        )
    }
}
