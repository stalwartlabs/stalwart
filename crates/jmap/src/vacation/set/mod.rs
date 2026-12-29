/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::set::{PatchObject, PatchTarget, RecordOutcome, SetFailure},
    changes::state::StateManager,
};
use common::{Server, auth::AccessToken};
use email::sieve::rules::managed::{ManagedSieveScript, SaveError};
use jmap_proto::{
    error::set::{SetError, SetErrorType},
    method::set::{SetRequest, SetResponse},
    object::vacation_response::{self, VacationResponseProperty, VacationResponseValue},
    request::MaybeInvalid,
    types::state::State,
};
use jmap_tools::Value;
use std::future::Future;
use types::{collection::SyncCollection, id::Id};

mod patch;

type VacationFailure = SetFailure<VacationResponseProperty>;

pub trait VacationResponseSet: Sync + Send {
    fn vacation_response_set(
        &self,
        request: SetRequest<'_, vacation_response::VacationResponse>,
        access_token: &AccessToken,
    ) -> impl Future<Output = trc::Result<SetResponse<vacation_response::VacationResponse>>> + Send;
}

impl VacationResponseSet for Server {
    async fn vacation_response_set(
        &self,
        mut request: SetRequest<'_, vacation_response::VacationResponse>,
        access_token: &AccessToken,
    ) -> trc::Result<SetResponse<vacation_response::VacationResponse>> {
        let account_id = request.account_id.document_id();
        let mut response = SetResponse::from_request(&request, self.core.jmap.set_max_objects)?
            .with_state(
                self.assert_state(
                    account_id,
                    SyncCollection::SieveScript,
                    &request.if_in_state,
                )
                .await?,
            );

        for id in request.unwrap_destroy() {
            let error = match id {
                MaybeInvalid::Value(_) => SetError::singleton(),
                MaybeInvalid::Invalid(_) => SetError::not_found(),
            };
            response.not_destroyed.append(id, error);
        }

        for (id, _) in request.unwrap_create() {
            response.not_created.append(id, SetError::singleton());
        }

        let mut changes = None;
        for (id, object) in request.unwrap_update() {
            if matches!(&id, MaybeInvalid::Value(id) if id.is_singleton()) {
                changes = Some(object);
            } else {
                response.not_updated.append(
                    id,
                    SetError::new(SetErrorType::NotFound).with_description("ID not found."),
                );
            }
        }

        if let Some(changes) = changes {
            let result = self
                .update_vacation(account_id, changes, &response, access_token)
                .await
                .map(|change_id| {
                    if let Some(change_id) = change_id {
                        response.new_state = Some(State::Exact(change_id));
                    }
                    None
                });
            response.record_update(Id::singleton(), result)?;
        }

        Ok(response)
    }
}

trait UpdateVacation {
    async fn update_vacation(
        &self,
        account_id: u32,
        changes: Value<'_, VacationResponseProperty, VacationResponseValue>,
        response: &SetResponse<vacation_response::VacationResponse>,
        access_token: &AccessToken,
    ) -> Result<Option<u64>, VacationFailure>;
}

impl UpdateVacation for Server {
    async fn update_vacation(
        &self,
        account_id: u32,
        changes: Value<'_, VacationResponseProperty, VacationResponseValue>,
        response: &SetResponse<vacation_response::VacationResponse>,
        access_token: &AccessToken,
    ) -> Result<Option<u64>, VacationFailure> {
        let mut state = self.managed_script_load(account_id).await?;
        let mut vacation = state.script.vacation.take().unwrap_or_default();
        vacation.apply_patch(PatchTarget::Update(Id::singleton()), changes, response, ())?;
        state.script.set_vacation(vacation);

        self.managed_script_save(access_token, account_id, state)
            .await?
            .map_err(|err| {
                match err {
                    SaveError::Conflict => SetError::forbidden().with_description(
                        "Another process modified the vacation response, please try again.",
                    ),
                    SaveError::Invalid(err) => {
                        SetError::invalid_properties().with_description(err.to_string())
                    }
                }
                .into()
            })
    }
}
