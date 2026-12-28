/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jmap_proto::{
    error::set::SetError,
    method::{
        copy::{CopyRequest, CopyResponse},
        set::SetRequest,
    },
    object::JmapObject,
    request::{
        Call, MaybeInvalid, RequestMethod, SetRequestMethod, method::MethodObject,
        reference::MaybeResultReference,
    },
    types::state::State,
};
use std::mem;
use types::id::Id;
use utils::map::vec_map::VecMap;

pub type Copied<'x, T> = (CopyResponse<T>, Option<Call<RequestMethod<'x>>>);

pub struct CopyContext<T: JmapObject> {
    pub response: CopyResponse<T>,
    originals: Option<Vec<MaybeInvalid<Id>>>,
    destroy_from_if_in_state: Option<State>,
}

impl<T: JmapObject> CopyContext<T> {
    pub fn new(request: &mut CopyRequest<'_, T>, old_state: State) -> Self {
        CopyContext {
            response: CopyResponse {
                from_account_id: request.from_account_id,
                account_id: request.account_id,
                new_state: old_state.clone(),
                old_state,
                created: VecMap::with_capacity(request.create.len()),
                not_created: mem::take(&mut request.not_created),
                destroyed: None,
            },
            originals: request
                .on_success_destroy_original
                .unwrap_or(false)
                .then(Vec::new),
            destroy_from_if_in_state: request.destroy_from_if_in_state.take(),
        }
    }

    pub fn reject(&mut self, create_id: String, err: SetError<T::Property>) {
        self.response.not_created.append(create_id, err);
    }

    pub fn reject_missing_source(&mut self, create_id: String, source_id: Id) {
        let err = SetError::not_found().with_description(format!(
            "Item {} not found in account {}.",
            source_id, self.response.from_account_id
        ));
        self.reject(create_id, err);
    }

    pub fn copied(&mut self, source_id: Id) {
        if let Some(originals) = &mut self.originals {
            originals.push(MaybeInvalid::Value(source_id));
        }
    }

    pub fn finish<'x>(
        self,
        object: MethodObject,
        set_request: impl FnOnce(Box<SetRequest<'x, T>>) -> SetRequestMethod<'x>,
    ) -> Copied<'x, T> {
        let destroy_originals = self
            .originals
            .filter(|originals| !originals.is_empty())
            .map(|originals| {
                Call::implicit_set(
                    object,
                    set_request(Box::new(SetRequest {
                        account_id: self.response.from_account_id,
                        if_in_state: self.destroy_from_if_in_state,
                        destroy: Some(MaybeResultReference::Value(originals)),
                        ..Default::default()
                    })),
                )
            });
        (self.response, destroy_originals)
    }
}
