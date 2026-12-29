/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::api::dispatch::RequestDispatch;
use common::{Server, auth::AccessToken, network::memory::MemoryReservation};
use compact_str::format_compact;
use http_proto::HttpSessionData;
use jmap_proto::{
    request::{Request, RequestMethod, capability::Capability, method::MethodName},
    response::Response,
};
use std::future::Future;

pub trait RequestHandler: Sync + Send {
    fn handle_jmap_request<'x>(
        &self,
        request: Request<'x>,
        access_token: &AccessToken,
        session: &HttpSessionData,
        reservation: &mut MemoryReservation,
    ) -> impl Future<Output = Response<'x>> + Send;
}

impl RequestHandler for Server {
    async fn handle_jmap_request<'x>(
        &self,
        request: Request<'x>,
        access_token: &AccessToken,
        session: &HttpSessionData,
        reservation: &mut MemoryReservation,
    ) -> Response<'x> {
        let using = request.using;
        let mut response = Response::new(
            access_token.session_state(),
            request.created_ids,
            request.method_calls.len(),
        )
        .with_max_objects_in_set(self.core.jmap.set_max_objects);

        let mut calls = request.method_calls.into_iter();
        while let Some(mut call) = calls.next() {
            // Resolve result and id references
            if let Err(error) = response.resolve_references(&mut call.method) {
                let method_error = error.clone();

                trc::error!(error.span_id(session.session_id));

                response.push_response(call.id, MethodName::error(), method_error);
                continue;
            }

            if !matches!(call.method, RequestMethod::Error(_)) {
                let capability = call.name.capability();
                if capability != Capability::Stalwart && !using.contains(capability) {
                    response.push_response(
                        call.id,
                        MethodName::error(),
                        trc::JmapEvent::UnknownMethod.into_err().details(format_compact!(
                            "Method {} requires capability {} which is not present in the \"using\" property.",
                            call.name,
                            capability.as_str()
                        )),
                    );
                    continue;
                }
            }

            let mut next_call = Some(call);
            while let Some(call) = next_call.take() {
                let dispatch = RequestDispatch {
                    server: self,
                    access_token,
                    session,
                    using,
                    name: call.name,
                };
                let result = dispatch.run(call.method, &mut next_call, reservation).await;
                if let Some(next_call) = &mut next_call {
                    next_call.id.clone_from(&call.id);
                }

                match result {
                    Ok(method_response) => {
                        if response.echo_created_ids || calls.len() > 0 {
                            method_response.update_created_ids(&mut response);
                        }
                        response.push_response(call.id, call.name, method_response);
                    }
                    Err(error) => {
                        let method_error = error.clone();

                        trc::error!(
                            error
                                .span_id(session.session_id)
                                .ctx_unique(trc::Key::AccountId, access_token.account_id())
                                .caused_by(call.name.as_str())
                        );

                        response.push_error(call.id, method_error);
                    }
                }
            }
        }

        response
    }
}
