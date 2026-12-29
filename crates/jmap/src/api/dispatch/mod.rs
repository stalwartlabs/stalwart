/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod copy;
mod get;
mod parse;
mod query;
mod set;

use crate::{
    api::auth::JmapAuthorization,
    blob::{get::BlobOperations, upload::BlobUpload},
    changes::get::ChangesLookup,
    changes::query::QueryChanges,
    email::import::EmailImport,
    email::snippet::EmailSearchSnippet,
    mdn::parse::MdnParse,
    mdn::send::JmapMdnSend,
    registry::mapping::account::passkey::PasskeyRegistrationOptions,
    sieve::validate::SieveScriptValidate,
};
use common::{Server, auth::AccessToken, network::memory::MemoryReservation};
use http_proto::HttpSessionData;
use jmap_proto::{
    request::{
        Call, RequestMethod,
        capability::{Capability, CapabilityIds},
        method::MethodName,
    },
    response::ResponseMethod,
};
use registry::schema::enums::Permission;
use std::time::Instant;
use trc::JmapEvent;

pub(crate) struct RequestDispatch<'a> {
    pub server: &'a Server,
    pub access_token: &'a AccessToken,
    pub session: &'a HttpSessionData,
    pub using: CapabilityIds,
    pub name: MethodName,
}

impl RequestDispatch<'_> {
    pub async fn run<'x>(
        &self,
        mut method: RequestMethod<'x>,
        next_call: &mut Option<Call<RequestMethod<'x>>>,
        reservation: &mut MemoryReservation,
    ) -> trc::Result<ResponseMethod<'x>> {
        let op_start = Instant::now();
        let &RequestDispatch {
            server,
            access_token,
            session,
            using,
            name,
        } = self;

        access_token.assert_has_jmap_permission(&method, name.obj)?;
        access_token.resolve_accounts(&mut method, name)?;

        let response = match method {
            RequestMethod::Get(request) => self.get(request, reservation).await?,
            RequestMethod::Query(request) => self.query(request).await?,
            RequestMethod::Set(request) => self.set(request, next_call).await?,
            RequestMethod::Changes(request) => {
                server
                    .changes(*request, name.obj, access_token, using)
                    .await?
            }
            RequestMethod::Copy(request) => self.copy(request, next_call).await?,
            RequestMethod::ImportEmail(request) => server
                .email_import(*request, access_token, session, using)
                .await?
                .into(),
            RequestMethod::Parse(request) => self.parse(request, reservation).await?,
            RequestMethod::MdnSend(request) => {
                access_token.enforce_permission(Permission::EmailSend)?;
                access_token.enforce_permission(Permission::JmapEmailUpdate)?;
                if !using.contains(Capability::Mail) {
                    return Err(trc::JmapEvent::UnknownMethod
                        .into_err()
                        .details("MDN/send requires the urn:ietf:params:jmap:mail capability"));
                }

                server
                    .mdn_send(*request, &session.instance, session.session_id, next_call)
                    .await?
                    .into()
            }
            RequestMethod::MdnParse(request) => {
                server.mdn_parse(*request, access_token).await?.into()
            }
            RequestMethod::QueryChanges(request) => server
                .query_changes(request, access_token, using)
                .await?
                .into(),
            RequestMethod::SearchSnippet(request) => server
                .email_search_snippet(*request, access_token)
                .await?
                .into(),
            RequestMethod::ValidateScript(request) => server
                .sieve_script_validate(*request, access_token)
                .await?
                .into(),
            RequestMethod::PasskeyRegistrationOptions(request) => server
                .passkey_registration_options(*request, session.remote_ip)
                .await?
                .into(),
            RequestMethod::LookupBlob(request) => server.blob_lookup(*request).await?.into(),
            RequestMethod::UploadBlob(request) => server
                .blob_upload_many(*request, access_token)
                .await?
                .into(),
            RequestMethod::Echo(request) => request.into(),
            RequestMethod::Error(error) => return Err(error),
        };

        trc::event!(
            Jmap(JmapEvent::MethodCall),
            Command = name.as_str(),
            SpanId = session.session_id,
            AccountId = access_token.account_id(),
            Elapsed = op_start.elapsed(),
        );

        Ok(response)
    }
}
