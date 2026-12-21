/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::device::WipeState;
use crate::store::{
    account::{ArchivedEasDevice, ExchangeAccount, ExchangeAccountStore},
    eas::{DeviceRemoval, EasDeviceState, EasStore},
};
use common::{
    Server,
    auth::{AccessToken, oauth::scope::OAuthScopes},
};
use http_proto::{
    HttpRequest, HttpResponse, JsonProblemResponse, JsonResponse, ToHttpResponse, form_urlencoded,
    request::fetch_body,
};
use hyper::{Method, StatusCode};
use registry::{schema::enums::Permission, types::datetime::UTCDateTime};
use serde_json::{Value, json};
use std::str::FromStr;
use types::id::Id;

const DEVICES_SEGMENT: &str = "devices";
const ACCOUNT_PARAM: &str = "account";
const WIPE_FIELD: &str = "wipe";
const MAX_BODY_SIZE: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceRoute {
    List,
    Device(u16),
    Unknown,
}

pub trait EasDeviceApi: Sync + Send {
    fn handle_eas_devices(
        &self,
        request: HttpRequest,
        route: DeviceRoute,
        access_token: AccessToken,
        session_id: u64,
    ) -> impl Future<Output = trc::Result<HttpResponse>> + Send;
}

impl DeviceRoute {
    pub fn parse(path: &str) -> Option<Self> {
        let (_, rest) = path.trim_start_matches('/').split_once('/')?;
        let rest = rest.strip_prefix(DEVICES_SEGMENT)?;
        Some(match rest.trim_end_matches('/') {
            "" => DeviceRoute::List,
            slot => slot
                .strip_prefix('/')?
                .parse()
                .map_or(DeviceRoute::Unknown, DeviceRoute::Device),
        })
    }
}

impl EasDeviceApi for Server {
    async fn handle_eas_devices(
        &self,
        mut request: HttpRequest,
        route: DeviceRoute,
        access_token: AccessToken,
        session_id: u64,
    ) -> trc::Result<HttpResponse> {
        let access_token = access_token.assert_allows_oauth_scopes(OAuthScopes::STALWART)?;
        let required = match (route, request.method()) {
            (DeviceRoute::Unknown, _) => return Ok(problem(StatusCode::NOT_FOUND)),
            (DeviceRoute::List, &Method::GET) => Permission::SysAccountGet,
            (DeviceRoute::Device(_), &Method::PATCH | &Method::DELETE) => {
                Permission::SysAccountUpdate
            }
            _ => return Ok(problem(StatusCode::METHOD_NOT_ALLOWED)),
        };
        let account_id = match target_account(self, &request, &access_token, required).await? {
            Ok(account_id) => account_id,
            Err(status) => return Ok(problem(status)),
        };
        let slot = match route {
            DeviceRoute::Device(slot) => slot,
            _ => return list_devices(self, account_id).await,
        };
        let Some(current) = device_wipe(self, account_id, slot).await? else {
            return Ok(problem(StatusCode::NOT_FOUND));
        };
        let privileged = access_token.has_permission(Permission::SysAccountUpdate);
        if request.method() == Method::DELETE {
            if !privileged && current != WipeState::None {
                return Ok(problem(StatusCode::FORBIDDEN));
            }
            let removal = self
                .remove_eas_device(account_id, slot, |device| {
                    privileged || WipeState::from_code(device.wipe) == WipeState::None
                })
                .await?;
            return Ok(match removal {
                DeviceRemoval::Removed => HttpResponse::new(StatusCode::NO_CONTENT),
                DeviceRemoval::Missing => problem(StatusCode::NOT_FOUND),
                DeviceRemoval::Refused => problem(StatusCode::FORBIDDEN),
            });
        }
        let Some(body) = fetch_body(&mut request, MAX_BODY_SIZE, session_id).await else {
            return Ok(problem(StatusCode::PAYLOAD_TOO_LARGE));
        };
        let Some(wipe) = requested_wipe(&body) else {
            return Ok(problem(StatusCode::BAD_REQUEST));
        };
        if !current.can_request(wipe) {
            return Ok(problem(StatusCode::CONFLICT));
        }
        if !privileged && !current.owner_may_request(wipe) {
            return Ok(problem(StatusCode::FORBIDDEN));
        }
        if current == wipe {
            return device_response(self, account_id, slot).await;
        }
        let Some(device) = self
            .update_eas_device(account_id, slot, |device| {
                let current = WipeState::from_code(device.wipe);
                if current.can_request(wipe) && (privileged || current.owner_may_request(wipe)) {
                    device.wipe = wipe.code();
                }
            })
            .await?
        else {
            return Ok(problem(StatusCode::NOT_FOUND));
        };
        if device.wipe != wipe.code() {
            return Ok(problem(StatusCode::CONFLICT));
        }
        Ok(json_response(device_json(
            slot,
            &device.device_id,
            &device.device_type,
            device.created,
            device.wipe,
            last_seen(self, account_id, slot).await?,
        )))
    }
}

async fn target_account(
    server: &Server,
    request: &HttpRequest,
    caller: &AccessToken,
    required: Permission,
) -> trc::Result<Result<u32, StatusCode>> {
    let Some(requested) = request.uri().query().and_then(|query| {
        form_urlencoded::parse(query.as_bytes())
            .find(|(name, _)| name == ACCOUNT_PARAM)
            .map(|(_, value)| value)
    }) else {
        return Ok(Ok(caller.account_id()));
    };
    let account_id = if requested.contains('@') {
        server.account_id_from_email(&requested, false).await?
    } else {
        Id::from_str(&requested).ok().map(|id| id.document_id())
    };
    let Some(account_id) = account_id else {
        return Ok(Err(StatusCode::NOT_FOUND));
    };
    if caller.is_account_id(account_id) {
        return Ok(Ok(account_id));
    }
    if !caller.has_permission(required) {
        return Ok(Err(StatusCode::FORBIDDEN));
    }
    #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
    let target = match server.access_token(account_id).await {
        Ok(target) => AccessToken::new_maybe_invalid(target),
        Err(err) if err.matches(trc::EventType::Security(trc::SecurityEvent::Unauthorized)) => {
            return Ok(Err(StatusCode::NOT_FOUND));
        }
        Err(err) => return Err(err),
    };
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    if caller
        .tenant_id()
        .is_some_and(|tenant_id| target.tenant_id() != Some(tenant_id))
    {
        return Ok(Err(StatusCode::NOT_FOUND));
    }
    // SPDX-SnippetEnd
    Ok(Ok(account_id))
}

async fn list_devices(server: &Server, account_id: u32) -> trc::Result<HttpResponse> {
    let mut list = Vec::new();
    if let Some(archive) = server.exchange_account(account_id).await? {
        let account = archive.unarchive::<ExchangeAccount>()?;
        list.reserve(account.devices.len());
        for device in account.devices.iter() {
            list.push(archived_json(
                device,
                last_seen(server, account_id, device.slot.to_native()).await?,
            ));
        }
    }
    Ok(json_response(Value::Array(list)))
}

async fn device_wipe(
    server: &Server,
    account_id: u32,
    slot: u16,
) -> trc::Result<Option<WipeState>> {
    let Some(archive) = server.exchange_account(account_id).await? else {
        return Ok(None);
    };
    Ok(archive
        .unarchive::<ExchangeAccount>()?
        .devices
        .iter()
        .find(|device| device.slot.to_native() == slot)
        .map(|device| WipeState::from_code(device.wipe)))
}

async fn device_response(server: &Server, account_id: u32, slot: u16) -> trc::Result<HttpResponse> {
    let Some(archive) = server.exchange_account(account_id).await? else {
        return Ok(problem(StatusCode::NOT_FOUND));
    };
    let account = archive.unarchive::<ExchangeAccount>()?;
    let Some(device) = account
        .devices
        .iter()
        .find(|device| device.slot.to_native() == slot)
    else {
        return Ok(problem(StatusCode::NOT_FOUND));
    };
    Ok(json_response(archived_json(
        device,
        last_seen(server, account_id, slot).await?,
    )))
}

async fn last_seen(server: &Server, account_id: u32, slot: u16) -> trc::Result<u64> {
    Ok(match server.eas_device_state(account_id, slot).await? {
        Some(state) => state.unarchive::<EasDeviceState>()?.last_seen.to_native(),
        None => 0,
    })
}

fn requested_wipe(body: &[u8]) -> Option<WipeState> {
    serde_json::from_slice::<Value>(body)
        .ok()?
        .get(WIPE_FIELD)?
        .as_str()
        .and_then(WipeState::parse)
}

fn archived_json(device: &ArchivedEasDevice, last_seen: u64) -> Value {
    device_json(
        device.slot.to_native(),
        device.device_id.as_str(),
        device.device_type.as_str(),
        device.created.to_native(),
        device.wipe,
        last_seen,
    )
}

fn device_json(
    slot: u16,
    device_id: &str,
    device_type: &str,
    created: u64,
    wipe: u8,
    last_seen: u64,
) -> Value {
    json!({
        "id": slot.to_string(),
        "deviceId": device_id,
        "deviceType": device_type,
        "createdAt": timestamp(created),
        "lastSeenAt": (last_seen != 0).then(|| timestamp(last_seen)),
        "wipe": WipeState::from_code(wipe).as_str(),
    })
}

fn json_response(value: Value) -> HttpResponse {
    JsonResponse::new(value).no_cache().into_http_response()
}

fn timestamp(seconds: u64) -> String {
    UTCDateTime::from_timestamp(i64::try_from(seconds).unwrap_or(i64::MAX)).to_string()
}

fn problem(status: StatusCode) -> HttpResponse {
    JsonProblemResponse(status).into_http_response()
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/exchange/src/eas/devices/tests.rs"]
mod tests;
