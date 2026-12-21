/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    context::{ActiveDevice, EasContext},
    response::EasResponse,
};
use crate::{cache::ExchangeCacheFetch, store::eas::EasStore};
use common::Server;
use exchange_proto::eas::{
    http::Command,
    status::{CommonStatus, HttpOutcome},
};
use store::rand::{self, RngExt};

const TEMPORARY_KEYS: std::ops::RangeInclusive<u32> = 100_000_000..=999_999_999;
const PERMANENT_KEYS: std::ops::RangeInclusive<u32> = 1_000_000_000..=u32::MAX;

pub struct PolicyKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WipeState {
    None,
    Device,
    AccountOnly,
    Wiped,
}

pub enum DeviceGate {
    Allow,
    Refuse(EasResponse),
}

impl PolicyKey {
    pub fn new_temporary() -> u32 {
        rand::rng().random_range(TEMPORARY_KEYS)
    }

    pub fn new_permanent() -> u32 {
        rand::rng().random_range(PERMANENT_KEYS)
    }
}

impl WipeState {
    pub const fn from_code(code: u8) -> Self {
        match code {
            1 => WipeState::Device,
            2 => WipeState::AccountOnly,
            3 => WipeState::Wiped,
            _ => WipeState::None,
        }
    }

    pub const fn code(self) -> u8 {
        match self {
            WipeState::None => 0,
            WipeState::Device => 1,
            WipeState::AccountOnly => 2,
            WipeState::Wiped => 3,
        }
    }

    pub const fn is_pending(self) -> bool {
        matches!(self, WipeState::Device | WipeState::AccountOnly)
    }

    pub const fn is_evictable(self) -> bool {
        matches!(self, WipeState::None | WipeState::Wiped)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            WipeState::None => "none",
            WipeState::Device => "device",
            WipeState::AccountOnly => "accountOnly",
            WipeState::Wiped => "wiped",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        hashify::map!(value.as_bytes(), WipeState,
            "none" => WipeState::None,
            "device" => WipeState::Device,
            "accountOnly" => WipeState::AccountOnly,
            "wiped" => WipeState::Wiped,
        )
        .copied()
    }

    pub const fn can_request(self, next: WipeState) -> bool {
        !matches!(self, WipeState::Wiped) && !matches!(next, WipeState::Wiped)
    }

    pub fn owner_may_request(self, next: WipeState) -> bool {
        self == WipeState::None || self == next
    }
}

pub trait EasDeviceAccess: Sync + Send {
    fn eas_device(
        &self,
        account_id: u32,
        device_id: &str,
        device_type: &str,
    ) -> impl Future<Output = trc::Result<ActiveDevice>> + Send;

    fn eas_gate(
        &self,
        ctx: &EasContext<'_>,
        command: Command,
    ) -> impl Future<Output = trc::Result<DeviceGate>> + Send;
}

impl EasDeviceAccess for Server {
    async fn eas_device(
        &self,
        account_id: u32,
        device_id: &str,
        device_type: &str,
    ) -> trc::Result<ActiveDevice> {
        let cache = self.get_cached_exchange(account_id).await?;
        if let Some(device) = cache.device(device_id) {
            return Ok(ActiveDevice::from(device));
        }
        let device = self
            .register_eas_device(
                account_id,
                device_id,
                device_type,
                self.core.exchange.max_devices,
            )
            .await?;
        Ok(ActiveDevice {
            slot: device.slot,
            policy_key: device.policy_key,
            wipe: device.wipe,
        })
    }

    async fn eas_gate(&self, ctx: &EasContext<'_>, command: Command) -> trc::Result<DeviceGate> {
        match WipeState::from_code(ctx.device.wipe) {
            WipeState::AccountOnly if !ctx.version.is_16() => {
                return Ok(DeviceGate::Refuse(EasResponse::Http(
                    HttpOutcome::Forbidden,
                )));
            }
            WipeState::Wiped => {
                return Ok(DeviceGate::Refuse(EasResponse::Http(
                    HttpOutcome::Forbidden,
                )));
            }
            state if state.is_pending() && command != Command::Provision => {
                return Ok(DeviceGate::Refuse(EasResponse::status(
                    command,
                    CommonStatus::REMOTE_WIPE_REQUESTED.into(),
                )));
            }
            _ => {}
        }

        Ok(DeviceGate::Allow)
    }
}
