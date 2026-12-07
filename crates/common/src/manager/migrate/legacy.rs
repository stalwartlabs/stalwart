/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use registry::{
    pickle::{Block, Pickle, PickledStream},
    schema::structs::{MtaRelayAuthBasic, SecretKey, SecretKeyOptional},
};

#[cfg(feature = "enterprise")]
use registry::types::{datetime::UTCDateTime, map::Map};

const MTA_ROUTE_RELAY: u16 = 1;

#[derive(Debug, Clone, Copy)]
pub(super) struct RetiredSlot {
    slot: u64,
    flag: u64,
}

impl RetiredSlot {
    pub const RELAY_AUTH_USERNAME: Self = Self::new(2, 0);
    pub const ALARM_TEMPLATE: Self = Self::new(5, 3);
    pub const SCHEDULING_EMAIL_TEMPLATE: Self = Self::new(7, 4);
    pub const SCHEDULING_RSVP_TEMPLATE: Self = Self::new(8, 5);

    const fn new(slot: u64, flag: u64) -> Self {
        Self { slot, flag }
    }

    pub fn is_set(self, block: &Block) -> bool {
        block.has(self.slot) && block.flag(self.flag)
    }
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
impl RetiredSlot {
    pub const DOMAIN_LOGO: Self = Self::new(5, 2);
    pub const TENANT_LOGO: Self = Self::new(2, 0);
    pub const ENTERPRISE_LOGO: Self = Self::new(2, 0);
}
// SPDX-SnippetEnd

#[derive(Debug, PartialEq, Eq)]
pub(super) enum LegacyRelayAuth {
    Absent,
    Partial,
    Complete(MtaRelayAuthBasic),
}

impl LegacyRelayAuth {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut stream = PickledStream::new(bytes)?;
        if u16::unpickle(&mut stream)? != MTA_ROUTE_RELAY {
            return Some(LegacyRelayAuth::Absent);
        }
        let block = stream.open_block()?;
        if block.has(0) {
            skip_string(&mut stream)?;
        }
        let secret = if block.has(1) {
            SecretKeyOptional::unpickle(&mut stream)?
        } else {
            SecretKeyOptional::None
        };
        let username = if RetiredSlot::RELAY_AUTH_USERNAME.is_set(&block) {
            Some(String::unpickle(&mut stream)?).filter(|username| !username.is_empty())
        } else {
            None
        };
        let secret = match secret {
            SecretKeyOptional::None => None,
            SecretKeyOptional::Value(value) => Some(SecretKey::Value(value)),
            SecretKeyOptional::EnvironmentVariable(value) => {
                Some(SecretKey::EnvironmentVariable(value))
            }
            SecretKeyOptional::File(value) => Some(SecretKey::File(value)),
        };
        Some(match (username, secret) {
            (Some(username), Some(secret)) => {
                LegacyRelayAuth::Complete(MtaRelayAuthBasic { username, secret })
            }
            (None, None) => LegacyRelayAuth::Absent,
            _ => LegacyRelayAuth::Partial,
        })
    }
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
pub(super) fn domain_logo(bytes: &[u8]) -> Option<String> {
    let mut stream = PickledStream::new(bytes)?;
    let block = stream.open_block()?;
    if !RetiredSlot::DOMAIN_LOGO.is_set(&block) {
        return None;
    }
    if block.has(0) {
        skip_string(&mut stream)?;
    }
    if block.has(1) {
        Map::<String>::unpickle(&mut stream)?;
    }
    if block.has(3) {
        UTCDateTime::unpickle(&mut stream)?;
    }
    if block.has(4) && block.flag(1) {
        skip_string(&mut stream)?;
    }
    String::unpickle(&mut stream)
}

#[cfg(feature = "enterprise")]
pub(super) fn tenant_logo(bytes: &[u8]) -> Option<String> {
    let mut stream = PickledStream::new(bytes)?;
    let block = stream.open_block()?;
    if !RetiredSlot::TENANT_LOGO.is_set(&block) {
        return None;
    }
    if block.has(0) {
        skip_string(&mut stream)?;
    }
    if block.has(1) {
        UTCDateTime::unpickle(&mut stream)?;
    }
    String::unpickle(&mut stream)
}

#[cfg(feature = "enterprise")]
pub(super) fn enterprise_logo(bytes: &[u8]) -> Option<String> {
    let mut stream = PickledStream::new(bytes)?;
    let block = stream.open_block()?;
    if !RetiredSlot::ENTERPRISE_LOGO.is_set(&block) {
        return None;
    }
    if block.has(0) {
        SecretKeyOptional::unpickle(&mut stream)?;
    }
    if block.has(1) {
        SecretKeyOptional::unpickle(&mut stream)?;
    }
    String::unpickle(&mut stream)
}
// SPDX-SnippetEnd

fn skip_string(stream: &mut PickledStream<'_>) -> Option<()> {
    let len = usize::try_from(stream.read_varint()?).ok()?;
    stream.read_bytes(len).map(|_| ())
}

pub(super) fn has_retired(bytes: &[u8], slots: &[RetiredSlot]) -> bool {
    PickledStream::new(bytes)
        .and_then(|mut stream| stream.open_block())
        .is_some_and(|block| slots.iter().any(|slot| slot.is_set(&block)))
}

pub(super) fn has_relay_auth(bytes: &[u8]) -> bool {
    !matches!(LegacyRelayAuth::read(bytes), Some(LegacyRelayAuth::Absent))
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/manager/migrate/legacy/tests.rs"]
mod tests;
