/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub mod autodiscover;
pub mod autodiscover_v2;
pub mod legacy_autoconfig;
pub mod pacc;

#[cfg(feature = "exchange")]
pub const EWS_PATH: &str = "/EWS/Exchange.asmx";
