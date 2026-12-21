/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub mod lookup;
pub mod parse;
pub mod verify;

use common::config::smtp::resolver::MtaStsFailure;
use std::sync::Arc;
use utils::outbound::OutboundError;

#[derive(Debug)]
pub enum Error {
    Dns(mail_auth::Error),
    Http(reqwest::Error),
    Destination(OutboundError),
    InvalidPolicy(String),
    Backoff(Arc<MtaStsFailure>),
}
