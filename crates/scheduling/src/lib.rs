/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#![warn(clippy::large_futures)]

pub mod api;
pub mod booking;
pub mod busy;
pub mod codes;
pub mod event;
pub mod mail;
pub mod objects;
pub mod poll;
pub mod pow;
pub mod publish;
pub mod registry;
pub mod resolve;
pub mod schedule;
pub mod slots;
pub mod tasks;
pub mod video;

use common::Server;
use std::ops::Deref;

#[derive(Clone, Copy)]
pub(crate) struct Scheduler<'x>(pub &'x Server);

impl Deref for Scheduler<'_> {
    type Target = Server;

    fn deref(&self) -> &Server {
        self.0
    }
}
