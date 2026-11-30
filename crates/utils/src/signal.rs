/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::UnwrapFailure;

#[cfg(unix)]
use tokio::signal::unix::{Signal, SignalKind, signal};
#[cfg(windows)]
use tokio::signal::windows::{CtrlC, CtrlClose, CtrlShutdown, ctrl_c, ctrl_close, ctrl_shutdown};

#[cfg(unix)]
pub struct ReloadSignal {
    hangup: Signal,
}

#[cfg(unix)]
impl ReloadSignal {
    pub fn new() -> Self {
        Self {
            hangup: signal(SignalKind::hangup()).failed("start signal handler"),
        }
    }

    pub async fn recv(&mut self) {
        if self.hangup.recv().await.is_none() {
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(windows)]
pub struct ReloadSignal;

#[cfg(windows)]
impl ReloadSignal {
    pub fn new() -> Self {
        Self
    }

    pub async fn recv(&mut self) {
        std::future::pending::<()>().await;
    }
}

#[cfg(unix)]
pub struct ShutdownSignals {
    terminate: Signal,
    interrupt: Signal,
}

#[cfg(unix)]
impl ShutdownSignals {
    pub fn new() -> Self {
        Self {
            terminate: signal(SignalKind::terminate()).failed("start signal handler"),
            interrupt: signal(SignalKind::interrupt()).failed("start signal handler"),
        }
    }

    pub async fn recv(&mut self) -> &'static str {
        tokio::select! {
            _ = self.terminate.recv() => "SIGTERM",
            _ = self.interrupt.recv() => "SIGINT",
        }
    }
}

#[cfg(windows)]
pub struct ShutdownSignals {
    ctrl_c: CtrlC,
    ctrl_close: CtrlClose,
    ctrl_shutdown: CtrlShutdown,
}

#[cfg(windows)]
impl ShutdownSignals {
    pub fn new() -> Self {
        Self {
            ctrl_c: ctrl_c().failed("start signal handler"),
            ctrl_close: ctrl_close().failed("start signal handler"),
            ctrl_shutdown: ctrl_shutdown().failed("start signal handler"),
        }
    }

    pub async fn recv(&mut self) -> &'static str {
        tokio::select! {
            _ = self.ctrl_c.recv() => "SIGINT",
            _ = self.ctrl_close.recv() => "CTRL_CLOSE",
            _ = self.ctrl_shutdown.recv() => "CTRL_SHUTDOWN",
        }
    }
}

impl Default for ReloadSignal {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for ShutdownSignals {
    fn default() -> Self {
        Self::new()
    }
}
