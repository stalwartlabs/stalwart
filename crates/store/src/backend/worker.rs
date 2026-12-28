/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use rayon::ThreadPool;
use tokio::{
    runtime::{Handle, RuntimeFlavor},
    sync::{Semaphore, oneshot},
};

const MIN_POOL_WORKERS: usize = 4;
const READ_PERMITS_PER_WORKER: usize = 4;

#[derive(Clone, Copy)]
pub(crate) enum Access {
    Read,
    Write,
}

pub(crate) struct BlockingPermits {
    reads: Semaphore,
    writes: Semaphore,
}

pub(crate) fn pool_workers(configured: Option<u64>) -> usize {
    configured
        .filter(|v| *v > 0)
        .map(|v| v as usize)
        .unwrap_or_else(num_cpus::get)
        .max(MIN_POOL_WORKERS)
}

impl BlockingPermits {
    pub(crate) fn new(pool_workers: usize) -> Self {
        Self {
            reads: Semaphore::new(
                pool_workers
                    .saturating_mul(READ_PERMITS_PER_WORKER)
                    .min(Semaphore::MAX_PERMITS),
            ),
            writes: Semaphore::new(pool_workers.min(Semaphore::MAX_PERMITS)),
        }
    }

    pub(crate) fn block<U, V>(&self, access: Access, f: U) -> impl Future<Output = trc::Result<V>>
    where
        U: FnMut() -> trc::Result<V> + Send,
        V: Send,
    {
        let permits = match access {
            Access::Read => &self.reads,
            Access::Write => &self.writes,
        };
        async move {
            let _permit = match permits.try_acquire() {
                Ok(permit) => permit,
                Err(_) => permits.acquire().await.map_err(|err| {
                    trc::EventType::Server(trc::ServerEvent::ThreadError).reason(err)
                })?,
            };
            block(f)
        }
    }
}

pub(crate) async fn spawn<U, V>(pool: &ThreadPool, f: U) -> trc::Result<V>
where
    U: FnOnce() -> trc::Result<V> + Send + 'static,
    V: Send + 'static,
{
    let (tx, rx) = oneshot::channel();

    pool.spawn(move || {
        tx.send(f()).ok();
    });

    match rx.await {
        Ok(result) => result,
        Err(err) => Err(trc::EventType::Server(trc::ServerEvent::ThreadError).reason(err)),
    }
}

pub(crate) async fn spawn_long<U, V>(f: U) -> trc::Result<V>
where
    U: FnOnce() -> trc::Result<V> + Send + 'static,
    V: Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(result) => result,
        Err(err) => Err(trc::EventType::Server(trc::ServerEvent::ThreadError).reason(err)),
    }
}

pub(crate) fn block<U, V>(mut f: U) -> trc::Result<V>
where
    U: FnMut() -> trc::Result<V> + Send,
    V: Send,
{
    #[cfg(stalwart_tests)]
    let mut f = super::block_hook::wrap(&mut f);
    match Handle::try_current().map(|handle| handle.runtime_flavor()) {
        Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(&mut f),
        _ => f(),
    }
}
