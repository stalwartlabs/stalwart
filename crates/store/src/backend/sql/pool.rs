/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use std::thread::available_parallelism;

const CONNECTIONS_PER_CORE: usize = 4;
const MIN_CONNECTIONS: usize = 16;
const MAX_CONNECTIONS: usize = 32;

pub(crate) fn default_pool_max_connections() -> usize {
    available_parallelism()
        .map_or(MIN_CONNECTIONS, |cores| {
            cores.get().saturating_mul(CONNECTIONS_PER_CORE)
        })
        .clamp(MIN_CONNECTIONS, MAX_CONNECTIONS)
}
