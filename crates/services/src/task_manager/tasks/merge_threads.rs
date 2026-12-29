/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::task_manager::outcome::{Failure, Outcome, RetryClass};
use common::{Server, storage::index::ObjectIndexBuilder};
use email::message::{ingest::ThreadMerge, messagedata::MessageData};
use registry::schema::structs::TaskMergeThreads;
use std::{collections::hash_map::Entry, ops::RangeInclusive, str::FromStr, time::Duration};
use store::{
    IterateParams, Key, U32_LEN, U128_LEN, ValueKey,
    ahash::AHashMap,
    rand::RngExt,
    write::{BatchBuilder, IndexPropertyClass, MergeResult, ValueClass, key::DeserializeBigEndian},
};
use trc::AddContext;
use types::{
    collection::{Collection, SyncCollection},
    field::EmailField,
};
use utils::hash128::Hash128;

const MAX_RETRIES: usize = 5;
const MAX_PASSES: usize = 5;
const RETRY_BACKOFF_MS: RangeInclusive<u64> = 50..=300;
const MAX_LINKED_MESSAGE_IDS: usize = 400_000;
const TASK_NODE: u32 = 0;

#[cfg(stalwart_tests)]
pub static MERGE_PASS_BARRIER: std::sync::Mutex<
    Option<(u32, std::sync::Arc<tokio::sync::Barrier>)>,
> = std::sync::Mutex::new(None);

#[derive(Debug)]
struct ThreadBucket {
    rows: Vec<BucketRow>,
    threads: AHashMap<u32, u32>,
    message_ids: AHashMap<u128, u32>,
    parents: Vec<u32>,
}

#[derive(Debug)]
struct BucketRow {
    thread_id: u32,
    document_id: u32,
    node: u32,
}

impl ThreadBucket {
    fn new(message_ids: &[u128]) -> Self {
        Self {
            rows: Vec::new(),
            threads: AHashMap::new(),
            message_ids: message_ids.iter().map(|id| (*id, TASK_NODE)).collect(),
            parents: vec![TASK_NODE],
        }
    }

    fn push(&mut self, thread_id: u32, document_id: u32, message_ids: &[u8]) {
        let next_node = self.parents.len() as u32;
        let node = *self.threads.entry(thread_id).or_insert(next_node);
        if node == next_node {
            self.parents.push(node);
        }
        self.rows.push(BucketRow {
            thread_id,
            document_id,
            node,
        });

        for id in message_ids.as_chunks::<U128_LEN>().0 {
            let is_full = self.message_ids.len() >= MAX_LINKED_MESSAGE_IDS;
            match self.message_ids.entry(u128::from_be_bytes(*id)) {
                Entry::Occupied(entry) => {
                    let linked = *entry.get();
                    self.link(node, linked);
                }
                Entry::Vacant(entry) if !is_full => {
                    entry.insert(node);
                }
                Entry::Vacant(_) => (),
            }
        }
    }

    fn link(&mut self, a: u32, b: u32) {
        let (a, b) = (self.root(a), self.root(b));
        self.parents[a.max(b) as usize] = a.min(b);
    }

    fn root(&mut self, mut node: u32) -> u32 {
        loop {
            let parent = self.parents[node as usize];
            if parent == node {
                return node;
            }
            let grandparent = self.parents[parent as usize];
            self.parents[node as usize] = grandparent;
            node = grandparent;
        }
    }

    fn connected_threads(mut self) -> ThreadMerge {
        let mut thread_merge = ThreadMerge::new();
        for row in std::mem::take(&mut self.rows) {
            if self.root(row.node) == TASK_NODE {
                thread_merge.add(row.thread_id, row.document_id);
            }
        }
        thread_merge
    }
}

pub(crate) trait MergeThreadsTask: Sync + Send {
    fn merge_threads(&self, threads: &TaskMergeThreads) -> impl Future<Output = Outcome> + Send;
}

impl MergeThreadsTask for Server {
    async fn merge_threads(&self, threads: &TaskMergeThreads) -> Outcome {
        match merge_threads(self, threads).await {
            Ok(outcome) => outcome,
            Err(err) => {
                let result = Outcome::error(&err);
                trc::error!(
                    err.account_id(threads.account_id.document_id())
                        .details("Failed to merge threads")
                );
                result
            }
        }
    }
}

async fn merge_threads(
    server: &Server,
    task_merge_threads: &TaskMergeThreads,
) -> trc::Result<Outcome> {
    #[cfg(stalwart_tests)]
    if task_merge_threads.thread_name == "bench-transient" {
        return Ok(Outcome::transient("Simulated transient failure"));
    }

    let Ok(thread_hash) = Hash128::from_str(&task_merge_threads.thread_name) else {
        return Ok(Outcome::fatal("Invalid thread hash"));
    };
    let Ok(message_ids) = task_merge_threads
        .message_ids
        .iter()
        .map(|id| u128::from_str(id))
        .collect::<Result<Vec<_>, _>>()
    else {
        return Ok(Outcome::fatal("Invalid message ids"));
    };

    let account_id = task_merge_threads.account_id.document_id();
    let mut try_count = 0;

    let from_key = ValueKey {
        account_id,
        collection: Collection::Email.into(),
        document_id: u32::MAX,
        class: ValueClass::IndexProperty(IndexPropertyClass::Hash {
            property: EmailField::Threading.into(),
            hash: thread_hash,
        }),
    };
    let to_key = ValueKey {
        account_id,
        collection: Collection::Email.into(),
        document_id: 0,
        class: ValueClass::IndexProperty(IndexPropertyClass::Hash {
            property: EmailField::Threading.into(),
            hash: thread_hash,
        }),
    };
    let mut prefix = from_key.serialize(0);
    let key_len = prefix.len();
    let document_id_pos = key_len - U32_LEN;
    prefix.truncate(document_id_pos);
    let mut passes = 0;
    let mut destroyed_threads: Vec<u32> = Vec::new();

    'retry: loop {
        // Merge threads
        let mut bucket = ThreadBucket::new(&message_ids);

        // Find thread ids
        server
            .store()
            .iterate(
                IterateParams::new(from_key.clone(), to_key.clone()).ascending(),
                |key, value| {
                    if key.len() == key_len && key.starts_with(&prefix) {
                        bucket.push(
                            value.deserialize_be_u32(0)?,
                            !key.deserialize_be_u32(document_id_pos)?,
                            value.get(U32_LEN..).unwrap_or_default(),
                        );
                    }

                    Ok(true)
                },
            )
            .await
            .caused_by(trc::location!())?;

        let thread_merge = bucket.connected_threads();
        if thread_merge.num_thread_ids() < 2 {
            // Another process merged the threads already?
            return Ok(Outcome::done());
        }

        if passes == MAX_PASSES {
            return Ok(Outcome::Retry(Failure::new(
                RetryClass::Contention,
                "Threads keep forking while merging",
            )));
        }

        let thread_id = if passes == 0 {
            thread_merge.merge_thread_id()
        } else {
            thread_merge.lowest_thread_id()
        };

        // Move messages to the new threadId
        let mut moves = thread_merge
            .thread_groups()
            .filter(|(group_thread_id, _)| **group_thread_id != thread_id)
            .flat_map(|(&group_thread_id, document_ids)| {
                document_ids
                    .iter()
                    .copied()
                    .map(Some)
                    .chain([None])
                    .map(move |document_id| (group_thread_id, document_id))
            })
            .collect::<Vec<_>>()
            .into_iter()
            .peekable();
        let mut moved = false;

        while moves.peek().is_some() {
            let mut batch = BatchBuilder::new();
            batch.with_account_id(account_id);
            let mut merged_threads = Vec::new();

            if destroyed_threads.contains(&thread_id) {
                batch
                    .with_collection(Collection::Thread)
                    .with_document(thread_id)
                    .log_container_insert(SyncCollection::Thread);
            }

            while let Some((group_thread_id, document_id)) = moves.next() {
                let Some(document_id) = document_id else {
                    batch
                        .with_collection(Collection::Thread)
                        .with_document(group_thread_id)
                        .log_container_delete(SyncCollection::Thread);
                    merged_threads.push(group_thread_id);
                    if batch.is_large_batch() {
                        break;
                    }
                    continue;
                };
                let Some(data) = server
                    .store()
                    .get_value::<MessageData>(ValueKey::archive(
                        account_id,
                        Collection::Email,
                        document_id,
                    ))
                    .await
                    .caused_by(trc::location!())?
                else {
                    continue;
                };
                if data.thread_id != group_thread_id {
                    try_count += 1;
                    if try_count > MAX_RETRIES {
                        return Ok(Outcome::Retry(Failure::new(
                            RetryClass::Contention,
                            "Thread ids keep changing while merging",
                        )));
                    }
                    retry_backoff().await;
                    continue 'retry;
                }

                // Update thread id
                let mut new_data = data.clone();
                new_data.thread_id = thread_id;
                batch
                    .with_collection(Collection::Email)
                    .with_document(document_id)
                    .custom(
                        ObjectIndexBuilder::new()
                            .with_current(data)
                            .with_changes(new_data),
                    )
                    .caused_by(trc::location!())?;

                // Update thread index property
                batch.merge_fnc(
                    ValueClass::IndexProperty(IndexPropertyClass::Hash {
                        property: EmailField::Threading.into(),
                        hash: thread_hash,
                    }),
                    move |_, bytes| {
                        let mut thread_index = bytes
                            .filter(|v| v.len() > U32_LEN)
                            .ok_or_else(|| {
                                trc::StoreEvent::AssertValueFailed
                                    .into_err()
                                    .details("Message no longer exists.")
                                    .caused_by(trc::location!())
                            })?
                            .to_vec();

                        if thread_index.as_slice().deserialize_be_u32(0)? != group_thread_id {
                            return Err(trc::StoreEvent::AssertValueFailed
                                .into_err()
                                .details(
                                    "Thread id mismatch, likely due to concurrent modification.",
                                )
                                .caused_by(trc::location!()));
                        }

                        thread_index[0..U32_LEN].copy_from_slice(&thread_id.to_be_bytes());

                        Ok(MergeResult::Update(thread_index))
                    },
                );
                moved = true;
                let is_last_of_thread = matches!(moves.peek(), Some((_, None)));
                if batch.is_large_batch() && !is_last_of_thread {
                    break;
                }
            }

            if !moved {
                return Ok(Outcome::done());
            }

            match server.commit_batch(batch).await {
                Ok(_) => {
                    destroyed_threads.retain(|destroyed| *destroyed != thread_id);
                    destroyed_threads.append(&mut merged_threads);
                }
                Err(err) if err.is_assertion_failure() && try_count < MAX_RETRIES => {
                    retry_backoff().await;
                    try_count += 1;
                    continue 'retry;
                }
                Err(err) => {
                    return Err(err.caused_by(trc::location!()));
                }
            }
        }
        passes += 1;

        #[cfg(stalwart_tests)]
        {
            let barrier = MERGE_PASS_BARRIER.lock().ok().and_then(|mut slot| {
                slot.take_if(|(barrier_account_id, _)| *barrier_account_id == account_id)
                    .map(|(_, barrier)| barrier)
            });
            if let Some(barrier) = barrier {
                barrier.wait().await;
                barrier.wait().await;
            }
        }
    }
}

async fn retry_backoff() {
    let backoff = store::rand::rng().random_range(RETRY_BACKOFF_MS);
    Box::pin(tokio::time::sleep(Duration::from_millis(backoff))).await;
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/services/src/task_manager/tasks/merge_threads/tests.rs"]
mod tests;
