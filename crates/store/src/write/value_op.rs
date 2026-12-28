/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{Archive, ArchiveBytes, AssignedIds, PendingId, Slot};
use crate::{U32_LEN, U64_LEN};
use registry::{schema::structs::Task, types::ObjectImpl};
use std::borrow::Cow;
use types::id::Id;

#[derive(Debug, Default)]
pub enum ValueOp {
    Set(SetValue),
    MergeFnc(MergeOperation),
    AtomicAdd(i64),
    AddAndGet(i64),
    #[default]
    Clear,
}

#[derive(Debug)]
pub enum SetValue {
    Fixed(Vec<u8>),
    Patched(Vec<u8>, Box<[Patch]>),
    Serializable(SerializeOperation),
}

#[derive(Debug)]
pub struct SizedSetValue {
    pub value: SetValue,
    pub size_hint: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Patch {
    pub offset: u32,
    pub source: PatchSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PatchSource {
    SlotBeU32(Slot),
    SlotArchivedU32 { slot: Slot, base: u32 },
    ChangeIdBe,
}

pub enum MergeResult {
    Update(Vec<u8>),
    Skip,
    Delete,
}

pub type MergeFnc =
    Box<dyn Fn(&AssignedIds, Option<&[u8]>) -> trc::Result<MergeResult> + Send + Sync>;

#[repr(transparent)]
pub struct MergeOperation(pub(crate) MergeFnc);

pub trait SerializeWithIds: Send + Sync {
    fn serialize_with_ids(&mut self, ids: &AssignedIds) -> trc::Result<(Vec<u8>, Option<u32>)>;

    fn size_hint(&self) -> usize;
}

#[repr(transparent)]
pub struct SerializeOperation(pub(crate) Box<dyn SerializeWithIds>);

pub struct PendingTask {
    pub task: Task,
    pub slot: Slot,
}

impl SetValue {
    pub fn fixed(payload: Vec<u8>) -> SizedSetValue {
        SizedSetValue {
            size_hint: payload.len(),
            value: SetValue::Fixed(payload),
        }
    }

    pub fn patched(payload: Vec<u8>, patches: Vec<Patch>) -> SizedSetValue {
        debug_assert!(
            patches
                .iter()
                .all(|patch| (patch.offset as usize) < payload.len()),
            "patch offset is outside the payload"
        );

        SizedSetValue {
            size_hint: payload.len(),
            value: SetValue::Patched(payload, patches.into_boxed_slice()),
        }
    }

    pub fn serializable(object: impl SerializeWithIds + 'static) -> SizedSetValue {
        SizedSetValue {
            size_hint: object.size_hint(),
            value: SetValue::Serializable(SerializeOperation(Box::new(object))),
        }
    }

    pub fn resolve(&mut self, ids: &mut AssignedIds) -> trc::Result<Cow<'_, [u8]>> {
        match self {
            SetValue::Fixed(payload) => Ok(Cow::Borrowed(payload)),
            SetValue::Patched(payload, patches) => {
                Patch::apply(patches, payload, ids);
                Ok(Cow::Borrowed(payload))
            }
            SetValue::Serializable(object) => {
                let (payload, hash) = (object.0).serialize_with_ids(ids)?;
                ids.set_archive_hash(hash);
                Ok(Cow::Owned(payload))
            }
        }
    }

    pub fn len(&self) -> usize {
        match self {
            SetValue::Fixed(payload) | SetValue::Patched(payload, _) => payload.len(),
            SetValue::Serializable(..) => 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl From<Vec<u8>> for SizedSetValue {
    fn from(payload: Vec<u8>) -> Self {
        SetValue::fixed(payload)
    }
}

impl From<&[u8]> for SizedSetValue {
    fn from(payload: &[u8]) -> Self {
        SetValue::fixed(payload.to_vec())
    }
}

impl<const N: usize> From<[u8; N]> for SizedSetValue {
    fn from(payload: [u8; N]) -> Self {
        SetValue::fixed(payload.to_vec())
    }
}

impl From<&str> for SizedSetValue {
    fn from(payload: &str) -> Self {
        SetValue::fixed(payload.as_bytes().to_vec())
    }
}

impl From<String> for SizedSetValue {
    fn from(payload: String) -> Self {
        SetValue::fixed(payload.into_bytes())
    }
}

impl From<Cow<'_, [u8]>> for SizedSetValue {
    fn from(payload: Cow<'_, [u8]>) -> Self {
        SetValue::fixed(payload.into_owned())
    }
}

impl From<(Vec<u8>, Vec<Patch>)> for SizedSetValue {
    fn from((payload, patches): (Vec<u8>, Vec<Patch>)) -> Self {
        SetValue::patched(payload, patches)
    }
}

impl From<PendingId> for SizedSetValue {
    fn from(document_id: PendingId) -> Self {
        match document_id {
            PendingId::Assigned(document_id) => SetValue::fixed(document_id.to_be_bytes().to_vec()),
            PendingId::Slot(slot) => SetValue::patched(
                0u32.to_be_bytes().to_vec(),
                vec![Patch {
                    offset: 0,
                    source: PatchSource::SlotBeU32(slot),
                }],
            ),
        }
    }
}

impl From<Box<dyn SerializeWithIds>> for SizedSetValue {
    fn from(object: Box<dyn SerializeWithIds>) -> Self {
        SizedSetValue {
            size_hint: object.size_hint(),
            value: SetValue::Serializable(SerializeOperation(object)),
        }
    }
}

impl Patch {
    pub fn apply(patches: &[Patch], payload: &mut [u8], ids: &AssignedIds) {
        for patch in patches {
            let offset = patch.offset as usize;
            match patch.source {
                PatchSource::SlotBeU32(slot) => {
                    payload[offset..offset + U32_LEN]
                        .copy_from_slice(&ids.slot(slot).to_be_bytes());
                }
                PatchSource::SlotArchivedU32 { slot, base } => {
                    payload[offset..offset + U32_LEN]
                        .copy_from_slice(&(ids.slot(slot) + base).to_le_bytes());
                    Archive::<ArchiveBytes>::restamp_hash(payload);
                }
                PatchSource::ChangeIdBe => {
                    payload[offset..offset + U64_LEN]
                        .copy_from_slice(&ids.current_change_id().to_be_bytes());
                }
            }
        }
    }
}

impl SerializeWithIds for PendingTask {
    fn serialize_with_ids(&mut self, ids: &AssignedIds) -> trc::Result<(Vec<u8>, Option<u32>)> {
        self.task.set_document_id(Id::from(ids.slot(self.slot)));

        Ok((self.task.to_pickled_vec(), None))
    }

    fn size_hint(&self) -> usize {
        self.task.size_hint()
    }
}

impl std::fmt::Debug for SerializeOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SerializeOperation")
    }
}

impl std::fmt::Debug for MergeOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MergeOperation")
    }
}
