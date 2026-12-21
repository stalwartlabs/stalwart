/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use ahash::AHashSet;
use std::fmt::{Display, Formatter};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExportError {
    NotGroup,
    NoComponents,
    InvalidPatch {
        recurrence_id: String,
        pointer: String,
    },
    EmbeddedSizeExceeded {
        max: usize,
    },
    OutputSizeExceeded {
        max: usize,
    },
    UnresolvedBlob {
        blob_id: String,
    },
}

impl Display for ExportError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ExportError::NotGroup => {
                f.write_str("the top-level object is not a JSCalendar Group or a JSContact Card")
            }
            ExportError::NoComponents => {
                f.write_str("the object has no entries that convert to a component")
            }
            ExportError::InvalidPatch {
                recurrence_id,
                pointer,
            } => write!(
                f,
                "the patch at recurrenceOverrides/{recurrence_id}/{pointer} does not apply"
            ),
            ExportError::EmbeddedSizeExceeded { max } => write!(
                f,
                "the embedded binaries exceed the maximum size of {max} bytes"
            ),
            ExportError::OutputSizeExceeded { max } => write!(
                f,
                "the converted object exceeds the maximum size of {max} bytes"
            ),
            ExportError::UnresolvedBlob { blob_id } => {
                write!(f, "the blobId {blob_id} could not be resolved")
            }
        }
    }
}

impl std::error::Error for ExportError {}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ImportError {
    BlobIdFailed,
    CopySizeExceeded { max: usize },
}

impl Display for ImportError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ImportError::BlobIdFailed => {
                f.write_str("the blob id generator failed to store a binary")
            }
            ImportError::CopySizeExceeded { max } => write!(
                f,
                "the recurrence overrides exceed the maximum copied size of {max} bytes"
            ),
        }
    }
}

impl std::error::Error for ImportError {}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RejectedPatch {
    pub recurrence_id: String,
    pub pointer: String,
}

impl Display for RejectedPatch {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the patch at recurrenceOverrides/{}/{} does not apply",
            self.recurrence_id, self.pointer
        )
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct EmbeddedBudget {
    max: Option<usize>,
    left: usize,
    charged: AHashSet<(usize, u64)>,
}

impl EmbeddedBudget {
    pub(crate) fn new(max: Option<usize>) -> Self {
        Self {
            max,
            left: max.unwrap_or(usize::MAX),
            charged: AHashSet::new(),
        }
    }

    pub(crate) fn take(&mut self, data: &[u8]) -> Result<(), ExportError> {
        let Some(max) = self.max else {
            return Ok(());
        };
        let key = (data.len(), self.charged.hasher().hash_one(data));
        if !self.charged.insert(key) {
            return Ok(());
        }
        match self.left.checked_sub(data.len()) {
            Some(left) => {
                self.left = left;
                Ok(())
            }
            None => {
                self.left = 0;
                Err(ExportError::EmbeddedSizeExceeded { max })
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct OutputBudget {
    max: usize,
    used: usize,
    is_exceeded: bool,
}

impl Default for OutputBudget {
    fn default() -> Self {
        Self::new(None)
    }
}

impl OutputBudget {
    pub(crate) fn new(max: Option<usize>) -> Self {
        Self {
            max: max.unwrap_or(usize::MAX),
            used: 0,
            is_exceeded: false,
        }
    }

    pub(crate) fn used(&self) -> usize {
        self.used
    }

    pub(crate) fn is_exceeded(&self) -> bool {
        self.is_exceeded
    }

    pub(crate) fn allows(&self, bytes: usize) -> bool {
        self.used.saturating_add(bytes) <= self.max
    }

    pub(crate) fn take(&mut self, bytes: usize) -> bool {
        self.set_used(self.used.saturating_add(bytes))
    }

    pub(crate) fn set_used(&mut self, used: usize) -> bool {
        self.used = used;
        self.is_exceeded |= used > self.max;
        !self.is_exceeded
    }

    pub(crate) fn check(&self) -> Result<(), ExportError> {
        if self.is_exceeded {
            Err(ExportError::OutputSizeExceeded { max: self.max })
        } else {
            Ok(())
        }
    }
}
