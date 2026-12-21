/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::compiler::{
    CompileError, Value,
    grammar::instruction::{CompilerState, Instruction},
};

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    any(all(test, stalwart_tests), feature = "serde"),
    derive(serde::Serialize, serde::Deserialize)
)]
pub(crate) struct Reject {
    pub ereject: bool,
    pub reason: Value,
}

impl CompilerState<'_> {
    pub(crate) fn parse_reject(&mut self, ereject: bool) -> Result<(), CompileError> {
        let cmd = Instruction::Reject(Box::new(Reject {
            ereject,
            reason: self.parse_string()?,
        }));
        self.instructions.push(cmd);
        Ok(())
    }
}
