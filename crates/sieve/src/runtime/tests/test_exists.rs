/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{TestResult, lookup_bytes};
use crate::{
    Context, Sieve,
    bytecode::ops,
    runtime::{
        RuntimeError,
        message::parts::{PartCursor, Scope},
        tests::test_header::{InvalidHeaderNames, KeyedNames, MAX_UNMETERED_NAMES},
    },
};
use smallvec::SmallVec;

impl<'x> Context<'x> {
    pub(crate) fn test_exists(
        &mut self,
        script: &'x Sieve<'x>,
        test: &ops::TestExists,
    ) -> Result<TestResult, RuntimeError> {
        let Some(header_names) =
            self.parse_header_names(script, test.header_names, InvalidHeaderNames::Fail)?
        else {
            return Ok(TestResult::Bool(test.is_not));
        };
        let Some(part) = self.current_part() else {
            return Ok(TestResult::Bool(test.is_not));
        };
        if !test.mime_anychild {
            if header_names.len() > MAX_UNMETERED_NAMES {
                let mut meter = self.scan_meter(1);
                meter.charge_lookups(lookup_bytes(header_names.iter()), self.num_headers(part));
                self.settle_scan(meter)?;
            }
            let result = self.edits.hidden_end(part.id()).is_none()
                && header_names
                    .iter()
                    .all(|name| self.named_headers(part, name).next().is_some());
            return Ok(TestResult::Bool(result ^ test.is_not));
        }
        let names: KeyedNames<'_, 'x> =
            header_names.iter().map(|name| (name, name.key())).collect();
        let mut header_exists: SmallVec<bool, 8> = smallvec::from_elem(false, header_names.len());
        let mut result = false;
        let mut parts = PartCursor::subtree(part, true, Scope::Message);
        let mut meter = self.scan_meter(header_names.len());
        let lookup_bytes =
            (header_names.len() > MAX_UNMETERED_NAMES).then(|| lookup_bytes(header_names.iter()));

        while let Some(part) = self.advance(&mut parts) {
            if !meter.charge_headers(part)
                || lookup_bytes
                    .is_some_and(|bytes| !meter.charge_lookups(bytes, self.num_headers(part)))
            {
                break;
            }
            for (exists, (header_name, key)) in header_exists.iter_mut().zip(&names) {
                if !*exists && self.keyed_headers(part, header_name, *key).next().is_some() {
                    *exists = true;
                }
            }

            if header_exists.iter().all(|v| *v) {
                result = true;
                break;
            }
        }
        self.settle_scan(meter)?;

        Ok(TestResult::Bool(result ^ test.is_not))
    }
}
