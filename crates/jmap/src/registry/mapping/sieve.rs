/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{
    mapping::ObjectResponse,
    prepare::{PrepareContext, PrepareObject, PrepareResult},
};
use jmap_proto::error::set::SetError;
use registry::schema::{
    prelude::Property,
    structs::{SieveSystemScript, SieveUserScript},
};

impl PrepareObject for SieveSystemScript {
    async fn prepare(&mut self, old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        if old.is_none_or(|old| old.contents != self.contents)
            && let Err(err) = cx
                .server
                .core
                .sieve
                .trusted_compiler
                .compile(self.contents.as_bytes())
        {
            return Err(SetError::invalid_property(
                Property::Contents,
                format!("Failed to compile system Sieve script: {err}"),
            )
            .into());
        }
        Ok(ObjectResponse::default())
    }
}

impl PrepareObject for SieveUserScript {
    async fn prepare(&mut self, old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        if old.is_none_or(|old| old.contents != self.contents)
            && let Err(err) = cx
                .server
                .core
                .sieve
                .untrusted_compiler
                .compile(self.contents.as_bytes())
        {
            return Err(SetError::invalid_property(
                Property::Contents,
                format!("Failed to compile user Sieve script: {err}"),
            )
            .into());
        }
        Ok(ObjectResponse::default())
    }
}
