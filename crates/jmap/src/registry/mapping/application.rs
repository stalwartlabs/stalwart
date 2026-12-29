/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{
    mapping::ObjectResponse,
    prepare::{PrepareContext, PrepareObject, PrepareResult},
};
use common::manager::app_client::validate_url_prefix;
use jmap_proto::error::set::SetError;
use registry::schema::{prelude::Property, structs::Application};

impl PrepareObject for Application {
    async fn prepare(
        &mut self,
        _old: Option<&Self>,
        _cx: &mut PrepareContext<'_>,
    ) -> PrepareResult {
        for prefix in self.url_prefix.iter() {
            validate_url_prefix(prefix)
                .map_err(|err| SetError::invalid_property(Property::UrlPrefix, err))?;
        }
        Ok(ObjectResponse::default())
    }
}
