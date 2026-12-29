/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::auth::AccountCache;
use dav_proto::schema::response::Href;
use groupware::RFC_3986;

use crate::DavResourceName;

pub mod matching;
pub mod propfind;
pub mod propsearch;

pub(crate) trait AccountHrefs {
    fn href(&self, resource_name: DavResourceName) -> Href;
    fn principal_href(&self) -> Href;
}

impl AccountHrefs for AccountCache {
    fn href(&self, resource_name: DavResourceName) -> Href {
        Href(format!(
            "{}/{}/",
            resource_name.base_path(),
            percent_encoding::utf8_percent_encode(self.name(), RFC_3986)
        ))
    }

    fn principal_href(&self) -> Href {
        self.href(DavResourceName::Principal)
    }
}
