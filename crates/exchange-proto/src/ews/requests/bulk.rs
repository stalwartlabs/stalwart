/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct ExportItems<'a> {
        item_ids: list M "ItemIds" => Vec<ItemId<'a>> = |p, _| ItemId::parse_list(p)?,
    }
}

ews_request! {
    pub struct UploadItems<'a> {
        items: list M "Items" => Vec<UploadItem<'a>> = |p, _| repeated(p, Ns::Types, "Item")?,
    }
}
