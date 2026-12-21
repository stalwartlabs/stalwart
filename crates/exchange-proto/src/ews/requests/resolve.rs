/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct ResolveNames<'a> {
        parent_folder_ids: olist M "ParentFolderIds" => Vec<BaseFolderId<'a>> = |p, _| BaseFolderId::parse_list(p)?,
        unresolved_entry: req M "UnresolvedEntry" => Cow<'a, str> = |p, a| EwsValue::parse(p, a)?,
    }
    attrs {
        return_full_contact_data: req "ReturnFullContactData" => bool,
        search_scope: def "SearchScope" => ResolveNamesSearchScope = ResolveNamesSearchScope::ActiveDirectoryContacts,
        contact_data_shape: opt "ContactDataShape" => BaseShape,
    }
}

ews_request! {
    pub struct ExpandDl<'a> {
        mailbox: req M "Mailbox" => EmailAddress<'a> = |p, a| EwsValue::parse(p, a)?,
    }
}

ews_request! {
    pub struct ConvertId<'a> {
        source_ids: list M "SourceIds" => Vec<AlternateId<'a>> = |p, _| AlternateId::parse_list(p)?,
    }
    attrs {
        destination_format: req "DestinationFormat" => IdFormat,
    }
}
