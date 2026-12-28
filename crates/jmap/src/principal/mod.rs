/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub mod availability;
pub mod get;
pub mod query;

use common::auth::AccessToken;
use registry::schema::prelude::ObjectType;
use store::registry::RegistryQuery;
use types::id::Id;

const ACCOUNT_PREFIX: u32 = 0;
const MAILING_LIST_PREFIX: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalRef {
    Account(u32),
    MailingList(u32),
}

impl PrincipalRef {
    pub fn parse(id: Id) -> Option<Self> {
        match id.prefix_id() {
            ACCOUNT_PREFIX => Some(PrincipalRef::Account(id.document_id())),
            MAILING_LIST_PREFIX => Some(PrincipalRef::MailingList(id.document_id())),
            _ => None,
        }
    }

    pub fn account_id(id: Id) -> Option<u32> {
        match Self::parse(id)? {
            PrincipalRef::Account(account_id) => Some(account_id),
            PrincipalRef::MailingList(_) => None,
        }
    }

    pub fn id(self) -> Id {
        match self {
            PrincipalRef::Account(account_id) => Id::from(account_id),
            PrincipalRef::MailingList(list_id) => Id::from_parts(MAILING_LIST_PREFIX, list_id),
        }
    }
}

trait DirectoryQuery {
    fn directory_query(&self, object_type: ObjectType) -> RegistryQuery;
}

impl DirectoryQuery for AccessToken {
    #[cfg_attr(not(feature = "enterprise"), allow(clippy::let_and_return))]
    fn directory_query(&self, object_type: ObjectType) -> RegistryQuery {
        let query = RegistryQuery::new(object_type);
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let query = query.with_tenant(self.tenant_id());
        // SPDX-SnippetEnd
        query
    }
}
