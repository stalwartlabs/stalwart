/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::metadata::{MetadataWriter, ObjectMetadata},
    email::placement::MailboxAccess,
};
use common::{MessageStoreCache, Server, auth::AccessToken};
use email::cache::email::MessageAccess;
use std::sync::Arc;
use types::acl::Acl;

pub(super) struct EmailWriter<'x> {
    pub server: &'x Server,
    pub access_token: &'x AccessToken,
    pub account_id: u32,
    pub cache: Arc<MessageStoreCache>,
    pub can_read: MessageAccess,
    pub can_add: MessageAccess,
    pub can_remove: MessageAccess,
    pub can_modify: MessageAccess,
    can_set_metadata: Option<MessageAccess>,
    pub metadata: MetadataWriter,
    pub last_change_id: Option<u64>,
    pub has_private_changes: bool,
}

impl<'x> EmailWriter<'x> {
    pub fn new(
        server: &'x Server,
        access_token: &'x AccessToken,
        account_id: u32,
        cache: Arc<MessageStoreCache>,
        metadata: ObjectMetadata,
    ) -> Self {
        let access = |acl| cache.message_access(access_token, account_id, acl);
        EmailWriter {
            server,
            access_token,
            account_id,
            can_read: access(Acl::ReadItems),
            can_add: access(Acl::AddItems),
            can_remove: access(Acl::RemoveItems),
            can_modify: access(Acl::ModifyItems),
            can_set_metadata: None,
            cache,
            metadata: MetadataWriter::new(metadata, account_id),
            last_change_id: None,
            has_private_changes: false,
        }
    }

    pub fn can_set_metadata(&mut self) -> &MessageAccess {
        self.can_set_metadata.get_or_insert_with(|| {
            self.cache
                .message_access(self.access_token, self.account_id, Acl::ModifyMetadata)
        })
    }
}
