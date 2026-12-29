/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{CardFailure, CardObject, CardSet, patch::CardPatch};
use crate::{
    api::metadata::{MetadataAccess, MetadataPatches, MetadataTarget},
    blob::embedded::EmbeddedExport,
    contact::error::ContactRejection,
};
use calcard::jscontact::JSContactProperty;
use groupware::{
    contact::{
        ArchivedContactCard, ContactCard, ContactCardContent,
        writer::{CardUidChange, StoredUid},
    },
    write::{ItemWrite, StoredItem},
};
use jmap_proto::{
    error::set::SetError,
    object::{JmapObject, contact},
};
use jmap_tools::{Key, Map, Value};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, VanishedCollection},
    field::ContactField,
    id::Id,
};

impl CardSet<'_> {
    pub(super) async fn update(
        &mut self,
        id: Id,
        mut object: CardObject<'_>,
    ) -> Result<Option<CardObject<'static>>, CardFailure> {
        let patches = self
            .metadata
            .extract(MetadataPatches::for_update(), &mut object)?;
        let document_id = id.document_id();
        self.assert_readable(document_id)?;
        let archive = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                self.account_id,
                Collection::ContactCard,
                document_id,
            ))
            .await?
            .ok_or_else(SetError::not_found)?;
        let current = archive
            .to_unarchived::<ContactCard>()
            .caused_by(trc::location!())?;
        let access = if self.can_add.is_some() && patches.is_some() {
            MetadataAccess::from_container_acls(current.inner.names.iter().map(|name| {
                self.cache
                    .container_acl(self.access_token, name.parent_id.to_native())
            }))
        } else {
            MetadataAccess::FULL
        };
        if !access.may_read {
            return Err(SetError::not_found().into());
        }
        let patches = match patches {
            Some(patches)
                if object
                    .as_object()
                    .is_some_and(|object| contact::ContactCard::is_empty_update(object, id)) =>
            {
                self.metadata
                    .write_metadata_only::<ContactCard, _>(
                        self.server,
                        patches,
                        access,
                        &current,
                        document_id,
                        &mut self.batch,
                    )
                    .await??;
                return Ok(None);
            }
            patches => patches,
        };

        let content_archive = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                self.account_id,
                Collection::ContactCard,
                document_id,
                ContactField::Content,
            ))
            .await?
            .ok_or_else(SetError::not_found)?;
        let current_content = content_archive
            .to_unarchived::<ContactCardContent>()
            .caused_by(trc::location!())?;
        let mut contact_card = current
            .deserialize::<ContactCard>()
            .caused_by(trc::location!())?;
        let mut content = current_content
            .deserialize::<ContactCardContent>()
            .caused_by(trc::location!())?;
        let mut js_contact = content.card.into_jscontact();
        (CardPatch { id: Some(id) }).apply(object, &mut contact_card.names, &mut js_contact)?;
        content.card = self
            .server
            .export_vcard(self.access_token, js_contact)
            .await??;

        let mut stored_spelling = None;
        if let CardUidChange::Respelled { stored_uid } =
            current_content.inner.uid_change(&content.card)
        {
            content.card.restore_uid(stored_uid);
            stored_spelling = Some(stored_uid);
        }
        let added_uid = match current_content.inner.uid_change(&content.card) {
            CardUidChange::Unchanged => {
                if let Some(uid) = content.card.uid().filter(|uid| !uid.is_empty()) {
                    let added = contact_card
                        .names
                        .iter()
                        .filter(|name| {
                            !current
                                .inner
                                .names
                                .iter()
                                .any(|current| current.parent_id() == name.parent_id)
                        })
                        .cloned()
                        .collect::<Vec<_>>();
                    if !added.is_empty() {
                        self.uids.assert_unique(self.cache, &added, uid)?;
                    }
                }
                None
            }
            CardUidChange::Added(uid) => {
                self.uids
                    .assert_unique(self.cache, &contact_card.names, uid)?;
                Some(uid.to_string())
            }
            CardUidChange::Respelled { .. } | CardUidChange::Replaced => {
                return Err(ContactRejection::UidChanged.into());
            }
        };
        self.assert_address_books(&contact_card, current.inner)?;
        let added_bytes = self.assert_fits(&content.card, u32::from(current.inner.size).into())?;

        let may_write_added = patches.is_none()
            || self.can_add.is_none()
            || contact_card
                .added_addressbook_ids(current.inner)
                .all(|address_book_id| {
                    self.cache
                        .container_acl(self.access_token, address_book_id)
                        .contains(Acl::ModifyMetadata)
                });
        let prepared = self
            .metadata
            .prepare(
                self.server,
                patches,
                MetadataAccess {
                    may_write_shared: access.may_write_shared && may_write_added,
                    ..access
                },
                MetadataTarget::Update { document_id },
            )
            .await??;

        self.disk_quota.reserve(added_bytes);
        self.metadata
            .write_into(prepared, document_id, &mut contact_card, &mut self.batch)?;
        self.uids.record(&contact_card.names, added_uid.as_deref());
        self.batch.with_account_id(self.account_id);
        for path in contact_card
            .removed_addressbook_ids(current.inner)
            .filter_map(|address_book_id| {
                self.cache
                    .format_resource_path_by_parent(document_id, address_book_id)
            })
        {
            self.batch
                .log_vanished_item(VanishedCollection::AddressBook, path);
        }
        contact_card
            .update_full(
                content,
                self.server.core.groupware.vcard_version,
                ItemWrite::new(self.changed_by, self.account_id, document_id),
                StoredItem {
                    item: current,
                    content: current_content.inner,
                },
                &mut self.batch,
            )
            .caused_by(trc::location!())?;
        Ok(stored_spelling.map(|uid| {
            Value::Object(Map::from(vec![(
                Key::Property(JSContactProperty::Uid),
                Value::Str(uid.to_string().into()),
            )]))
        }))
    }

    fn assert_address_books(
        &self,
        contact_card: &ContactCard,
        current: &ArchivedContactCard,
    ) -> Result<(), ContactRejection> {
        let max = self.server.core.groupware.max_address_books_per_card;
        if contact_card.names.len() > max && contact_card.names.len() > current.names.len() {
            return Err(ContactRejection::TooManyAddressBooks { max });
        }
        for address_book_id in contact_card.added_addressbook_ids(current) {
            self.assert_can_add(address_book_id)?;
        }
        if let Some(can_remove) = &self.can_remove
            && let Some(address_book_id) = contact_card
                .removed_addressbook_ids(current)
                .find(|address_book_id| !can_remove.contains(*address_book_id))
        {
            return Err(ContactRejection::RemoveNotAllowed(address_book_id));
        }
        if let Some(can_modify) = &self.can_modify
            && let Some(address_book_id) = contact_card
                .unchanged_addressbook_ids(current)
                .find(|address_book_id| !can_modify.contains(*address_book_id))
        {
            return Err(ContactRejection::ModifyNotAllowed(address_book_id));
        }
        Ok(())
    }
}
