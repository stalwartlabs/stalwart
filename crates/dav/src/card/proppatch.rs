/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError, DavMethod, PropStatBuilder,
    common::{
        ETag, ExtractETag,
        dead::{DeadTarget, DisplayName},
        precondition::ResourceState,
        proppatch::{ClearProperty, PropertyPatch},
        quoted_etag,
    },
    request::DavRequest,
};
use common::storage::index::{PresenceFlags, RewritePresence};
use dav_proto::schema::{
    property::{CardDavProperty, DavProperty, DavValue, ResourceType, WebDavProperty},
    request::{DavPropertyValue, PropertyUpdate},
    response::BaseCondition,
};
use groupware::{
    contact::{AddressBook, ContactCard},
    write::ItemWrite,
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
};

impl DavRequest<'_> {
    pub(crate) async fn handle_card_proppatch_request(
        &self,
        request: PropertyUpdate,
    ) -> crate::Result<HttpResponse> {
        let resource_ = self.request_uri().await?;
        let uri = self.headers.uri;
        let account_id = resource_.account_id;
        let resources = self
            .groupware_resources(account_id, SyncCollection::AddressBook)
            .await?;
        let path = resource_
            .resource
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let resource = resources
            .by_path(path)
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let document_id = resource.document_id();
        let collection = if resource.is_container() {
            Collection::AddressBook
        } else {
            Collection::ContactCard
        };

        if !self.access_token.is_member(account_id) {
            let (acl, document_id) = match resource.parent_id().filter(|_| !resource.is_container())
            {
                Some(addressbook_id) => (Acl::ModifyItems, addressbook_id),
                None => {
                    let is_personal = request.changes_only(|property| {
                        matches!(
                            property,
                            DavProperty::WebDav(WebDavProperty::DisplayName)
                                | DavProperty::CardDav(CardDavProperty::AddressbookDescription)
                        )
                    });
                    (
                        if is_personal { Acl::Read } else { Acl::Modify },
                        document_id,
                    )
                }
            };

            if !resources.has_access_to_container(self.access_token, document_id, acl) {
                return Err(DavError::Code(StatusCode::FORBIDDEN));
            }
        }

        if !request.has_changes() {
            return Ok(HttpResponse::new(StatusCode::NO_CONTENT));
        }

        let archive = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                collection,
                document_id,
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let etag = if resource.is_container() {
            archive.etag()
        } else {
            quoted_etag(
                archive
                    .unarchive::<ContactCard>()
                    .caused_by(trc::location!())?
                    .etag
                    .to_native()
                    .into(),
            )
        };

        self.validate_headers(
            DavMethod::PROPPATCH,
            &mut [
                ResourceState::existing(account_id, collection, document_id, path).with_etag(&etag),
            ],
        )
        .await?;

        let mut patch = PropertyPatch::new(account_id, document_id, request, DisplayName::Live);
        let new_etag = if resource.is_container() {
            self.patch_address_book(&archive, &mut patch).await?
        } else {
            self.patch_card(&archive, &mut patch).await?
        };
        self.commit_property_patch(patch, collection, uri, new_etag.unwrap_or(etag))
            .await
    }

    async fn patch_address_book(
        &self,
        archive: &Archive<ArchiveBytes>,
        patch: &mut PropertyPatch,
    ) -> crate::Result<Option<String>> {
        let book = archive
            .to_unarchived::<AddressBook>()
            .caused_by(trc::location!())?;
        let PropertyPatch {
            account_id,
            document_id,
            ..
        } = *patch;
        let personal_id = self
            .access_token
            .personal_id(account_id, Collection::AddressBook);
        let is_member = self.access_token.is_member(account_id);

        let new_book = if patch.has_live_changes() {
            let mut new_book = book
                .deserialize::<AddressBook>()
                .caused_by(trc::location!())?;
            if is_member {
                new_book.inherit_owner_preferences(account_id, personal_id);
            }
            patch.apply_live(&mut new_book, personal_id, |book, value, items| {
                self.apply_addressbook_properties(personal_id, book, [value], items)
            });
            Some(new_book)
        } else {
            None
        };

        let dead_write = patch
            .apply_dead(
                self.server,
                DeadTarget::container(
                    account_id,
                    Collection::AddressBook,
                    document_id,
                    book.inner.metadata_kinds(),
                ),
            )
            .await?;
        if patch.has_errors() {
            return Ok(None);
        }

        if let Some(mut new_book) = new_book {
            if is_member {
                new_book.sync_owner_preferences(account_id, personal_id);
            }
            if let Some(dead_write) = &dead_write {
                new_book.set_metadata_kinds(dead_write.kinds);
            }
            new_book
                .update(
                    self.changed_by(account_id).await?,
                    book,
                    account_id,
                    document_id,
                    &mut patch.batch,
                )
                .caused_by(trc::location!())?;
        } else if let Some(dead_write) = &dead_write {
            AddressBook::rewrite_presence(
                &book,
                dead_write.kinds,
                account_id,
                document_id,
                &mut patch.batch,
            )
            .caused_by(trc::location!())?;
        }
        Ok(patch.batch.etag())
    }

    async fn patch_card(
        &self,
        archive: &Archive<ArchiveBytes>,
        patch: &mut PropertyPatch,
    ) -> crate::Result<Option<String>> {
        let card = archive
            .to_unarchived::<ContactCard>()
            .caused_by(trc::location!())?;
        let PropertyPatch {
            account_id,
            document_id,
            ..
        } = *patch;

        let new_card = if patch.has_live_changes() {
            let mut new_card = card
                .deserialize::<ContactCard>()
                .caused_by(trc::location!())?;
            patch.apply_live(&mut new_card, account_id, |card, value, items| {
                self.apply_card_properties(card, [value], items)
            });
            Some(new_card)
        } else {
            None
        };

        let dead_write = patch
            .apply_dead(
                self.server,
                DeadTarget::item(
                    account_id,
                    Collection::ContactCard,
                    document_id,
                    card.inner.metadata_kinds(),
                ),
            )
            .await?;
        if patch.has_errors() {
            return Ok(None);
        }

        if let Some(mut new_card) = new_card {
            if let Some(dead_write) = &dead_write {
                new_card.set_metadata_kinds(dead_write.kinds);
            }
            new_card
                .update_meta(
                    ItemWrite::new(self.changed_by(account_id).await?, account_id, document_id),
                    card,
                    &mut patch.batch,
                )
                .caused_by(trc::location!())
                .map(Some)
                .map_err(Into::into)
        } else {
            if let Some(dead_write) = &dead_write {
                ContactCard::rewrite_presence(
                    &card,
                    dead_write.kinds,
                    account_id,
                    document_id,
                    &mut patch.batch,
                )
                .caused_by(trc::location!())?;
            }
            Ok(None)
        }
    }

    pub(crate) fn apply_addressbook_properties(
        &self,
        personal_id: u32,
        address_book: &mut AddressBook,
        properties: impl IntoIterator<Item = DavPropertyValue>,
        items: &mut PropStatBuilder,
    ) {
        for property in properties {
            match (&property.property, property.value) {
                (DavProperty::WebDav(WebDavProperty::DisplayName), DavValue::String(name)) => {
                    if name.len() <= self.server.core.groupware.live_property_size {
                        address_book.preferences_mut(personal_id).name = name;
                        items.insert_ok(property.property);
                    } else {
                        items.insert_error_with_description(
                            property.property,
                            StatusCode::INSUFFICIENT_STORAGE,
                            "Property value is too long",
                        );
                    }
                }
                (
                    DavProperty::CardDav(CardDavProperty::AddressbookDescription),
                    DavValue::String(name),
                ) => {
                    if name.len() <= self.server.core.groupware.live_property_size {
                        address_book.preferences_mut(personal_id).description = Some(name);
                        items.insert_ok(property.property);
                    } else {
                        items.insert_error_with_description(
                            property.property,
                            StatusCode::INSUFFICIENT_STORAGE,
                            "Property value is too long",
                        );
                    }
                }
                (DavProperty::WebDav(WebDavProperty::CreationDate), DavValue::Timestamp(dt)) => {
                    address_book.created = dt;
                    items.insert_ok(property.property);
                }
                (
                    DavProperty::WebDav(WebDavProperty::ResourceType),
                    DavValue::ResourceTypes(types),
                ) => {
                    if !types.0.iter().all(|rt| {
                        matches!(rt, ResourceType::Collection | ResourceType::AddressBook)
                    }) {
                        items.insert_precondition_failed(
                            property.property,
                            StatusCode::FORBIDDEN,
                            BaseCondition::ValidResourceType,
                        );
                    } else {
                        items.insert_ok(property.property);
                    }
                }
                (_, DavValue::Null) => {
                    items.insert_ok(property.property);
                }
                _ => {
                    items.insert_error_with_description(
                        property.property,
                        StatusCode::CONFLICT,
                        "Property cannot be modified",
                    );
                }
            }
        }
    }

    pub(crate) fn apply_card_properties(
        &self,
        card: &mut ContactCard,
        properties: impl IntoIterator<Item = DavPropertyValue>,
        items: &mut PropStatBuilder,
    ) {
        for property in properties {
            match (&property.property, property.value) {
                (DavProperty::WebDav(WebDavProperty::DisplayName), DavValue::String(name)) => {
                    if name.len() <= self.server.core.groupware.live_property_size {
                        card.display_name = Some(name);
                        items.insert_ok(property.property);
                    } else {
                        items.insert_error_with_description(
                            property.property,
                            StatusCode::INSUFFICIENT_STORAGE,
                            "Property value is too long",
                        );
                    }
                }
                (DavProperty::WebDav(WebDavProperty::CreationDate), DavValue::Timestamp(dt)) => {
                    card.created = dt;
                    items.insert_ok(property.property);
                }
                (_, DavValue::Null) => {
                    items.insert_ok(property.property);
                }
                _ => {
                    items.insert_error_with_description(
                        property.property,
                        StatusCode::CONFLICT,
                        "Property cannot be modified",
                    );
                }
            }
        }
    }
}

impl ClearProperty for AddressBook {
    fn clear_property(&mut self, personal_id: u32, property: &DavProperty) -> bool {
        match property {
            DavProperty::CardDav(CardDavProperty::AddressbookDescription) => {
                self.preferences_mut(personal_id).description = None;
            }
            DavProperty::WebDav(WebDavProperty::DisplayName) => {
                self.preferences_mut(personal_id).name.clear();
            }
            _ => return false,
        }
        true
    }
}

impl ClearProperty for ContactCard {
    fn clear_property(&mut self, _: u32, property: &DavProperty) -> bool {
        let is_name = matches!(property, DavProperty::WebDav(WebDavProperty::DisplayName));
        if is_name {
            self.display_name = None;
        }
        is_name
    }
}
