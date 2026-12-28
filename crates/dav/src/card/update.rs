/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError, DavErrorCondition, DavMethod,
    common::{
        precondition::ResourceState,
        quoted_etag,
        representation::{PutCondition, Representation},
    },
    request::DavRequest,
};
use calcard::{Entry, Parser};
use dav_proto::schema::response::CardCondition;
use groupware::contact::writer::{CardCreate, CardWriter};
use http_proto::HttpResponse;
use hyper::StatusCode;
use registry::schema::enums::Permission;
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
};

impl DavRequest<'_> {
    pub(crate) async fn handle_card_update_request(
        &self,
        bytes: &[u8],
    ) -> crate::Result<HttpResponse> {
        let resource = self.request_uri().await?;
        let account_id = resource.account_id;
        let resources = self
            .groupware_resources(account_id, SyncCollection::AddressBook)
            .await?;
        let resource_name = resource
            .resource
            .ok_or(DavError::Code(StatusCode::CONFLICT))?;

        if bytes.len() > self.server.core.groupware.max_vcard_size {
            return Err(DavError::Condition(DavErrorCondition::new(
                StatusCode::PRECONDITION_FAILED,
                CardCondition::MaxResourceSize(self.server.core.groupware.max_vcard_size as u32),
            )));
        }
        let vcard_raw = std::str::from_utf8(bytes).map_err(|_| {
            DavError::Condition(
                DavErrorCondition::new(
                    StatusCode::PRECONDITION_FAILED,
                    CardCondition::SupportedAddressData,
                )
                .with_details("The request body is not valid UTF-8."),
            )
        })?;

        let vcard = match Parser::new(vcard_raw).strict().entry() {
            Entry::VCard(vcard) => vcard,
            _ => {
                return Err(DavError::Condition(
                    DavErrorCondition::new(
                        StatusCode::PRECONDITION_FAILED,
                        CardCondition::SupportedAddressData,
                    )
                    .with_details("Failed to parse vCard data."),
                ));
            }
        };
        let media_size = vcard.embedded_size();
        if self.server.core.groupware.max_media_size != 0
            && media_size > self.server.core.groupware.max_media_size
        {
            return Err(DavError::Condition(
                DavErrorCondition::new(
                    StatusCode::PRECONDITION_FAILED,
                    CardCondition::MaxResourceSize(self.server.core.groupware.max_media_size as u32),
                )
                .with_details(format!(
                    "The size of the embedded media ({media_size} bytes) exceeds the maximum of {} bytes.",
                    self.server.core.groupware.max_media_size
                )),
            ));
        }

        let writer = CardWriter {
            server: self.server,
            access_token: self.access_token,
            account_id,
            resources: &resources,
        };

        if let Some(resource) = resources.by_path(resource_name) {
            if resource.is_container() {
                return Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED));
            }

            let parent_id = resource
                .parent_id()
                .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
            let stored = writer
                .prepare_update(parent_id, resource.document_id())
                .await?;
            let card = stored.card().caused_by(trc::location!())?;

            let etag = || quoted_etag(card.inner.etag.to_native().into());
            let condition = self
                .validate_replacement(
                    ResourceState::existing(
                        account_id,
                        Collection::ContactCard,
                        stored.document_id(),
                        resource_name,
                    )
                    .with_etag(etag()),
                    Permission::DavCardGet,
                    || {
                        self.access_token.is_member(account_id)
                            || resources.has_access_to_container(
                                self.access_token,
                                parent_id,
                                Acl::ReadItems,
                            )
                    },
                )
                .await?;
            if condition == PutCondition::ReturnStored {
                let content = stored.content().caused_by(trc::location!())?;
                return Ok(card
                    .inner
                    .conflicting_representation(etag())
                    .with_binary_body(self.card_body(card.inner, content.inner)));
            }

            let written = writer.update(stored, vcard).await?;

            Ok(HttpResponse::new(StatusCode::NO_CONTENT)
                .with_etag_opt(written.serves_submitted.then_some(written.etag)))
        } else if let Some((Some(parent), name)) = resources.map_parent(resource_name) {
            if !parent.is_container() {
                return Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED));
            }

            let new = writer.prepare_create(parent.document_id())?;

            self.validate_headers(
                DavMethod::PUT,
                &mut [ResourceState::missing(
                    account_id,
                    resource.collection,
                    resource_name,
                )],
            )
            .await?;

            let written = writer
                .create(
                    new,
                    CardCreate {
                        name: name.to_string(),
                        vcard,
                        size: Some(bytes.len()),
                    },
                )
                .await?;

            Ok(HttpResponse::new(StatusCode::CREATED).with_etag(written.etag))
        } else {
            Err(DavError::Code(StatusCode::CONFLICT))?
        }
    }
}
