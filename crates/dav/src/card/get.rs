/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError, DavMethod,
    common::{precondition::ResourceState, quoted_etag, representation::Representation},
    request::DavRequest,
};
use calcard::vcard::VCardVersion;
use dav_proto::schema::property::Rfc1123DateTime;
use groupware::contact::{
    ArchivedContactCard, ArchivedContactCardContent, ContactCard, ContactCardContent,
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
    field::ContactField,
};

impl DavRequest<'_> {
    pub(crate) async fn handle_card_get_request(
        &self,
        is_head: bool,
    ) -> crate::Result<HttpResponse> {
        let resource_ = self.request_uri().await?;
        let account_id = resource_.account_id;
        let resources = self
            .groupware_resources(account_id, SyncCollection::AddressBook)
            .await?;
        let path = resource_
            .resource
            .ok_or(DavError::Code(StatusCode::METHOD_NOT_ALLOWED))?;
        let resource = resources
            .by_path(path)
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        if resource.is_container() {
            return Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED));
        }

        if !self.access_token.is_member(account_id)
            && resource.parent_id().is_none_or(|addressbook_id| {
                !resources.has_access_to_container(
                    self.access_token,
                    addressbook_id,
                    Acl::ReadItems,
                )
            })
        {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        let (card_, prefetched) = if is_head || !self.headers.if_.is_empty() {
            (
                self.server
                    .store()
                    .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                        account_id,
                        Collection::ContactCard,
                        resource.document_id(),
                    ))
                    .await
                    .caused_by(trc::location!())?,
                None,
            )
        } else {
            self.server
                .archive_and_field(
                    account_id,
                    Collection::ContactCard,
                    resource.document_id(),
                    ContactField::Content.field(),
                )
                .await
                .caused_by(trc::location!())?
        };
        let card_ = card_.ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let card = card_
            .unarchive::<ContactCard>()
            .caused_by(trc::location!())?;

        let etag = quoted_etag(card.etag.to_native().into());
        self.validate_headers(
            DavMethod::GET,
            &mut [ResourceState::existing(
                account_id,
                Collection::ContactCard,
                resource.document_id(),
                path,
            )
            .with_etag(&etag)],
        )
        .await?;

        let response = card.representation(StatusCode::OK, etag);
        if is_head && self.vcard_version() == self.server.core.groupware.vcard_version {
            return Ok(response.with_content_length(card.size.to_native() as usize));
        }

        let content_ = match prefetched {
            Some(content) => content,
            None => self
                .server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                    account_id,
                    Collection::ContactCard,
                    resource.document_id(),
                    ContactField::Content,
                ))
                .await
                .caused_by(trc::location!())?
                .ok_or(DavError::Code(StatusCode::NOT_FOUND))?,
        };
        let content = content_
            .unarchive::<ContactCardContent>()
            .caused_by(trc::location!())?;

        let vcard = self.card_body(card, content);
        if !is_head {
            Ok(response.with_binary_body(vcard))
        } else {
            Ok(response.with_content_length(vcard.len()))
        }
    }

    pub(crate) fn card_body(
        &self,
        card: &ArchivedContactCard,
        content: &ArchivedContactCardContent,
    ) -> String {
        let mut vcard = String::with_capacity(card.size.to_native() as usize);
        let _ = content.card.write_to(&mut vcard, self.vcard_version());
        vcard
    }

    fn vcard_version(&self) -> VCardVersion {
        self.headers
            .vcard_version
            .unwrap_or(self.server.core.groupware.vcard_version)
    }
}

impl Representation for ArchivedContactCard {
    fn representation(&self, status: StatusCode, etag: String) -> HttpResponse {
        HttpResponse::new(status)
            .with_content_type("text/vcard; charset=utf-8")
            .with_etag(etag)
            .with_last_modified(Rfc1123DateTime::new(i64::from(self.modified)).to_string())
    }
}
