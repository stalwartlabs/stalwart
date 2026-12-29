/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError, DavMethod,
    common::{
        ContainerOperation, ETag,
        precondition::{ResourceState, RootedLocks},
        quoted_etag,
    },
    request::DavRequest,
};
use common::sharing::EffectiveAcl;
use groupware::{
    contact::{AddressBook, container::AddressBookContents, writer::CardWriter},
    removal::ContainerRemoval,
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder},
};
use trc::AddContext;
use types::collection::{Collection, SyncCollection};

impl<'r> DavRequest<'r> {
    pub(crate) async fn handle_card_delete_request(
        &self,
        rooted_locks: &mut RootedLocks<'r>,
    ) -> crate::Result<HttpResponse> {
        let resource = self.request_uri().await?;
        let account_id = resource.account_id;
        let delete_path = resource
            .resource
            .filter(|r| !r.is_empty())
            .ok_or(DavError::Code(StatusCode::FORBIDDEN))?;
        let resources = self
            .groupware_resources(account_id, SyncCollection::AddressBook)
            .await?;

        let delete_resource = resources
            .by_path(delete_path)
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let document_id = delete_resource.document_id();

        if delete_resource.is_container() {
            let book_ = self
                .server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                    account_id,
                    Collection::AddressBook,
                    document_id,
                ))
                .await
                .caused_by(trc::location!())?
                .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;

            let book = book_
                .to_unarchived::<AddressBook>()
                .caused_by(trc::location!())?;

            if !self.access_token.is_member(account_id)
                && !book
                    .inner
                    .acls
                    .effective_acl(self.access_token)
                    .contains_all(ContainerOperation::Remove.required_acls())
            {
                return Err(DavError::Code(StatusCode::FORBIDDEN));
            }

            *rooted_locks = self
                .validate_removal(
                    DavMethod::DELETE,
                    &mut [ResourceState::existing(
                        account_id,
                        Collection::AddressBook,
                        document_id,
                        delete_path,
                    )
                    .with_etag(book.etag())],
                )
                .await?;

            let mut batch = BatchBuilder::new();
            let changed_by = self.changed_by(account_id).await?;
            AddressBookContents::new(
                self.server,
                changed_by,
                account_id,
                &resources,
                &[document_id],
            )
            .remove_address_books(
                &ContainerRemoval::new(self.server, changed_by, account_id),
                std::slice::from_ref(&book_),
                &mut batch,
            )
            .await
            .caused_by(trc::location!())?;
            self.server
                .commit_batch(batch)
                .await
                .caused_by(trc::location!())?;
        } else {
            let writer = CardWriter {
                server: self.server,
                access_token: self.access_token,
                account_id,
                resources: &resources,
            };
            let addressbook_id = delete_resource
                .parent_id()
                .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
            let deletion = writer.prepare_delete(addressbook_id, document_id).await?;

            *rooted_locks = self
                .validate_removal(
                    DavMethod::DELETE,
                    &mut [ResourceState::existing(
                        account_id,
                        Collection::ContactCard,
                        document_id,
                        delete_path,
                    )
                    .with_etag(quoted_etag(
                        deletion
                            .card()
                            .caused_by(trc::location!())?
                            .inner
                            .etag
                            .to_native()
                            .into(),
                    ))],
                )
                .await?;

            writer
                .delete(deletion, resources.format_resource(delete_resource).into())
                .await?;
        }

        Ok(HttpResponse::new(StatusCode::NO_CONTENT))
    }
}
