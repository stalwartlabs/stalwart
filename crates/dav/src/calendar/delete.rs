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
#[cfg(not(any(feature = "dev_mode", stalwart_tests)))]
use groupware::cache::GroupwareCache;
use groupware::{
    calendar::{
        Calendar,
        attendee_view::AttendeeView,
        container::CalendarContents,
        event::{
            delete::CancelNotice,
            writer::{EventWriter, ItipMode},
        },
        privacy::EventViewer,
    },
    removal::ContainerRemoval,
    write::WriteContext,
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
    pub(crate) async fn handle_calendar_delete_request(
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
            .groupware_resources(account_id, SyncCollection::Calendar)
            .await?;

        let delete_resource = resources
            .by_path(delete_path)
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let document_id = delete_resource.document_id();
        let account_info = self.server.account_info(account_id).await?;
        let writer = EventWriter::new(WriteContext {
            server: self.server,
            access_token: self.access_token,
            account_id,
            resources: &resources,
            account_info: &account_info,
        });
        let itip = if self.headers.no_schedule_reply {
            ItipMode::Suppress
        } else {
            ItipMode::Send
        };

        if delete_resource.is_container() {
            #[cfg(not(any(feature = "dev_mode", stalwart_tests)))]
            if self.server.default_calendar_id(account_id).await? == Some(document_id) {
                return Err(DavError::forbidden(
                    dav_proto::schema::response::CalCondition::DefaultCalendarNeeded,
                ));
            }

            let calendar_ = self
                .server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                    account_id,
                    Collection::Calendar,
                    document_id,
                ))
                .await
                .caused_by(trc::location!())?
                .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;

            let calendar = calendar_
                .to_unarchived::<Calendar>()
                .caused_by(trc::location!())?;

            let is_owner = self.access_token.is_member(account_id);
            if !is_owner
                && !calendar
                    .inner
                    .acls
                    .effective_acl(self.access_token)
                    .contains_all(ContainerOperation::Remove.required_acls())
            {
                return Err(DavError::Code(StatusCode::FORBIDDEN));
            }
            ContainerOperation::Remove.event_ids(
                &resources,
                delete_path,
                EventViewer::new(is_owner),
            )?;
            if AttendeeView::removable_calendars(
                EventViewer::new(is_owner),
                &resources,
                self.access_token,
                [document_id],
            )
            .is_empty()
            {
                return Err(DavError::Code(StatusCode::FORBIDDEN));
            }

            *rooted_locks = self
                .validate_removal(
                    DavMethod::DELETE,
                    &mut [ResourceState::existing(
                        account_id,
                        Collection::Calendar,
                        document_id,
                        delete_path,
                    )
                    .with_etag(calendar.etag())],
                )
                .await?;

            let mut batch = BatchBuilder::new();
            CalendarContents::new(
                self.server,
                self.access_token,
                account_id,
                &resources,
                &[document_id],
            )
            .with_cancel(CancelNotice::new(writer.sends_itip(itip), &account_info))
            .remove_calendars(
                &ContainerRemoval::new(self.server, self.changed_by(account_id).await?, account_id),
                std::slice::from_ref(&calendar_),
                &mut batch,
            )
            .await
            .caused_by(trc::location!())?;
            self.server
                .commit_batch(batch)
                .await
                .caused_by(trc::location!())?;
        } else {
            let calendar_id = delete_resource
                .parent_id()
                .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
            let deletion = writer.prepare_delete(calendar_id, document_id).await?;

            *rooted_locks = self
                .validate_removal(
                    DavMethod::DELETE,
                    &mut [ResourceState::existing(
                        account_id,
                        Collection::CalendarEvent,
                        document_id,
                        delete_path,
                    )
                    .with_etag(quoted_etag(
                        deletion
                            .event()
                            .caused_by(trc::location!())?
                            .inner
                            .etag
                            .to_native()
                            .into(),
                    ))],
                )
                .await?;

            writer
                .delete(
                    deletion,
                    self.headers.if_schedule_tag,
                    itip,
                    resources.format_resource(delete_resource).into(),
                )
                .await?;
        }

        Ok(HttpResponse::new(StatusCode::NO_CONTENT))
    }
}
