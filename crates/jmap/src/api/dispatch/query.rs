/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::RequestDispatch;
use crate::{
    calendar_event::query::CalendarEventQuery,
    calendar_event_notification::query::CalendarEventNotificationQuery,
    contact::query::ContactCardQuery, email::query::EmailQuery, file::query::FileNodeQuery,
    mailbox::query::MailboxQuery, principal::query::PrincipalQuery, quota::query::QuotaQuery,
    registry::query::RegistryQuery, share_notification::query::ShareNotificationQuery,
    sieve::query::SieveScriptQuery, submission::query::EmailSubmissionQuery,
};
use jmap_proto::{request::QueryRequestMethod, response::ResponseMethod};

impl RequestDispatch<'_> {
    pub(super) async fn query(
        &self,
        request: QueryRequestMethod,
    ) -> trc::Result<ResponseMethod<'static>> {
        let &RequestDispatch {
            server,
            access_token,
            using,
            ..
        } = self;

        Ok(match request {
            QueryRequestMethod::Email(request) => server
                .email_query(*request, access_token, using)
                .await?
                .into(),
            QueryRequestMethod::Mailbox(request) => server
                .mailbox_query(*request, access_token, using)
                .await?
                .into(),
            QueryRequestMethod::EmailSubmission(request) => {
                server.email_submission_query(*request).await?.into()
            }
            QueryRequestMethod::Sieve(request) => server
                .sieve_script_query(*request, access_token, using)
                .await?
                .into(),
            QueryRequestMethod::Principal(request) => server
                .principal_query(*request, access_token, using)
                .await?
                .into(),
            QueryRequestMethod::Quota(request) => server
                .quota_query(*request, access_token, using)
                .await?
                .into(),
            QueryRequestMethod::AddressBook(request) => server
                .address_book_query(*request, access_token, using)
                .await?
                .into(),
            QueryRequestMethod::ContactCard(request) => server
                .contact_card_query(*request, access_token, using)
                .await?
                .into(),
            QueryRequestMethod::FileNode(request) => server
                .file_node_query(*request, access_token, using)
                .await?
                .into(),
            QueryRequestMethod::Calendar(request) => server
                .calendar_query(*request, access_token, using)
                .await?
                .into(),
            QueryRequestMethod::CalendarEvent(request) => server
                .calendar_event_query(*request, access_token, using)
                .await?
                .into(),
            QueryRequestMethod::CalendarEventNotification(request) => server
                .calendar_event_notification_query(*request, access_token)
                .await?
                .into(),
            QueryRequestMethod::ShareNotification(request) => {
                server.share_notification_query(*request).await?.into()
            }
            QueryRequestMethod::Registry(request) => server
                .registry_query(self.name.obj.registry_object()?, *request, access_token)
                .await?
                .into(),
        })
    }
}
