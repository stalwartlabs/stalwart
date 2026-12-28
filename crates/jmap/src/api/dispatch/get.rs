/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::RequestDispatch;
use crate::{
    addressbook::get::AddressBookGet, blob::get::BlobOperations, calendar::get::CalendarGet,
    calendar_event::get::CalendarEventGet,
    calendar_event_notification::get::CalendarEventNotificationGet, contact::get::ContactCardGet,
    email::get::EmailGet, file::get::FileNodeGet, identity::get::IdentityGet,
    mailbox::get::MailboxGet, participant_identity::get::ParticipantIdentityGet,
    principal::availability::PrincipalGetAvailability, principal::get::PrincipalGet,
    push::get::PushSubscriptionFetch, quota::get::QuotaGet, registry::get::RegistryGet,
    share_notification::get::ShareNotificationGet, sieve::get::SieveScriptGet,
    submission::get::EmailSubmissionGet, thread::get::ThreadGet,
    vacation::get::VacationResponseGet,
};
use common::network::memory::MemoryReservation;
use jmap_proto::{request::GetRequestMethod, response::ResponseMethod};

impl RequestDispatch<'_> {
    pub(super) async fn get(
        &self,
        request: GetRequestMethod,
        reservation: &mut MemoryReservation,
    ) -> trc::Result<ResponseMethod<'static>> {
        let &RequestDispatch {
            server,
            access_token,
            using,
            ..
        } = self;

        Ok(match request {
            GetRequestMethod::Email(request) => server
                .email_get(*request, access_token, using, reservation)
                .await?
                .into(),
            GetRequestMethod::Mailbox(request) => server
                .mailbox_get(*request, access_token, using)
                .await?
                .into(),
            GetRequestMethod::Thread(request) => {
                server.thread_get(*request, access_token).await?.into()
            }
            GetRequestMethod::Identity(request) => server.identity_get(*request).await?.into(),
            GetRequestMethod::EmailSubmission(request) => {
                server.email_submission_get(*request).await?.into()
            }
            GetRequestMethod::PushSubscription(request) => server
                .push_subscription_get(*request, access_token)
                .await?
                .into(),
            GetRequestMethod::Sieve(request) => server
                .sieve_script_get(*request, access_token, using)
                .await?
                .into(),
            GetRequestMethod::VacationResponse(request) => {
                server.vacation_response_get(*request).await?.into()
            }
            GetRequestMethod::Principal(request) => {
                server.principal_get(*request, access_token).await?.into()
            }
            GetRequestMethod::Quota(request) => server
                .quota_get(*request, access_token, using)
                .await?
                .into(),
            GetRequestMethod::Blob(request) => {
                server.blob_get(*request, access_token).await?.into()
            }
            GetRequestMethod::AddressBook(request) => server
                .address_book_get(*request, access_token, using)
                .await?
                .into(),
            GetRequestMethod::ContactCard(request) => server
                .contact_card_get(*request, access_token, using, reservation)
                .await?
                .into(),
            GetRequestMethod::FileNode(request) => server
                .file_node_get(*request, access_token, using)
                .await?
                .into(),
            GetRequestMethod::PrincipalAvailability(request) => server
                .principal_get_availability(*request, access_token)
                .await?
                .into(),
            GetRequestMethod::Calendar(request) => server
                .calendar_get(*request, access_token, using)
                .await?
                .into(),
            GetRequestMethod::CalendarEvent(request) => server
                .calendar_event_get(*request, access_token, using, reservation)
                .await?
                .into(),
            GetRequestMethod::CalendarEventNotification(request) => server
                .calendar_event_notification_get(*request, access_token)
                .await?
                .into(),
            GetRequestMethod::ParticipantIdentity(request) => server
                .participant_identity_get(*request, access_token)
                .await?
                .into(),
            GetRequestMethod::ShareNotification(request) => {
                server.share_notification_get(*request).await?.into()
            }
            GetRequestMethod::Registry(request) => server
                .registry_get(self.name.obj.registry_object()?, *request, access_token)
                .await?
                .into(),
        })
    }
}
