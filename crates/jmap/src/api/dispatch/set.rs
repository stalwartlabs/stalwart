/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::RequestDispatch;
use crate::{
    addressbook::set::AddressBookSet, calendar::set::CalendarSet,
    calendar_event::set::CalendarEventSet,
    calendar_event_notification::set::CalendarEventNotificationSet, contact::set::ContactCardSet,
    email::set::EmailSet, file::set::FileNodeSet, identity::set::IdentitySet,
    mailbox::set::MailboxSet, participant_identity::set::ParticipantIdentitySet,
    push::set::PushSubscriptionSet, registry::set::RegistrySet,
    share_notification::set::ShareNotificationSet, sieve::set::SieveScriptSet,
    submission::set::EmailSubmissionSet, vacation::set::VacationResponseSet,
};
use jmap_proto::{
    request::{Call, RequestMethod, SetRequestMethod},
    response::ResponseMethod,
};

impl RequestDispatch<'_> {
    pub(super) async fn set<'x>(
        &self,
        request: SetRequestMethod<'x>,
        next_call: &mut Option<Call<RequestMethod<'x>>>,
    ) -> trc::Result<ResponseMethod<'x>> {
        let &RequestDispatch {
            server,
            access_token,
            session,
            using,
            ..
        } = self;

        Ok(match request {
            SetRequestMethod::Email(request) => server
                .email_set(*request, access_token, session, using)
                .await?
                .into(),
            SetRequestMethod::Mailbox(request) => server
                .mailbox_set(*request, access_token, using)
                .await?
                .into(),
            SetRequestMethod::Identity(request) => server.identity_set(*request).await?.into(),
            SetRequestMethod::EmailSubmission(request) => server
                .email_submission_set(*request, &session.instance, next_call)
                .await?
                .into(),
            SetRequestMethod::PushSubscription(request) => server
                .push_subscription_set(*request, access_token)
                .await?
                .into(),
            SetRequestMethod::Sieve(request) => server
                .sieve_script_set(*request, access_token, session, using)
                .await?
                .into(),
            SetRequestMethod::VacationResponse(request) => server
                .vacation_response_set(*request, access_token)
                .await?
                .into(),
            SetRequestMethod::AddressBook(request) => server
                .address_book_set(*request, access_token, session, using)
                .await?
                .into(),
            SetRequestMethod::ContactCard(request) => server
                .contact_card_set(*request, access_token, session, using)
                .await?
                .into(),
            SetRequestMethod::FileNode(request) => server
                .file_node_set(*request, access_token, session, using)
                .await?
                .into(),
            SetRequestMethod::ShareNotification(request) => {
                server.share_notification_set(*request).await?.into()
            }
            SetRequestMethod::Calendar(request) => server
                .calendar_set(*request, access_token, session, using)
                .await?
                .into(),
            SetRequestMethod::CalendarEvent(request) => server
                .calendar_event_set(*request, access_token, session, using)
                .await?
                .into(),
            SetRequestMethod::CalendarEventNotification(request) => server
                .calendar_event_notification_set(*request, access_token, session)
                .await?
                .into(),
            SetRequestMethod::ParticipantIdentity(request) => server
                .participant_identity_set(*request, access_token)
                .await?
                .into(),
            SetRequestMethod::Registry(request) => Box::pin(server.registry_set(
                self.name.obj.registry_object()?,
                *request,
                access_token,
                session,
            ))
            .await?
            .into(),
        })
    }
}
