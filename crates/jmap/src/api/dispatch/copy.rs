/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::RequestDispatch;
use crate::{
    blob::copy::BlobCopy, calendar_event::copy::JmapCalendarEventCopy,
    contact::copy::JmapContactCardCopy, email::copy::JmapEmailCopy, file::copy::FileNodeCopy,
};
use jmap_proto::{
    request::{Call, CopyRequestMethod, RequestMethod},
    response::ResponseMethod,
};

impl RequestDispatch<'_> {
    pub(super) async fn copy<'x>(
        &self,
        request: CopyRequestMethod<'x>,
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
            CopyRequestMethod::Email(request) => server
                .email_copy(*request, access_token, next_call, session, using)
                .await?
                .into(),
            CopyRequestMethod::Blob(request) => {
                server.blob_copy(*request, access_token).await?.into()
            }
            CopyRequestMethod::ContactCard(request) => server
                .contact_card_copy(*request, access_token, next_call, session, using)
                .await?
                .into(),
            CopyRequestMethod::CalendarEvent(request) => server
                .calendar_event_copy(*request, access_token, next_call, session, using)
                .await?
                .into(),
            CopyRequestMethod::FileNode(request) => server
                .file_node_copy(*request, access_token, next_call, session, using)
                .await?
                .into(),
        })
    }
}
