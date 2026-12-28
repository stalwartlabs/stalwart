/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::RequestDispatch;
use crate::{
    calendar_event::parse::CalendarEventParse, contact::parse::ContactCardParse,
    email::parse::EmailParse,
};
use common::network::memory::MemoryReservation;
use jmap_proto::{request::ParseRequestMethod, response::ResponseMethod};

impl RequestDispatch<'_> {
    pub(super) async fn parse(
        &self,
        request: ParseRequestMethod,
        reservation: &mut MemoryReservation,
    ) -> trc::Result<ResponseMethod<'static>> {
        let &RequestDispatch {
            server,
            access_token,
            ..
        } = self;

        Ok(match request {
            ParseRequestMethod::Email(request) => {
                server.email_parse(*request, access_token).await?.into()
            }
            ParseRequestMethod::ContactCard(request) => server
                .contact_card_parse(*request, access_token, reservation)
                .await?
                .into(),
            ParseRequestMethod::CalendarEvent(request) => server
                .calendar_event_parse(*request, access_token, reservation)
                .await?
                .into(),
        })
    }
}
