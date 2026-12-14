/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{ApiError, ApiResult, Ctx};
use crate::Scheduler;
use groupware::calendar::itip::{ItipIngest, RsvpError, RsvpReply, RsvpRequest};

impl Scheduler<'_> {
    pub(crate) async fn rsvp(&self, ctx: &Ctx<'_>, request: RsvpRequest) -> ApiResult<RsvpReply> {
        if self.core.groupware.itip_http_rsvp_url.is_none() {
            return Err(ApiError::NotAvailable);
        }
        if request.partstat.is_some() {
            self.guard_write_ip(ctx).await?;
        } else {
            self.guard_read(ctx).await?;
        }
        match self.http_rsvp_handle(request, ctx.remote_ip).await? {
            Ok(reply) => Ok(reply),
            Err(RsvpError::InvalidLink | RsvpError::EventNotFound | RsvpError::NotParticipant) => {
                Err(ApiError::NotAvailable)
            }
            Err(RsvpError::Expired) => Err(ApiError::Expired),
            Err(RsvpError::InvalidPartStat) => Err(ApiError::invalid("partstat", "unknown")),
            Err(RsvpError::CommentTooLong) => Err(ApiError::invalid("comment", "tooLong")),
            Err(RsvpError::ServerError) => Err(ApiError::Server(
                trc::StoreEvent::UnexpectedError
                    .into_err()
                    .details("Failed to record the RSVP")
                    .caused_by(trc::location!()),
            )),
        }
    }
}
