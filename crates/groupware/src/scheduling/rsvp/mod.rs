/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod invitation;
mod reply;
mod responder;

use crate::scheduling::rsvp::responder::RsvpResponder;
use calcard::{common::IanaString, icalendar::ICalendarParticipationStatus};
use common::{
    Server,
    auth::link_token::{LinkToken, RsvpClaim},
    brand::public::LocalizedBrand,
};
use std::net::IpAddr;
use store::write::now;

const MAX_RSVP_COMMENT_LEN: usize = 512;

pub trait RsvpPage: Sync + Send {
    fn http_rsvp_url(
        &self,
        account_id: u32,
        document_id: u32,
        attendee: &str,
    ) -> Option<ItipRsvpUrl>;

    fn http_rsvp_handle(
        &self,
        request: RsvpRequest,
        remote_ip: IpAddr,
    ) -> impl Future<Output = trc::Result<Result<RsvpReply, RsvpError>>> + Send;
}

impl RsvpPage for Server {
    fn http_rsvp_url(
        &self,
        account_id: u32,
        document_id: u32,
        attendee: &str,
    ) -> Option<ItipRsvpUrl> {
        let base_url = self.core.groupware.itip_http_rsvp_url.as_ref()?;
        let token = LinkToken::Rsvp(RsvpClaim {
            account_id,
            document_id,
            attendee: attendee.to_string(),
            expires: now() + self.core.groupware.itip_http_rsvp_expiration,
        })
        .encode(self.core.groupware.scheduling.link_cipher.as_ref()?)?;
        Some(ItipRsvpUrl(format!("{base_url}#i={token}")))
    }

    async fn http_rsvp_handle(
        &self,
        request: RsvpRequest,
        remote_ip: IpAddr,
    ) -> trc::Result<Result<RsvpReply, RsvpError>> {
        let responder = match RsvpResponder::open(self, &request.token, remote_ip) {
            Ok(responder) => responder,
            Err(reason) => return Ok(Err(reason)),
        };
        let part_stat = match request.part_stat() {
            Ok(part_stat) => part_stat,
            Err(reason) => return Ok(Err(reason)),
        };
        let comment = match request.sanitized_comment() {
            Ok(comment) => comment,
            Err(reason) => return Ok(Err(reason)),
        };

        match part_stat {
            Some(part_stat) => responder.respond(&part_stat, comment.as_deref()).await,
            None => responder.invitation(request.lang).await,
        }
    }
}

#[derive(Default)]
pub struct ItipRsvpUrl(String);

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RsvpRequest {
    pub token: String,
    #[serde(default)]
    pub partstat: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
}

#[derive(Debug, serde::Serialize)]
#[serde(untagged)]
pub enum RsvpReply {
    Invitation(Box<RsvpInvitation>),
    Recorded { recorded: &'static str },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsvpError {
    InvalidLink,
    InvalidPartStat,
    CommentTooLong,
    Expired,
    EventNotFound,
    NotParticipant,
    ServerError,
}

#[derive(Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RsvpInvitation {
    pub kind: &'static str,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub location: Option<String>,
    pub conference: Option<RsvpConference>,
    pub start: i64,
    pub end: i64,
    pub time_zone: Option<String>,
    pub all_day: bool,
    pub rrule: Option<String>,
    pub attendee: RsvpParticipant,
    pub attendees: Vec<RsvpParticipant>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brand: Option<LocalizedBrand>,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RsvpConference {
    pub value: String,
    pub url: Option<String>,
}

#[derive(Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RsvpParticipant {
    pub name: Option<String>,
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partstat: Option<&'static str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_organizer: bool,
}

impl RsvpReply {
    fn recorded(part_stat: &ICalendarParticipationStatus) -> Self {
        RsvpReply::Recorded {
            recorded: part_stat.as_str(),
        }
    }
}

impl RsvpRequest {
    fn part_stat(&self) -> Result<Option<ICalendarParticipationStatus>, RsvpError> {
        match self.partstat.as_deref() {
            Some(partstat) => hashify::fnc_map_ignore_case!(partstat.as_bytes(),
                "ACCEPTED" => Some(ICalendarParticipationStatus::Accepted),
                "DECLINED" => Some(ICalendarParticipationStatus::Declined),
                "TENTATIVE" => Some(ICalendarParticipationStatus::Tentative),
                _ => None,
            )
            .map(Some)
            .ok_or(RsvpError::InvalidPartStat),
            None => Ok(None),
        }
    }

    fn sanitized_comment(&self) -> Result<Option<String>, RsvpError> {
        match self
            .comment
            .as_deref()
            .map(|comment| comment.trim())
            .filter(|comment| !comment.is_empty())
        {
            Some(comment) if comment.len() > MAX_RSVP_COMMENT_LEN => Err(RsvpError::CommentTooLong),
            Some(comment) => Ok(Some(
                comment
                    .chars()
                    .filter(|ch| !ch.is_control() || *ch == '\n')
                    .collect(),
            )),
            None => Ok(None),
        }
    }
}

impl ItipRsvpUrl {
    pub fn url(&self, partstat: &ICalendarParticipationStatus) -> String {
        format!("{}&m={}", self.0, partstat.as_str())
    }
}
