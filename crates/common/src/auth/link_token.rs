/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::auth::oauth::crypto::SymmetricEncrypt;
use encodify::base64::URL_SAFE_NO_PAD;
use store::rand::{RngExt, rng};
use utils::codec::leb128::{Leb128Reader, Leb128Writer};

const TOKEN_VERSION: u8 = 1;
const MAX_TOKEN_LEN: usize = 512;
const MAX_NAME_LEN: usize = 64;
const MAX_ATTENDEE_LEN: usize = 320;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkToken {
    PrivateLink(PrivateLinkClaim),
    Hold(HoldClaim),
    VerifyCode { booking_id: u64, expires: u64 },
    VerifyLink { booking_id: u64, expires: u64 },
    VerifyResend { booking_id: u64, expires: u64 },
    Manage { booking_id: u64, generation: u64 },
    PollEdit(PollResponseClaim),
    PollVerify { response_id: u64, expires: u64 },
    PollPrefs(PollResponseClaim),
    Pow(PowClaim),
    Video(VideoClaim),
    Rsvp(RsvpClaim),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoClaim {
    pub source: VideoSource,
    pub host: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoSource {
    Booking(u64),
    Session { page_id: u64, start: u64 },
    Poll(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsvpClaim {
    pub account_id: u32,
    pub document_id: u32,
    pub attendee: String,
    pub expires: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateLinkClaim {
    pub page_id: u64,
    pub name: String,
    pub created_at: u64,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldClaim {
    pub page_id: u64,
    pub start: u64,
    pub duration: u64,
    pub assignee: Option<u32>,
    pub seat: Option<u32>,
    pub nonce: u64,
    pub expires: u64,
    pub origin: HoldOrigin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldOrigin {
    Page,
    PrivateLink(PrivateLinkClaim),
    Reschedule { booking_id: u64, generation: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollResponseClaim {
    pub poll_id: u64,
    pub response_id: u64,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowClaim {
    pub salt: u64,
    pub action: PowAction,
    pub target: u64,
    pub expires: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PowAction {
    Hold = 0,
    Book = 1,
    Resend = 2,
    Vote = 3,
    Comment = 4,
    Recover = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum TokenKind {
    PrivateLink = 0,
    Hold = 1,
    VerifyCode = 2,
    VerifyLink = 3,
    Manage = 4,
    PollEdit = 5,
    PollVerify = 6,
    PollPrefs = 7,
    Pow = 8,
    Video = 9,
    VerifyResend = 10,
    Rsvp = 11,
}

impl PowAction {
    pub fn parse(value: &str) -> Option<Self> {
        hashify::map!(
            value.as_bytes(),
            PowAction,
            "hold" => PowAction::Hold,
            "book" => PowAction::Book,
            "resend" => PowAction::Resend,
            "vote" => PowAction::Vote,
            "comment" => PowAction::Comment,
            "recover" => PowAction::Recover,
        )
        .copied()
    }

    fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(PowAction::Hold),
            1 => Some(PowAction::Book),
            2 => Some(PowAction::Resend),
            3 => Some(PowAction::Vote),
            4 => Some(PowAction::Comment),
            5 => Some(PowAction::Recover),
            _ => None,
        }
    }
}

impl TokenKind {
    fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(TokenKind::PrivateLink),
            1 => Some(TokenKind::Hold),
            2 => Some(TokenKind::VerifyCode),
            3 => Some(TokenKind::VerifyLink),
            4 => Some(TokenKind::Manage),
            5 => Some(TokenKind::PollEdit),
            6 => Some(TokenKind::PollVerify),
            7 => Some(TokenKind::PollPrefs),
            8 => Some(TokenKind::Pow),
            9 => Some(TokenKind::Video),
            10 => Some(TokenKind::VerifyResend),
            11 => Some(TokenKind::Rsvp),
            _ => None,
        }
    }
}

impl LinkToken {
    pub fn encode(&self, cipher: &SymmetricEncrypt) -> Option<String> {
        let mut payload = Vec::with_capacity(48);
        payload.push(TOKEN_VERSION);
        match self {
            LinkToken::PrivateLink(claim) => {
                payload.push(TokenKind::PrivateLink as u8);
                claim.write(&mut payload);
            }
            LinkToken::Hold(claim) => {
                payload.push(TokenKind::Hold as u8);
                payload.push_leb128(claim.page_id);
                payload.push_leb128(claim.start);
                payload.push_leb128(claim.duration);
                payload.push_leb128(claim.assignee.map_or(0, |id| u64::from(id) + 1));
                payload.push_leb128(claim.seat.map_or(0, |seat| u64::from(seat) + 1));
                payload.push_leb128(claim.nonce);
                payload.push_leb128(claim.expires);
                match &claim.origin {
                    HoldOrigin::Page => payload.push(0),
                    HoldOrigin::PrivateLink(link) => {
                        payload.push(1);
                        link.write(&mut payload);
                    }
                    HoldOrigin::Reschedule {
                        booking_id,
                        generation,
                    } => {
                        payload.push(2);
                        payload.push_leb128(*booking_id);
                        payload.push_leb128(*generation);
                    }
                }
            }
            LinkToken::VerifyCode {
                booking_id,
                expires,
            } => {
                payload.push(TokenKind::VerifyCode as u8);
                payload.push_leb128(*booking_id);
                payload.push_leb128(*expires);
            }
            LinkToken::VerifyLink {
                booking_id,
                expires,
            } => {
                payload.push(TokenKind::VerifyLink as u8);
                payload.push_leb128(*booking_id);
                payload.push_leb128(*expires);
            }
            LinkToken::VerifyResend {
                booking_id,
                expires,
            } => {
                payload.push(TokenKind::VerifyResend as u8);
                payload.push_leb128(*booking_id);
                payload.push_leb128(*expires);
            }
            LinkToken::Manage {
                booking_id,
                generation,
            } => {
                payload.push(TokenKind::Manage as u8);
                payload.push_leb128(*booking_id);
                payload.push_leb128(*generation);
            }
            LinkToken::PollEdit(claim) => {
                payload.push(TokenKind::PollEdit as u8);
                claim.write(&mut payload);
            }
            LinkToken::PollVerify {
                response_id,
                expires,
            } => {
                payload.push(TokenKind::PollVerify as u8);
                payload.push_leb128(*response_id);
                payload.push_leb128(*expires);
            }
            LinkToken::PollPrefs(claim) => {
                payload.push(TokenKind::PollPrefs as u8);
                claim.write(&mut payload);
            }
            LinkToken::Pow(claim) => {
                payload.push(TokenKind::Pow as u8);
                payload.push_leb128(claim.salt);
                payload.push(claim.action as u8);
                payload.push_leb128(claim.target);
                payload.push_leb128(claim.expires);
            }
            LinkToken::Video(claim) => {
                payload.push(TokenKind::Video as u8);
                match claim.source {
                    VideoSource::Booking(id) => {
                        payload.push(0);
                        payload.push_leb128(id);
                    }
                    VideoSource::Session { page_id, start } => {
                        payload.push(1);
                        payload.push_leb128(page_id);
                        payload.push_leb128(start);
                    }
                    VideoSource::Poll(id) => {
                        payload.push(2);
                        payload.push_leb128(id);
                    }
                }
                payload.push(u8::from(claim.host));
            }
            LinkToken::Rsvp(claim) => {
                payload.push(TokenKind::Rsvp as u8);
                claim.write(&mut payload)?;
            }
        }

        let nonce: [u8; SymmetricEncrypt::NONCE_LEN] = rng().random();
        let ciphertext = cipher.encrypt_with_aad(&payload, &nonce, &[]).ok()?;
        let mut body = Vec::with_capacity(nonce.len() + ciphertext.len());
        body.extend_from_slice(&nonce);
        body.extend_from_slice(&ciphertext);
        Some(URL_SAFE_NO_PAD.encode(&body))
    }

    pub fn decode(cipher: &SymmetricEncrypt, token: &str) -> Option<Self> {
        if token.len() > MAX_TOKEN_LEN {
            return None;
        }
        let body = URL_SAFE_NO_PAD.decode(token.as_bytes()).ok()?;
        if body.len() < SymmetricEncrypt::NONCE_LEN + SymmetricEncrypt::ENCRYPT_TAG_LEN {
            return None;
        }
        let (nonce, ciphertext) = body.split_at(SymmetricEncrypt::NONCE_LEN);
        let payload = cipher.decrypt_with_aad(ciphertext, nonce, &[]).ok()?;
        let [version, kind, rest @ ..] = payload.as_slice() else {
            return None;
        };
        if *version != TOKEN_VERSION {
            return None;
        }
        let mut bytes = rest;
        let token = match TokenKind::from_u8(*kind)? {
            TokenKind::PrivateLink => LinkToken::PrivateLink(PrivateLinkClaim::read(&mut bytes)?),
            TokenKind::Hold => {
                let page_id = bytes.read_leb128()?;
                let start = bytes.read_leb128()?;
                let duration = bytes.read_leb128()?;
                let assignee = match bytes.read_leb128::<u64>()? {
                    0 => None,
                    value => Some(u32::try_from(value - 1).ok()?),
                };
                let seat = match bytes.read_leb128::<u64>()? {
                    0 => None,
                    value => Some(u32::try_from(value - 1).ok()?),
                };
                let nonce = bytes.read_leb128()?;
                let expires = bytes.read_leb128()?;
                let (&origin, rest) = bytes.split_first()?;
                bytes = rest;
                let origin = match origin {
                    0 => HoldOrigin::Page,
                    1 => HoldOrigin::PrivateLink(PrivateLinkClaim::read(&mut bytes)?),
                    2 => HoldOrigin::Reschedule {
                        booking_id: bytes.read_leb128()?,
                        generation: bytes.read_leb128()?,
                    },
                    _ => return None,
                };
                LinkToken::Hold(HoldClaim {
                    page_id,
                    start,
                    duration,
                    assignee,
                    seat,
                    nonce,
                    expires,
                    origin,
                })
            }
            TokenKind::VerifyCode => LinkToken::VerifyCode {
                booking_id: bytes.read_leb128()?,
                expires: bytes.read_leb128()?,
            },
            TokenKind::VerifyLink => LinkToken::VerifyLink {
                booking_id: bytes.read_leb128()?,
                expires: bytes.read_leb128()?,
            },
            TokenKind::VerifyResend => LinkToken::VerifyResend {
                booking_id: bytes.read_leb128()?,
                expires: bytes.read_leb128()?,
            },
            TokenKind::Manage => LinkToken::Manage {
                booking_id: bytes.read_leb128()?,
                generation: bytes.read_leb128()?,
            },
            TokenKind::PollEdit => LinkToken::PollEdit(PollResponseClaim::read(&mut bytes)?),
            TokenKind::PollVerify => LinkToken::PollVerify {
                response_id: bytes.read_leb128()?,
                expires: bytes.read_leb128()?,
            },
            TokenKind::PollPrefs => LinkToken::PollPrefs(PollResponseClaim::read(&mut bytes)?),
            TokenKind::Pow => {
                let salt = bytes.read_leb128()?;
                let (&action, rest) = bytes.split_first()?;
                bytes = rest;
                LinkToken::Pow(PowClaim {
                    salt,
                    action: PowAction::from_u8(action)?,
                    target: bytes.read_leb128()?,
                    expires: bytes.read_leb128()?,
                })
            }
            TokenKind::Video => {
                let (&source, rest) = bytes.split_first()?;
                bytes = rest;
                let source = match source {
                    0 => VideoSource::Booking(bytes.read_leb128()?),
                    1 => VideoSource::Session {
                        page_id: bytes.read_leb128()?,
                        start: bytes.read_leb128()?,
                    },
                    2 => VideoSource::Poll(bytes.read_leb128()?),
                    _ => return None,
                };
                let (&host, rest) = bytes.split_first()?;
                bytes = rest;
                LinkToken::Video(VideoClaim {
                    source,
                    host: match host {
                        0 => false,
                        1 => true,
                        _ => return None,
                    },
                })
            }
            TokenKind::Rsvp => LinkToken::Rsvp(RsvpClaim::read(&mut bytes)?),
        };
        bytes.is_empty().then_some(token)
    }
}

impl PrivateLinkClaim {
    fn write(&self, payload: &mut Vec<u8>) {
        let name = self.name.as_bytes();
        let name = name
            .get(..self.name.floor_char_boundary(MAX_NAME_LEN))
            .unwrap_or(name);
        payload.push_leb128(self.page_id);
        payload.push_leb128(self.created_at);
        payload.push_leb128(self.generation);
        payload.push_leb128(name.len());
        payload.extend_from_slice(name);
    }

    fn read(bytes: &mut &[u8]) -> Option<Self> {
        let page_id = bytes.read_leb128()?;
        let created_at = bytes.read_leb128()?;
        let generation = bytes.read_leb128()?;
        let len: usize = bytes.read_leb128()?;
        if len > MAX_NAME_LEN {
            return None;
        }
        let (name, rest) = bytes.split_at_checked(len)?;
        *bytes = rest;
        Some(PrivateLinkClaim {
            page_id,
            name: std::str::from_utf8(name).ok()?.to_string(),
            created_at,
            generation,
        })
    }
}

impl RsvpClaim {
    fn write(&self, payload: &mut Vec<u8>) -> Option<()> {
        let attendee = self.attendee.as_bytes();
        if attendee.len() > MAX_ATTENDEE_LEN {
            return None;
        }
        payload.push_leb128(self.account_id);
        payload.push_leb128(self.document_id);
        payload.push_leb128(self.expires);
        payload.push_leb128(attendee.len());
        payload.extend_from_slice(attendee);
        Some(())
    }

    fn read(bytes: &mut &[u8]) -> Option<Self> {
        let account_id = bytes.read_leb128()?;
        let document_id = bytes.read_leb128()?;
        let expires = bytes.read_leb128()?;
        let len: usize = bytes.read_leb128()?;
        if len > MAX_ATTENDEE_LEN {
            return None;
        }
        let (attendee, rest) = bytes.split_at_checked(len)?;
        *bytes = rest;
        Some(RsvpClaim {
            account_id,
            document_id,
            attendee: std::str::from_utf8(attendee).ok()?.to_string(),
            expires,
        })
    }
}

impl PollResponseClaim {
    fn write(&self, payload: &mut Vec<u8>) {
        payload.push_leb128(self.poll_id);
        payload.push_leb128(self.response_id);
        payload.push_leb128(self.generation);
    }

    fn read(bytes: &mut &[u8]) -> Option<Self> {
        Some(PollResponseClaim {
            poll_id: bytes.read_leb128()?,
            response_id: bytes.read_leb128()?,
            generation: bytes.read_leb128()?,
        })
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/common/src/auth/link_token/tests.rs"]
mod tests;
