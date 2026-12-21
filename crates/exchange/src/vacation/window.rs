/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use common::Server;
use email::sieve::{
    SieveScript,
    rules::{
        FORMAT_VERSION, MANAGED_SCRIPT_ID, SENDERS_HEADER, VacationResponse, decode::DecodeError,
        managed::ManagedSieveScript,
    },
};
use jmap_proto::types::date::UTCDate;
use sieve::{
    Sieve,
    bytecode::view::{Matcher, Op, Value, Values, Zone},
    compiler::grammar::{MatchType, RelationalMatch, tests::test_date::DatePart},
};
use std::str::FromStr;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::collection::Collection;

const CORRUPTED_PROGRAM: DecodeError = DecodeError {
    pos: 0,
    reason: "corrupted program",
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct VacationWindow {
    pub(crate) from_date: Option<u64>,
    pub(crate) to_date: Option<u64>,
}

pub(crate) async fn managed_vacation_window(
    server: &Server,
    account_id: u32,
) -> trc::Result<Option<VacationWindow>> {
    let Some(archive) = server
        .store()
        .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
            account_id,
            Collection::SieveScript,
            MANAGED_SCRIPT_ID,
        ))
        .await
        .caused_by(trc::location!())?
    else {
        return Ok(None);
    };
    let window = {
        let stored = archive
            .unarchive::<SieveScript>()
            .caused_by(trc::location!())?;
        Sieve::from_bytes(stored.script.as_ref())
            .ok()
            .and_then(|sieve| VacationWindow::decode(&sieve).ok())
    };
    match window {
        Some(window) => Ok(window),
        None => server
            .managed_script_read(account_id)
            .await
            .map(|script| script.vacation.as_ref().and_then(VacationWindow::of)),
    }
}

impl VacationWindow {
    pub(crate) fn of(vacation: &VacationResponse) -> Option<Self> {
        vacation.is_enabled.then_some(VacationWindow {
            from_date: vacation.from_date,
            to_date: vacation.to_date,
        })
    }

    pub(crate) fn contains(&self, now: u64) -> bool {
        self.from_date.is_none_or(|from| from <= now) && self.to_date.is_none_or(|to| now <= to)
    }

    pub(crate) fn decode(sieve: &Sieve<'_>) -> Result<Option<VacationWindow>, DecodeError> {
        let mut ops = sieve.ops();
        let mut header_var = None;
        loop {
            let Some(op) = ops.next() else {
                return Ok(None);
            };
            let (_, op) = op.map_err(|_| CORRUPTED_PROGRAM)?;
            let Op::Set {
                name: Value::Local(var),
                value,
                has_modifiers: false,
            } = op
            else {
                continue;
            };
            let is_text = matches!(value, Value::Text(_));
            let header = match value {
                Value::Text(text) => text
                    .strip_prefix(FORMAT_VERSION)
                    .and_then(|header| header.strip_prefix(' ')),
                _ => None,
            };
            let header = match (header, header_var) {
                (Some(header), Some(header_var)) if header_var == var => header,
                (Some(header), None) => {
                    header_var = Some(var);
                    header
                }
                (None, Some(header_var)) if header_var == var && !is_text => return Ok(None),
                (None, Some(header_var)) if header_var == var => return Err(CORRUPTED_PROGRAM),
                _ => continue,
            };
            match header.split_once(' ').map_or(header, |(kind, _)| kind) {
                "vacation" => break,
                "last" | SENDERS_HEADER => {}
                kind if kind.parse::<u64>().is_ok() => return Ok(None),
                _ => return Err(CORRUPTED_PROGRAM),
            }
        }

        let mut window = VacationWindow::default();
        let mut stage = 0;
        for op in ops {
            let (pos, op) = op.map_err(|_| CORRUPTED_PROGRAM)?;
            match op {
                Op::TestFalse if stage == 0 => return Ok(None),
                Op::TestCurrentDate {
                    zone: Zone::Local,
                    date_part: DatePart::Iso8601,
                    keys,
                    matcher:
                        Matcher {
                            match_type: MatchType::Value(relation),
                            is_not: false,
                            ..
                        },
                } if stage < 3 => {
                    let date = match single(keys) {
                        Some(Value::Text(date)) => UTCDate::from_str(date)
                            .ok()
                            .and_then(|date| u64::try_from(date.timestamp()).ok()),
                        _ => None,
                    }
                    .ok_or(DecodeError {
                        pos,
                        reason: "invalid vacation date",
                    })?;
                    match relation {
                        RelationalMatch::Ge if stage < 2 => {
                            window.from_date = Some(date);
                            stage = 2;
                        }
                        RelationalMatch::Le => {
                            window.to_date = Some(date);
                            stage = 3;
                        }
                        _ => {
                            return Err(DecodeError {
                                pos,
                                reason: "invalid vacation date",
                            });
                        }
                    }
                }
                Op::TestSpamTest { .. } if stage < 4 => stage = 4,
                Op::TestVacation { .. } if stage == 4 => return Ok(Some(window)),
                Op::Set { .. } if stage < 4 => {}
                Op::Jz(_) => {}
                _ => {
                    return Err(DecodeError {
                        pos,
                        reason: "unexpected vacation test",
                    });
                }
            }
        }
        Err(DecodeError {
            pos: u32::try_from(sieve.code_len()).unwrap_or(u32::MAX),
            reason: "unexpected end of program",
        })
    }
}

fn single(values: Values<'_>) -> Option<Value<'_>> {
    let mut values = values.iter();
    match (values.next(), values.next()) {
        (Some(value), None) => Some(value),
        _ => None,
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/exchange/src/vacation/window/tests.rs"]
mod tests;
