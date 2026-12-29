/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use encodify::base32::STALWART;
use std::{
    borrow::Cow,
    fmt::{self, Write},
    io::{Cursor, Write as _},
};
use types::ChangeId;
use utils::{
    codec::leb128::{Leb128, Leb128Iterator},
    text::CowStr,
};

const MAX_SERIALIZED_LEN: usize = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JMAPIntermediateState {
    pub from_id: ChangeId,
    pub to_id: ChangeId,
    pub items_sent: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum State {
    #[default]
    Initial,
    Exact(ChangeId),
    Intermediate(JMAPIntermediateState),
}

impl From<Option<ChangeId>> for State {
    fn from(change_id: Option<ChangeId>) -> Self {
        match change_id {
            Some(change_id) => State::Exact(change_id),
            None => State::Initial,
        }
    }
}

impl State {
    pub fn from_change_id(change_id: ChangeId) -> Self {
        (change_id != 0).then_some(change_id).into()
    }

    pub fn at_least(self, change_id: ChangeId) -> Self {
        match self {
            State::Initial => State::from_change_id(change_id),
            State::Exact(current) => State::Exact(current.max(change_id)),
            state => state,
        }
    }

    pub fn assert_matches(self, if_in_state: &Option<State>) -> trc::Result<Self> {
        if if_in_state
            .as_ref()
            .is_none_or(|expected| *expected == self)
        {
            Ok(self)
        } else {
            Err(trc::JmapEvent::StateMismatch.into_err())
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        let mut it = value.as_bytes().iter();

        match it.next()? {
            b'n' => Some(State::Initial),
            b's' => {
                let mut reader = STALWART.decoder_from_iter(it);
                reader.next_leb128::<ChangeId>().map(State::from_change_id)
            }
            b'r' => {
                let mut it = STALWART.decoder_from_iter(it);

                if let (Some(from_id), Some(to_id), Some(items_sent)) = (
                    it.next_leb128::<ChangeId>(),
                    it.next_leb128::<ChangeId>(),
                    it.next_leb128::<usize>(),
                ) {
                    if items_sent > 0 {
                        Some(State::Intermediate(JMAPIntermediateState {
                            from_id,
                            to_id: from_id.saturating_add(to_id),
                            items_sent,
                        }))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn new_initial() -> Self {
        State::Initial
    }

    pub fn new_exact(id: ChangeId) -> Self {
        State::Exact(id)
    }

    pub fn new_intermediate(from_id: ChangeId, to_id: ChangeId, items_sent: usize) -> Self {
        State::Intermediate(JMAPIntermediateState {
            from_id,
            to_id,
            items_sent,
        })
    }
}

impl serde::Serialize for State {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

pub(crate) struct ExpectedState(pub Option<State>);

impl<'de> serde::Deserialize<'de> for ExpectedState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(ExpectedState(
            <Option<Cow<'de, str>>>::deserialize(deserializer)?.map(|value| {
                State::parse(&value).unwrap_or(State::Intermediate(JMAPIntermediateState {
                    from_id: 0,
                    to_id: 0,
                    items_sent: 0,
                }))
            }),
        ))
    }
}

impl<'de> serde::Deserialize<'de> for State {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        State::parse(&CowStr::deserialize(deserializer)?.0)
            .ok_or_else(|| serde::de::Error::custom("invalid JMAP State"))
    }
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut bytes = Cursor::new([0u8; MAX_SERIALIZED_LEN]);

        let prefix = match self {
            State::Initial => 'n',
            State::Exact(id) => {
                bytes.write_all(&id.to_leb128()).map_err(|_| fmt::Error)?;
                's'
            }
            State::Intermediate(intermediate) => {
                bytes
                    .write_all(&intermediate.from_id.to_leb128())
                    .map_err(|_| fmt::Error)?;
                bytes
                    .write_all(&(intermediate.to_id - intermediate.from_id).to_leb128())
                    .map_err(|_| fmt::Error)?;
                bytes
                    .write_all(&intermediate.items_sent.to_leb128())
                    .map_err(|_| fmt::Error)?;
                'r'
            }
        };

        f.write_char(prefix)?;
        let len = bytes.position() as usize;
        write!(
            f,
            "{}",
            STALWART.display(bytes.get_ref().get(..len).unwrap_or_default())
        )
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap-proto/src/types/state/tests.rs"]
mod tests;
