/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use std::borrow::Cow;

pub(super) const HEADER: &str = "X-Auto-Response-Suppress";
const ALL: &str = "All";
const ALL_BITS: i32 = -1;

macro_rules! suppress_tokens {
    ($($token:tt => $bit:tt),+ $(,)?) => {
        const TOKENS: &[(i32, &str)] = &[$(($bit, $token)),+];

        fn token_bits(token: &str) -> Option<i32> {
            hashify::map_ignore_case!(token.as_bytes(), i32,
                $($token => $bit,)+
                "all" => ALL_BITS,
                "none" => 0,
            )
            .copied()
        }
    };
}

suppress_tokens! {
    "DR" => 0x01,
    "NDR" => 0x02,
    "RN" => 0x04,
    "NRN" => 0x08,
    "OOF" => 0x10,
    "AutoReply" => 0x20,
}

pub(super) fn to_header(value: i32) -> Option<Cow<'static, str>> {
    if value == ALL_BITS {
        return Some(Cow::Borrowed(ALL));
    }
    let mut tokens = TOKENS
        .iter()
        .filter(|(bit, _)| value & bit != 0)
        .map(|(_, token)| *token);
    let first = tokens.next()?;
    Some(tokens.fold(Cow::Borrowed(first), |joined, token| joined + ", " + token))
}

pub(super) fn from_header(value: &str) -> Option<i32> {
    value.split(',').try_fold(0, |bits, token| {
        token_bits(token.trim_ascii()).map(|bit| bits | bit)
    })
}
