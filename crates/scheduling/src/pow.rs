/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use sha2::{Digest, Sha256};

pub const CHALLENGE_TTL: u64 = 300;

pub fn leading_zero_bits(hash: &[u8]) -> u32 {
    let mut bits = 0;
    for byte in hash {
        if *byte == 0 {
            bits += 8;
        } else {
            return bits + byte.leading_zeros();
        }
    }
    bits
}

pub fn is_solution(challenge: &str, nonce: u64, difficulty: u8) -> bool {
    let mut digits = [0u8; 20];
    let mut pos = digits.len();
    let mut value = nonce;
    loop {
        pos -= 1;
        digits[pos] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(challenge.as_bytes());
    hasher.update(b":");
    hasher.update(digits.get(pos..).unwrap_or_default());
    leading_zero_bits(&hasher.finalize()) >= u32::from(difficulty)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/scheduling/src/pow/tests.rs"]
mod tests;
