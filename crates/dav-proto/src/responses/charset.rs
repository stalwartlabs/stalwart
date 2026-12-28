/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use avx2::Skipper;
use kernel::Found;

pub(super) const BLOCK_LEN: usize = 16;
pub(super) const NONCHARACTER_LEAD: u8 = 0xEF;
pub(super) const NONCHARACTER_SECOND: u8 = 0xBF;

const WIDE_BLOCKS: usize = 4;
const WIDE_LEN: usize = WIDE_BLOCKS * BLOCK_LEN;
const MIN_SKIP_GROUPS: usize = 4;

pub(super) type Block = [u8; BLOCK_LEN];
type Group = [Block; WIDE_BLOCKS];

#[derive(Clone, Copy)]
pub(super) enum CharSet {
    Text,
    Cdata,
}

#[derive(Clone, Copy)]
pub(super) struct Marks(pub u128);

#[derive(Clone, Copy)]
struct GroupFound([Found; WIDE_BLOCKS]);

trait PadToBlock {
    fn pad_to_block(&self) -> Option<Block>;
}

impl CharSet {
    pub const fn contains(self, byte: u8) -> bool {
        let is_markup = match self {
            CharSet::Text => {
                (byte == b'<') | (byte == b'>') | (byte == b'&') | (byte == b'"') | (byte == b'\'')
            }
            CharSet::Cdata => byte == b']',
        };
        is_markup | Self::is_forbidden_control(byte) | (byte == NONCHARACTER_LEAD)
    }

    pub const fn is_forbidden_control(byte: u8) -> bool {
        (byte < b' ') & (byte != b'\t') & (byte != b'\n') & (byte != b'\r')
    }

    const fn may_precede(self, byte: u8, next: u8) -> bool {
        match (self, byte) {
            (CharSet::Cdata, b']') => next == b']',
            (CharSet::Cdata, NONCHARACTER_LEAD) => next == NONCHARACTER_SECOND,
            _ => true,
        }
    }

    #[inline]
    pub fn for_each_mark(self, bytes: &[u8], mut visit: impl FnMut(usize)) {
        let Some(last) = bytes.last_chunk() else {
            if let Some(block) = bytes.pad_to_block() {
                self.marks(&block).first(bytes.len()).visit(0, &mut visit);
            } else {
                for (pos, byte) in bytes.iter().enumerate() {
                    if self.contains(*byte) {
                        visit(pos);
                    }
                }
            }
            return;
        };
        let (blocks, tail) = bytes.as_chunks();
        let (wide, rest) = blocks.as_chunks::<WIDE_BLOCKS>();
        let skipper = self.skipper(wide.len());
        let mut next_group = 0;
        let mut is_filtered = false;
        loop {
            if let Some(skipper) = &skipper {
                next_group = skipper.next_marked(bytes, next_group);
            }
            let Some(group) = wide.get(next_group) else {
                break;
            };
            let offset = next_group * WIDE_LEN;
            next_group += 1;
            let mut found = GroupFound::classify(group, self);
            if !is_filtered && found.is_empty() {
                continue;
            }
            if let CharSet::Cdata = self {
                is_filtered = true;
                if let Some(next) = bytes.get(offset + 1..).and_then(<[u8]>::first_chunk) {
                    found = found.without_lone(group, next);
                }
            }
            if !found.is_empty() {
                for (index, found) in found.0.into_iter().enumerate() {
                    found.marks().visit(offset + index * BLOCK_LEN, &mut visit);
                }
            }
        }
        let offset = wide.len() * WIDE_LEN;
        for (index, block) in rest.iter().enumerate() {
            self.marks(block)
                .visit(offset + index * BLOCK_LEN, &mut visit);
        }
        if !tail.is_empty() {
            self.marks(last)
                .last(tail.len())
                .visit(bytes.len() - BLOCK_LEN, &mut visit);
        }
    }

    #[inline]
    fn skipper(self, groups: usize) -> Option<Skipper> {
        if matches!(self, CharSet::Cdata) && groups >= MIN_SKIP_GROUPS {
            Skipper::detect()
        } else {
            None
        }
    }

    #[inline]
    pub fn marks(self, block: &Block) -> Marks {
        Found::classify(block, self).marks()
    }
}

impl Marks {
    #[inline]
    fn first(self, len: usize) -> Self {
        let unused = (BLOCK_LEN - len) * 8;
        Marks(self.0 << unused >> unused)
    }

    #[inline]
    fn last(self, len: usize) -> Self {
        let done = (BLOCK_LEN - len) * 8;
        Marks(self.0 >> done << done)
    }

    #[inline]
    fn visit(self, offset: usize, visit: &mut impl FnMut(usize)) {
        let mut marks = self.0;
        while marks != 0 {
            visit(offset + marks.trailing_zeros() as usize / 8);
            marks &= marks - 1;
        }
    }
}

impl GroupFound {
    #[inline]
    fn classify(group: &Group, set: CharSet) -> Self {
        GroupFound(group.each_ref().map(|block| Found::classify(block, set)))
    }

    #[inline]
    fn is_empty(self) -> bool {
        let [a, b, c, d] = self.0;
        a.or(b).or(c.or(d)).is_empty()
    }

    #[inline]
    fn without_lone(mut self, group: &Group, next: &[u8; WIDE_LEN]) -> Self {
        let (next, _) = next.as_chunks();
        for (found, (block, next)) in self.0.iter_mut().zip(group.iter().zip(next)) {
            *found = found.without_lone(block, next);
        }
        self
    }
}

impl PadToBlock for [u8] {
    #[inline]
    fn pad_to_block(&self) -> Option<Block> {
        let gap = |len: usize| (self.len() - len) * 8;
        let block = if let (Some(first), Some(last)) = (self.first_chunk(), self.last_chunk()) {
            u128::from(u64::from_le_bytes(*first))
                | (u128::from(u64::from_le_bytes(*last)) << gap(8))
        } else if let (Some(first), Some(last)) = (self.first_chunk(), self.last_chunk()) {
            u128::from(u32::from_le_bytes(*first))
                | (u128::from(u32::from_le_bytes(*last)) << gap(4))
        } else {
            return None;
        };
        Some(block.to_le_bytes())
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
mod tables {
    use super::{BLOCK_LEN, Block, CharSet};

    pub struct Tables {
        pub low: Block,
        pub high: Block,
        pub next: Block,
    }

    static TEXT: Tables = Tables::new(CharSet::Text);
    static CDATA: Tables = Tables::new(CharSet::Cdata);

    impl CharSet {
        #[inline]
        pub fn tables(self) -> &'static Tables {
            match self {
                CharSet::Text => &TEXT,
                CharSet::Cdata => &CDATA,
            }
        }
    }

    impl Tables {
        const fn new(set: CharSet) -> Self {
            let mut low = [0; BLOCK_LEN];
            let mut high = [0; BLOCK_LEN];
            let mut next = [0; BLOCK_LEN];
            let mut row_bit = 1u8;
            let mut row = 0;
            while row < BLOCK_LEN {
                let mut column = 0;
                while column < BLOCK_LEN {
                    let byte = (row * BLOCK_LEN + column) as u8;
                    if set.contains(byte) {
                        low[column] |= row_bit;
                        high[row] = row_bit;
                        let mut following = 0;
                        while following <= u8::MAX as usize {
                            if set.may_precede(byte, following as u8) {
                                next[following % BLOCK_LEN] |= row_bit;
                            }
                            following += 1;
                        }
                    }
                    column += 1;
                }
                if high[row] != 0 {
                    row_bit <<= 1;
                }
                row += 1;
            }
            assert!(row_bit != 0);
            Tables { low, high, next }
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod kernel {
    use super::{Block, CharSet, Marks};
    use std::arch::aarch64::{
        uint8x16_t, vandq_u8, vdupq_n_u8, vgetq_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
        vqtbl1q_u8, vreinterpretq_u64_u8, vshrq_n_u8,
    };

    #[derive(Clone, Copy)]
    pub struct Found(uint8x16_t);

    impl Found {
        #[inline]
        pub fn classify(block: &Block, set: CharSet) -> Self {
            let tables = set.tables();
            unsafe {
                let block = vld1q_u8(block.as_ptr());
                let low = vqtbl1q_u8(
                    vld1q_u8(tables.low.as_ptr()),
                    vandq_u8(block, vdupq_n_u8(0x0F)),
                );
                let high = vqtbl1q_u8(vld1q_u8(tables.high.as_ptr()), vshrq_n_u8::<4>(block));
                Found(vandq_u8(low, high))
            }
        }

        #[inline]
        pub fn without_lone(self, _: &Block, next: &Block) -> Self {
            let tables = CharSet::Cdata.tables();
            unsafe {
                let next = vandq_u8(vld1q_u8(next.as_ptr()), vdupq_n_u8(0x0F));
                Found(vandq_u8(
                    self.0,
                    vqtbl1q_u8(vld1q_u8(tables.next.as_ptr()), next),
                ))
            }
        }

        #[inline]
        pub fn or(self, other: Self) -> Self {
            Found(unsafe { vorrq_u8(self.0, other.0) })
        }

        #[inline]
        pub fn is_empty(self) -> bool {
            unsafe { vmaxvq_u8(self.0) == 0 }
        }

        #[inline]
        pub fn marks(self) -> Marks {
            unsafe {
                let found = vreinterpretq_u64_u8(self.0);
                Marks(
                    (u128::from(vgetq_lane_u64::<1>(found)) << 64)
                        | u128::from(vgetq_lane_u64::<0>(found)),
                )
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod kernel {
    use super::Marks;
    use std::arch::x86_64::{
        __m128i, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cvtsi128_si64, _mm_movemask_epi8,
        _mm_or_si128, _mm_set1_epi8, _mm_setzero_si128, _mm_unpackhi_epi64,
    };

    #[derive(Clone, Copy)]
    pub struct Found(pub(super) __m128i);

    impl Found {
        #[inline]
        pub fn or(self, other: Self) -> Self {
            Found(unsafe { _mm_or_si128(self.0, other.0) })
        }

        #[inline]
        pub fn is_empty(self) -> bool {
            unsafe { _mm_movemask_epi8(_mm_cmpeq_epi8(self.0, _mm_setzero_si128())) == 0xFFFF }
        }

        #[inline]
        pub fn marks(self) -> Marks {
            unsafe {
                let is_clean = _mm_cmpeq_epi8(self.0, _mm_setzero_si128());
                let found = _mm_andnot_si128(is_clean, _mm_set1_epi8(1));
                let low = _mm_cvtsi128_si64(found).cast_unsigned();
                let high = _mm_cvtsi128_si64(_mm_unpackhi_epi64(found, found)).cast_unsigned();
                Marks((u128::from(high) << 64) | u128::from(low))
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
mod ssse3 {
    use super::{Block, CharSet, Found};
    use std::arch::x86_64::{
        _mm_and_si128, _mm_loadu_si128, _mm_set1_epi8, _mm_shuffle_epi8, _mm_srli_epi16,
    };

    impl Found {
        #[inline]
        pub fn classify(block: &Block, set: CharSet) -> Self {
            let tables = set.tables();
            unsafe {
                let nibble = _mm_set1_epi8(0x0F);
                let block = _mm_loadu_si128(block.as_ptr().cast());
                let low = _mm_shuffle_epi8(
                    _mm_loadu_si128(tables.low.as_ptr().cast()),
                    _mm_and_si128(block, nibble),
                );
                let high = _mm_shuffle_epi8(
                    _mm_loadu_si128(tables.high.as_ptr().cast()),
                    _mm_and_si128(_mm_srli_epi16::<4>(block), nibble),
                );
                Found(_mm_and_si128(low, high))
            }
        }

        #[inline]
        pub fn without_lone(self, _: &Block, next: &Block) -> Self {
            let tables = CharSet::Cdata.tables();
            unsafe {
                let next =
                    _mm_and_si128(_mm_loadu_si128(next.as_ptr().cast()), _mm_set1_epi8(0x0F));
                let next = _mm_shuffle_epi8(_mm_loadu_si128(tables.next.as_ptr().cast()), next);
                Found(_mm_and_si128(self.0, next))
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", not(target_feature = "ssse3")))]
mod sse2 {
    use super::{Block, CharSet, Found, NONCHARACTER_LEAD, NONCHARACTER_SECOND};
    use std::arch::x86_64::{
        __m128i, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_min_epu8, _mm_or_si128,
        _mm_set1_epi8,
    };

    trait Lanes {
        fn equal(self, byte: u8) -> Self;
    }

    impl Lanes for __m128i {
        #[inline]
        fn equal(self, byte: u8) -> Self {
            unsafe { _mm_cmpeq_epi8(self, _mm_set1_epi8(byte.cast_signed())) }
        }
    }

    impl Found {
        #[inline]
        pub fn classify(block: &Block, set: CharSet) -> Self {
            unsafe {
                let block = _mm_loadu_si128(block.as_ptr().cast());
                let markup = match set {
                    CharSet::Text => _mm_or_si128(
                        block.equal(b'"'),
                        _mm_or_si128(
                            _mm_or_si128(block, _mm_set1_epi8(1)).equal(b'\''),
                            _mm_or_si128(block, _mm_set1_epi8(2)).equal(b'>'),
                        ),
                    ),
                    CharSet::Cdata => block.equal(b']'),
                };
                let control = _mm_cmpeq_epi8(_mm_min_epu8(block, _mm_set1_epi8(0x1F)), block);
                let space = _mm_or_si128(
                    block.equal(b'\r'),
                    _mm_or_si128(block.equal(b'\t'), block.equal(b'\n')),
                );
                Found(_mm_or_si128(
                    _mm_or_si128(markup, block.equal(NONCHARACTER_LEAD)),
                    _mm_andnot_si128(space, control),
                ))
            }
        }

        #[inline]
        pub fn without_lone(self, block: &Block, next: &Block) -> Self {
            unsafe {
                let block = _mm_loadu_si128(block.as_ptr().cast());
                let next = _mm_loadu_si128(next.as_ptr().cast());
                let lone = _mm_or_si128(
                    _mm_andnot_si128(next.equal(b']'), block.equal(b']')),
                    _mm_andnot_si128(
                        next.equal(NONCHARACTER_SECOND),
                        block.equal(NONCHARACTER_LEAD),
                    ),
                );
                Found(_mm_andnot_si128(lone, self.0))
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod avx2 {
    use super::{CharSet, WIDE_LEN};
    use std::arch::x86_64::{
        __m256i, _mm_loadu_si128, _mm256_and_si256, _mm256_broadcastsi128_si256,
        _mm256_loadu_si256, _mm256_or_si256, _mm256_set1_epi8, _mm256_shuffle_epi8,
        _mm256_srli_epi16, _mm256_testz_si256,
    };

    #[derive(Clone, Copy)]
    pub struct Skipper(());

    impl Skipper {
        #[inline]
        pub fn detect() -> Option<Self> {
            std::arch::is_x86_feature_detected!("avx2").then_some(Skipper(()))
        }

        #[inline]
        pub fn next_marked(self, bytes: &[u8], from: usize) -> usize {
            unsafe { self.next_marked_group(bytes, from) }
        }

        #[target_feature(enable = "avx2")]
        fn next_marked_group(self, bytes: &[u8], from: usize) -> usize {
            let tables = CharSet::Cdata.tables();
            let [low, high, following] = [&tables.low, &tables.high, &tables.next].map(|table| {
                _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(table.as_ptr().cast()) })
            });
            let nibble = _mm256_set1_epi8(0x0F);
            let classify = |lane: __m256i, next: __m256i| {
                let low = _mm256_shuffle_epi8(low, _mm256_and_si256(lane, nibble));
                let high = _mm256_shuffle_epi8(
                    high,
                    _mm256_and_si256(_mm256_srli_epi16::<4>(lane), nibble),
                );
                let next = _mm256_shuffle_epi8(following, _mm256_and_si256(next, nibble));
                _mm256_and_si256(_mm256_and_si256(low, high), next)
            };

            let (groups, _) = bytes.as_chunks::<WIDE_LEN>();
            for (index, group) in groups.iter().enumerate().skip(from) {
                let next = bytes
                    .get(index * WIDE_LEN + 1..)
                    .and_then(<[u8]>::first_chunk);
                let Some(next) = next else {
                    return index;
                };
                let [first, second] = self.load(group);
                let [first_next, second_next] = self.load(next);
                let found =
                    _mm256_or_si256(classify(first, first_next), classify(second, second_next));
                if _mm256_testz_si256(found, found) == 0 {
                    return index;
                }
            }
            groups.len()
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        fn load(self, group: &[u8; WIDE_LEN]) -> [__m256i; 2] {
            let group = group.as_ptr();
            unsafe {
                [
                    _mm256_loadu_si256(group.cast()),
                    _mm256_loadu_si256(group.add(WIDE_LEN / 2).cast()),
                ]
            }
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
mod avx2 {
    #[derive(Clone, Copy)]
    pub enum Skipper {}

    impl Skipper {
        #[inline]
        pub fn detect() -> Option<Self> {
            None
        }

        #[inline]
        pub fn next_marked(self, _: &[u8], _: usize) -> usize {
            match self {}
        }
    }
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
mod kernel {
    use super::{Block, CharSet, Marks};

    #[derive(Clone, Copy)]
    pub struct Found(Block);

    impl Found {
        #[inline]
        pub fn classify(block: &Block, set: CharSet) -> Self {
            Found(block.map(|byte| u8::from(set.contains(byte))))
        }

        #[inline]
        pub fn without_lone(mut self, block: &Block, next: &Block) -> Self {
            for (found, (byte, next)) in self.0.iter_mut().zip(block.iter().zip(next)) {
                *found &= u8::from(CharSet::Cdata.may_precede(*byte, *next));
            }
            self
        }

        #[inline]
        pub fn or(mut self, other: Self) -> Self {
            for (a, b) in self.0.iter_mut().zip(other.0) {
                *a |= b;
            }
            self
        }

        #[inline]
        pub fn is_empty(self) -> bool {
            self.marks().0 == 0
        }

        #[inline]
        pub fn marks(self) -> Marks {
            Marks(u128::from_le_bytes(self.0))
        }
    }
}
