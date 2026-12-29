/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub(super) const MAX_SYMBOLS: usize = 128;

const ASCII_SYMBOLS: usize = 28;
const DELETE_SYMBOL: u8 = 27;
const BLOCK_CHARS: usize = 64;
const BLOCKS: usize = 0x10000 / BLOCK_CHARS;

pub(super) struct SymbolText {
    pub codes: Vec<u8>,
    pub symbols: Vec<char>,
}

pub(super) enum Unsupported {
    ContextualLowercase,
    TooManySymbols,
}

struct WideSymbols {
    blocks: [u8; BLOCKS],
    codes: Vec<[u8; BLOCK_CHARS]>,
    astral: Vec<(char, u8)>,
    symbols: Vec<char>,
}

#[inline(always)]
fn ascii_symbol(byte: u8) -> u8 {
    let letter = (byte | 0x20).wrapping_sub(b'a' - 1);
    if letter <= 26 {
        letter
    } else if byte == 0x7f {
        DELETE_SYMBOL
    } else {
        0
    }
}

fn ascii_symbols() -> impl Iterator<Item = char> {
    [' '].into_iter().chain('a'..='z').chain(['\u{7f}'])
}

impl SymbolText {
    pub fn new(text: &str) -> Result<Self, Unsupported> {
        if text.is_ascii() {
            Ok(SymbolText {
                codes: text.bytes().map(ascii_symbol).collect(),
                symbols: ascii_symbols().collect(),
            })
        } else {
            Self::new_wide(text)
        }
    }

    fn new_wide(text: &str) -> Result<Self, Unsupported> {
        let mut wide = WideSymbols::new();
        let mut codes = Vec::with_capacity(text.len());
        for ch in text.chars() {
            if ch.is_ascii() {
                codes.push(ascii_symbol(ch as u8));
            } else {
                match wide.code(ch) {
                    0 => wide.insert(ch, &mut codes)?,
                    code => codes.push(code),
                }
            }
        }

        let mut is_used = [false; u8::MAX as usize + 1];
        for &code in &codes {
            is_used[usize::from(code)] = true;
        }
        is_used[0] = true;

        let mut used = wide
            .symbols
            .into_iter()
            .zip(0u8..)
            .filter(|(_, code)| is_used[usize::from(*code)])
            .collect::<Vec<_>>();
        if used.len() > MAX_SYMBOLS {
            return Err(Unsupported::TooManySymbols);
        }
        used.sort_unstable();

        let mut order = [0u8; u8::MAX as usize + 1];
        for (&(_, code), position) in used.iter().zip(0u8..) {
            order[usize::from(code)] = position;
        }
        for code in &mut codes {
            *code = order[usize::from(*code)];
        }
        Ok(SymbolText {
            codes,
            symbols: used.into_iter().map(|(ch, _)| ch).collect(),
        })
    }
}

impl WideSymbols {
    fn new() -> Self {
        let mut symbols = Vec::with_capacity(MAX_SYMBOLS);
        symbols.extend(ascii_symbols());
        WideSymbols {
            blocks: [0; BLOCKS],
            codes: vec![[0; BLOCK_CHARS]],
            astral: Vec::new(),
            symbols,
        }
    }

    #[inline(always)]
    fn code(&self, ch: char) -> u8 {
        let code = ch as usize;
        match self.blocks.get(code / BLOCK_CHARS) {
            Some(&block) => self.codes[usize::from(block)][code % BLOCK_CHARS],
            None => self
                .astral
                .iter()
                .find(|(known, _)| *known == ch)
                .map_or(0, |(_, symbol)| *symbol),
        }
    }

    #[cold]
    #[inline(never)]
    fn insert(&mut self, ch: char, codes: &mut Vec<u8>) -> Result<(), Unsupported> {
        if ch == 'Σ' {
            return Err(Unsupported::ContextualLowercase);
        }
        let mut lowercase = ch.to_lowercase();
        let is_single = lowercase.len() == 1;
        for lower in &mut lowercase {
            let symbol = if lower.is_ascii() {
                ascii_symbol(lower as u8)
            } else {
                match self.code(lower) {
                    0 => {
                        let symbol = self.symbols.len();
                        if symbol >= ASCII_SYMBOLS + MAX_SYMBOLS {
                            return Err(Unsupported::TooManySymbols);
                        }
                        self.symbols.push(lower);
                        self.assign(lower, symbol as u8)?;
                        symbol as u8
                    }
                    symbol => symbol,
                }
            };
            if is_single {
                self.assign(ch, symbol)?;
            }
            codes.push(symbol);
        }
        Ok(())
    }

    fn assign(&mut self, ch: char, symbol: u8) -> Result<(), Unsupported> {
        let code = ch as usize;
        match self.blocks.get_mut(code / BLOCK_CHARS) {
            Some(block) => {
                if *block == 0 {
                    *block =
                        u8::try_from(self.codes.len()).map_err(|_| Unsupported::TooManySymbols)?;
                    self.codes.push([0; BLOCK_CHARS]);
                }
                self.codes[usize::from(*block)][code % BLOCK_CHARS] = symbol;
            }
            None => self.astral.push((ch, symbol)),
        }
        Ok(())
    }
}
