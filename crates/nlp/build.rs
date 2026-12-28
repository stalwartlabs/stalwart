/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#[path = "build/tinysegmenter.rs"]
mod tinysegmenter;
#[path = "build/whatlang.rs"]
mod whatlang;

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::Write,
    fs, io,
    path::Path,
};
use tinysegmenter::{BC, BEGIN, BIAS, BP, BQ, BW, END, Scores, TC, TQ, TW, UC, UP, UQ, UW};
use whatlang::{GROUPS, Group, SCRIPTS};

const BMP_WORDS: u32 = 0x10000 / 64;
const SCRIPT_BLOCKS: u32 = 0x10000 / SCRIPT_BLOCK_CHARS;
const SCRIPT_BLOCK_CHARS: u32 = 16;
const PROFILE_TRIGRAMS: usize = 300;
const POSITION_BITS: u32 = 9;
const CHAR_BLOCK_CHARS: u32 = 16;
const CLASS_BITS: u32 = 3;
const CLASSES: &str = "OMHIKAN";
const DECISION_BITS: u32 = 2;
const DECISIONS: &str = "UOB";

fn write_table(out: &mut String, name: &str, property: fn(char) -> bool) {
    let _ = write!(out, "static {name}: [u64; {BMP_WORDS}] = [");
    for index in 0..BMP_WORDS {
        let word = (0..64).fold(0u64, |word, bit| {
            if char::from_u32(index * 64 + bit).is_some_and(property) {
                word | (1 << bit)
            } else {
                word
            }
        });
        let _ = write!(out, "{word:#x},");
    }
    out.push_str("];\n");
}

fn write_scripts(out: &mut String) {
    let script_of = |code: u32| {
        let mut scripts = SCRIPTS.iter().enumerate().filter(|(_, script)| {
            script
                .ranges
                .iter()
                .any(|&(first, last)| (first..=last).contains(&code))
        });
        match (scripts.next(), scripts.next()) {
            (None, _) => SCRIPTS.len(),
            (Some((index, _)), None) => index,
            (Some(_), Some(_)) => SCRIPTS.len() + 1,
        }
    };
    let mut patterns: Vec<[usize; SCRIPT_BLOCK_CHARS as usize]> = Vec::new();
    let mut blocks = Vec::with_capacity(SCRIPT_BLOCKS as usize);
    for block in 0..SCRIPT_BLOCKS {
        let pattern =
            std::array::from_fn(|index| script_of(block * SCRIPT_BLOCK_CHARS + index as u32));
        let index = patterns
            .iter()
            .position(|known| *known == pattern)
            .unwrap_or_else(|| {
                patterns.push(pattern);
                patterns.len() - 1
            });
        blocks.push(index);
    }
    let _ = write!(
        out,
        "static SCRIPT_BLOCKS: [u8; {}] = {blocks:?};\n\
         static SCRIPT_PATTERNS: [[u8; {SCRIPT_BLOCK_CHARS}]; {}] = {patterns:?};\n\
         pub(super) const SCRIPTS: [Script; {}] = [",
        blocks.len(),
        patterns.len(),
        SCRIPTS.len()
    );
    for script in SCRIPTS {
        let _ = write!(out, "Script::{},", script.script);
    }
    out.push_str("];\n");
}

fn write_group(out: &mut String, group: &Group) {
    let mut alphabets: BTreeMap<char, u64> = BTreeMap::new();
    let mut symbols = BTreeSet::from([' ']);
    let mut postings: BTreeMap<[char; 3], Vec<usize>> = BTreeMap::new();
    for (language, profile) in group.profiles.iter().enumerate() {
        for ch in profile.alphabet.chars() {
            *alphabets.entry(ch).or_default() |= 1 << language;
        }
        let chars = profile.trigrams.chars().collect::<Vec<_>>();
        let (trigrams, []) = chars.as_chunks::<3>() else {
            panic!("incomplete trigram in the profile of {}", profile.lang);
        };
        assert_eq!(trigrams.len(), PROFILE_TRIGRAMS, "{}", profile.lang);
        for (position, trigram) in trigrams.iter().enumerate() {
            symbols.extend(trigram);
            postings
                .entry(*trigram)
                .or_default()
                .push(language << POSITION_BITS | position);
        }
    }
    let symbols = symbols.into_iter().collect::<Vec<_>>();
    let symbol_of = |ch: char| symbols.binary_search(&ch).ok();

    let mut pairs = vec![0usize; symbols.len() * symbols.len()];
    let mut rows: Vec<(u128, usize)> = vec![(0, 0)];
    let mut starts = Vec::with_capacity(postings.len() + 1);
    let mut entries: Vec<usize> = Vec::new();
    for (trigram, languages) in &postings {
        let [first, second, third] = trigram.map(|ch| symbol_of(ch).unwrap_or_default());
        let row = &mut pairs[first * symbols.len() + second];
        if *row == 0 {
            *row = rows.len();
            rows.push((0, starts.len()));
        }
        rows[*row].0 |= 1 << third;
        starts.push(entries.len());
        entries.extend(languages);
    }
    starts.push(entries.len());

    let _ = write!(
        out,
        "pub(super) static {}: LanguageGroup = LanguageGroup {{ languages: &[",
        group.name
    );
    for profile in group.profiles {
        let _ = write!(out, "Lang::{},", profile.lang);
    }
    let _ = write!(
        out,
        "], has_alphabets: {}, characters: &[",
        !alphabets.is_empty()
    );
    for &ch in &symbols {
        alphabets.entry(ch).or_default();
    }
    for (ch, languages) in alphabets {
        let _ = write!(
            out,
            "Character {{ ch: {ch:?}, symbol: {}, languages: {languages:#x} }},",
            symbol_of(ch).map_or("FOREIGN".to_string(), |symbol| symbol.to_string())
        );
    }
    let _ = write!(
        out,
        "], symbols: {}, pairs: &{pairs:?}, rows: &[",
        symbols.len()
    );
    for (thirds, start) in rows {
        let _ = write!(
            out,
            "TrigramRow {{ thirds: [{:#x}, {:#x}], start: {start} }},",
            thirds as u64,
            (thirds >> 64) as u64
        );
    }
    let _ = writeln!(out, "], starts: &{starts:?}, entries: &{entries:?} }};");
}

fn write_languages() -> String {
    let mut out = String::with_capacity(512 * 1024);
    let max_languages = GROUPS.iter().map(|group| group.profiles.len()).max();
    let _ = writeln!(
        out,
        "pub(super) const MAX_LANGUAGES: usize = {};\n\
         pub(super) const POSITION_BITS: u32 = {POSITION_BITS};",
        max_languages.unwrap_or_default()
    );
    write_scripts(&mut out);
    for group in GROUPS {
        write_group(&mut out, group);
    }
    out
}

fn char_class(ch: char) -> char {
    match ch {
        '一' | '二' | '三' | '四' | '五' | '六' | '七' | '八' | '九' | '十' | '百' | '千'
        | '万' | '億' | '兆' => 'M',
        '\u{4e00}'..='\u{9fa0}' | '々' | '〆' | 'ヵ' | 'ヶ' => 'H',
        'ぁ'..='ん' => 'I',
        'ァ'..='ヴ' | 'ー' | 'ｱ'..='ﾝ' | 'ﾞ' | 'ｰ' => 'K',
        'a'..='z' | 'A'..='Z' | 'ａ'..='ｚ' | 'Ａ'..='Ｚ' => 'A',
        '0'..=':' | '０'..='９' => 'N',
        _ => 'O',
    }
}

fn score(scores: Scores, key: &[char]) -> i32 {
    scores
        .iter()
        .find(|(known, _)| known.chars().eq(key.iter().copied()))
        .map_or(0, |(_, score)| *score)
}

fn codes<const N: usize>(index: usize, bits: u32, names: &str) -> Option<[char; N]> {
    let mut codes = [' '; N];
    for (position, code) in codes.iter_mut().rev().enumerate() {
        let shift = position as u32 * bits;
        *code = names.chars().nth((index >> shift) & ((1 << bits) - 1))?;
    }
    Some(codes)
}

fn before_scores(classes: usize) -> [i32; 8] {
    let mut scores = [0; 8];
    let Some([a, b, c, d]) = codes(classes, CLASS_BITS, CLASSES) else {
        return scores;
    };
    let before = score(UC[0], &[a])
        + score(UC[1], &[b])
        + score(UC[2], &[c])
        + score(UC[3], &[d])
        + score(BC[0], &[b, c])
        + score(BC[1], &[c, d])
        + score(TC[0], &[a, b, c])
        + score(TC[1], &[b, c, d]);
    for (code, p) in DECISIONS.chars().enumerate() {
        scores[code] = before
            + score(UQ[1], &[p, b])
            + score(BQ[0], &[p, b, c])
            + score(BQ[1], &[p, c, d])
            + score(TQ[0], &[p, a, b, c])
            + score(TQ[1], &[p, b, c, d]);
        scores[1 << DECISION_BITS | code] = score(UQ[2], &[p, c])
            + score(BQ[2], &[p, b, c])
            + score(BQ[3], &[p, c, d])
            + score(TQ[2], &[p, a, b, c])
            + score(TQ[3], &[p, b, c, d]);
    }
    scores
}

fn after_score(classes: usize) -> i32 {
    codes(classes, CLASS_BITS, CLASSES).map_or(0, |[a, b, c, d]| {
        score(UC[4], &[c])
            + score(UC[5], &[d])
            + score(BC[2], &[b, c])
            + score(TC[2], &[a, b, c])
            + score(TC[3], &[b, c, d])
    })
}

fn decision_scores(decisions: usize) -> [i32; 1 << CLASS_BITS] {
    let mut scores = [0; 1 << CLASS_BITS];
    if let Some([a, b, c]) = codes(decisions, DECISION_BITS, DECISIONS) {
        for (score_of_class, class) in scores.iter_mut().zip(CLASSES.chars()) {
            *score_of_class = BIAS
                + score(UP[0], &[a])
                + score(UP[1], &[b])
                + score(UP[2], &[c])
                + score(BP[0], &[a, b])
                + score(BP[1], &[b, c])
                + score(UQ[0], &[a, class]);
        }
    }
    scores
}

fn word_keys<const N: usize>(tables: &[Scores]) -> BTreeSet<[char; N]> {
    tables
        .iter()
        .flat_map(|scores| scores.iter())
        .map(|(key, _)| {
            let mut chars = key.chars();
            let key = std::array::from_fn(|_| chars.next().unwrap_or_default());
            assert!(chars.next().is_none() && !key.contains(&'\0'));
            key
        })
        .collect()
}

fn write_segmenter() -> String {
    let mut out = String::with_capacity(512 * 1024);
    let triples = word_keys::<3>(&TW);
    let mut pairs = word_keys::<2>(&BW);
    pairs.extend(triples.iter().map(|&[first, second, _]| [first, second]));
    let firsts = pairs.iter().map(|pair| pair[0]).collect::<BTreeSet<_>>();
    let seconds = pairs.iter().map(|pair| pair[1]).collect::<BTreeSet<_>>();
    assert!(seconds.len() < u128::BITS as usize);
    let mut symbols = word_keys::<1>(&UW);
    symbols.extend(pairs.iter().flatten().map(|&ch| [ch]));
    symbols.extend(triples.iter().flatten().map(|&ch| [ch]));
    let symbols = symbols.into_iter().flatten().collect::<Vec<_>>();
    let symbol_of = |ch: char| symbols.binary_search(&ch).map_or(0, |index| index + 1);
    let code_in = |set: &BTreeSet<char>, ch: char| {
        set.iter()
            .position(|known| *known == ch)
            .map_or(0, |index| index + 1)
    };
    let char_code =
        |ch: char| symbol_of(ch) << CLASS_BITS | CLASSES.find(char_class(ch)).unwrap_or_default();

    let mut patterns: Vec<[usize; CHAR_BLOCK_CHARS as usize]> = Vec::new();
    let mut blocks = Vec::new();
    for block in 0..0x10000 / CHAR_BLOCK_CHARS {
        let pattern = std::array::from_fn(|index| {
            char::from_u32(block * CHAR_BLOCK_CHARS + index as u32).map_or(0, char_code)
        });
        let index = patterns
            .iter()
            .position(|known| *known == pattern)
            .unwrap_or_else(|| {
                patterns.push(pattern);
                patterns.len() - 1
            });
        blocks.push(index);
    }
    for &ch in symbols.iter().filter(|&&ch| ch > '\u{ffff}') {
        assert!(ch == BEGIN || END.contains(&ch));
    }
    let _ = write!(
        out,
        "const BEGIN: (char, u16) = ({BEGIN:?}, {});\n\
         const END: [(char, u16); 2] = {:?};\n\
         static CHAR_BLOCKS: [u8; {}] = {blocks:?};\n\
         static CHAR_PATTERNS: [[u16; {CHAR_BLOCK_CHARS}]; {}] = {patterns:?};\n\
         static SYMBOLS: [Symbol; {}] = [Symbol {{ scores: [0; 6], first: 0, second: 0 }},",
        char_code(BEGIN),
        END.map(|ch| (ch, char_code(ch))),
        blocks.len(),
        patterns.len(),
        symbols.len() + 1,
    );
    for &ch in &symbols {
        let mut scores = UW.map(|scores| score(scores, &[ch]));
        scores.reverse();
        let _ = write!(
            out,
            "Symbol {{ scores: {scores:?}, first: {}, second: {} }},",
            code_in(&firsts, ch),
            code_in(&seconds, ch)
        );
    }

    let _ = write!(
        out,
        "];\nstatic PAIR_ROWS: [PairRow; {}] = [PairRow {{ seconds: 0, start: 0 }},",
        firsts.len() + 1
    );
    let mut start = 1;
    for &first in &firsts {
        let row = pairs
            .iter()
            .filter(|pair| pair[0] == first)
            .map(|pair| 1u128 << code_in(&seconds, pair[1]))
            .collect::<Vec<_>>();
        let _ = write!(
            out,
            "PairRow {{ seconds: {:#x}, start: {start} }},",
            row.iter().sum::<u128>()
        );
        start += row.len();
    }

    let _ = write!(
        out,
        "];\nstatic PAIRS: [Pair; {}] = [Pair {{ scores: [0; 3], triples: [0; 2] }},",
        pairs.len() + 1
    );
    let mut start = 0;
    for pair in &pairs {
        let mut scores = BW.map(|scores| score(scores, pair));
        scores.reverse();
        let end = start + triples.iter().filter(|key| key.starts_with(pair)).count();
        let _ = write!(
            out,
            "Pair {{ scores: {scores:?}, triples: [{start}, {end}] }},"
        );
        start = end;
    }

    let _ = write!(out, "];\nstatic TRIPLES: [Triple; {}] = [", triples.len());
    for triple in &triples {
        let mut scores = TW.map(|scores| score(scores, triple));
        scores.reverse();
        let _ = write!(
            out,
            "Triple {{ scores: {scores:?}, third: {} }},",
            symbol_of(triple[2])
        );
    }

    let windows = 1 << (4 * CLASS_BITS);
    let states = 1 << (3 * DECISION_BITS);
    let _ = write!(
        out,
        "];\nstatic BEFORE_SCORES: [[i16; 8]; {windows}] = {:?};\n\
         static AFTER_SCORES: [i16; {windows}] = {:?};\n\
         static DECISION_SCORES: [[i16; {}]; {states}] = {:?};\n",
        (0..windows).map(before_scores).collect::<Vec<_>>(),
        (0..windows).map(after_score).collect::<Vec<_>>(),
        1 << CLASS_BITS,
        (0..states).map(decision_scores).collect::<Vec<_>>(),
    );
    out
}

fn main() -> io::Result<()> {
    let mut tables = String::with_capacity(96 * 1024);
    write_table(&mut tables, "ALPHABETIC_BMP", char::is_alphabetic);
    write_table(&mut tables, "ALPHANUMERIC_BMP", char::is_alphanumeric);
    write_table(&mut tables, "UPPERCASE_BMP", char::is_uppercase);

    let out_dir = env::var_os("OUT_DIR").ok_or_else(|| io::Error::other("OUT_DIR is not set"))?;
    let out_dir = Path::new(&out_dir);
    fs::write(out_dir.join("unicode_bmp.rs"), tables)?;
    fs::write(out_dir.join("languages.rs"), write_languages())?;
    fs::write(out_dir.join("segmenter.rs"), write_segmenter())?;

    println!("cargo::rustc-check-cfg=cfg(swar_alnum)");
    if matches!(
        env::var("CARGO_CFG_TARGET_ARCH").as_deref(),
        Ok("x86_64" | "aarch64")
    ) {
        println!("cargo::rustc-cfg=swar_alnum");
    }
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=build/tinysegmenter.rs");
    println!("cargo::rerun-if-changed=build/whatlang.rs");
    Ok(())
}
