/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

macro_rules! languages {
    ($($name:ident => $code:literal),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Lang {
            $($name),*
        }

        impl Lang {
            pub fn code(self) -> &'static str {
                match self {
                    $(Lang::$name => $code),*
                }
            }
        }
    };
}

languages! {
    Epo => "epo",
    Eng => "eng",
    Rus => "rus",
    Cmn => "cmn",
    Spa => "spa",
    Por => "por",
    Ita => "ita",
    Ben => "ben",
    Fra => "fra",
    Deu => "deu",
    Ukr => "ukr",
    Kat => "kat",
    Ara => "ara",
    Hin => "hin",
    Jpn => "jpn",
    Heb => "heb",
    Yid => "yid",
    Pol => "pol",
    Amh => "amh",
    Jav => "jav",
    Kor => "kor",
    Nob => "nob",
    Dan => "dan",
    Swe => "swe",
    Fin => "fin",
    Tur => "tur",
    Nld => "nld",
    Hun => "hun",
    Ces => "ces",
    Ell => "ell",
    Bul => "bul",
    Bel => "bel",
    Mar => "mar",
    Kan => "kan",
    Ron => "ron",
    Slv => "slv",
    Hrv => "hrv",
    Srp => "srp",
    Mkd => "mkd",
    Lit => "lit",
    Lav => "lav",
    Est => "est",
    Tam => "tam",
    Vie => "vie",
    Urd => "urd",
    Tha => "tha",
    Guj => "guj",
    Uzb => "uzb",
    Pan => "pan",
    Aze => "aze",
    Ind => "ind",
    Tel => "tel",
    Pes => "pes",
    Mal => "mal",
    Ori => "ori",
    Mya => "mya",
    Nep => "nep",
    Sin => "sin",
    Khm => "khm",
    Tuk => "tuk",
    Aka => "aka",
    Zul => "zul",
    Sna => "sna",
    Afr => "afr",
    Lat => "lat",
    Slk => "slk",
    Cat => "cat",
    Tgl => "tgl",
    Hye => "hye",
    Cym => "cym",
}
