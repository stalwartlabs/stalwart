/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use std::fmt::{self, Display};

pub const MAX_OTHER_COLOR_LEN: usize = 32;

macro_rules! css_colors {
    ($($name:tt => $variant:ident = $rgb:literal),* $(,)?) => {
        #[derive(
            rkyv::Archive, rkyv::Deserialize, rkyv::Serialize, Debug, Clone, PartialEq, Eq, Hash,
        )]
        #[rkyv(compare(PartialEq), derive(Debug))]
        pub enum CssColor {
            $($variant,)*
            Rgb(u32),
            Other(String),
        }

        impl CssColor {
            fn named(value: &str) -> Option<Self> {
                hashify::fnc_map_ignore_case!(
                    value.as_bytes(),
                    $($name => Some(CssColor::$variant),)*
                    _ => None
                )
            }

            fn as_named_str(&self) -> Option<&'static str> {
                match self {
                    $(CssColor::$variant => Some($name),)*
                    CssColor::Rgb(_) | CssColor::Other(_) => None,
                }
            }

            fn named_rgb(&self) -> Option<u32> {
                match self {
                    $(CssColor::$variant => Some($rgb),)*
                    CssColor::Rgb(_) | CssColor::Other(_) => None,
                }
            }
        }
    };
}

css_colors!(
    "aliceblue" => Aliceblue = 0xf0f8ff,
    "antiquewhite" => Antiquewhite = 0xfaebd7,
    "aqua" => Aqua = 0x00ffff,
    "aquamarine" => Aquamarine = 0x7fffd4,
    "azure" => Azure = 0xf0ffff,
    "beige" => Beige = 0xf5f5dc,
    "bisque" => Bisque = 0xffe4c4,
    "black" => Black = 0x000000,
    "blanchedalmond" => Blanchedalmond = 0xffebcd,
    "blue" => Blue = 0x0000ff,
    "blueviolet" => Blueviolet = 0x8a2be2,
    "brown" => Brown = 0xa52a2a,
    "burlywood" => Burlywood = 0xdeb887,
    "cadetblue" => Cadetblue = 0x5f9ea0,
    "chartreuse" => Chartreuse = 0x7fff00,
    "chocolate" => Chocolate = 0xd2691e,
    "coral" => Coral = 0xff7f50,
    "cornflowerblue" => Cornflowerblue = 0x6495ed,
    "cornsilk" => Cornsilk = 0xfff8dc,
    "crimson" => Crimson = 0xdc143c,
    "cyan" => Cyan = 0x00ffff,
    "darkblue" => Darkblue = 0x00008b,
    "darkcyan" => Darkcyan = 0x008b8b,
    "darkgoldenrod" => Darkgoldenrod = 0xb8860b,
    "darkgray" => Darkgray = 0xa9a9a9,
    "darkgreen" => Darkgreen = 0x006400,
    "darkgrey" => Darkgrey = 0xa9a9a9,
    "darkkhaki" => Darkkhaki = 0xbdb76b,
    "darkmagenta" => Darkmagenta = 0x8b008b,
    "darkolivegreen" => Darkolivegreen = 0x556b2f,
    "darkorange" => Darkorange = 0xff8c00,
    "darkorchid" => Darkorchid = 0x9932cc,
    "darkred" => Darkred = 0x8b0000,
    "darksalmon" => Darksalmon = 0xe9967a,
    "darkseagreen" => Darkseagreen = 0x8fbc8f,
    "darkslateblue" => Darkslateblue = 0x483d8b,
    "darkslategray" => Darkslategray = 0x2f4f4f,
    "darkslategrey" => Darkslategrey = 0x2f4f4f,
    "darkturquoise" => Darkturquoise = 0x00ced1,
    "darkviolet" => Darkviolet = 0x9400d3,
    "deeppink" => Deeppink = 0xff1493,
    "deepskyblue" => Deepskyblue = 0x00bfff,
    "dimgray" => Dimgray = 0x696969,
    "dimgrey" => Dimgrey = 0x696969,
    "dodgerblue" => Dodgerblue = 0x1e90ff,
    "firebrick" => Firebrick = 0xb22222,
    "floralwhite" => Floralwhite = 0xfffaf0,
    "forestgreen" => Forestgreen = 0x228b22,
    "fuchsia" => Fuchsia = 0xff00ff,
    "gainsboro" => Gainsboro = 0xdcdcdc,
    "ghostwhite" => Ghostwhite = 0xf8f8ff,
    "gold" => Gold = 0xffd700,
    "goldenrod" => Goldenrod = 0xdaa520,
    "gray" => Gray = 0x808080,
    "green" => Green = 0x008000,
    "greenyellow" => Greenyellow = 0xadff2f,
    "grey" => Grey = 0x808080,
    "honeydew" => Honeydew = 0xf0fff0,
    "hotpink" => Hotpink = 0xff69b4,
    "indianred" => Indianred = 0xcd5c5c,
    "indigo" => Indigo = 0x4b0082,
    "ivory" => Ivory = 0xfffff0,
    "khaki" => Khaki = 0xf0e68c,
    "lavender" => Lavender = 0xe6e6fa,
    "lavenderblush" => Lavenderblush = 0xfff0f5,
    "lawngreen" => Lawngreen = 0x7cfc00,
    "lemonchiffon" => Lemonchiffon = 0xfffacd,
    "lightblue" => Lightblue = 0xadd8e6,
    "lightcoral" => Lightcoral = 0xf08080,
    "lightcyan" => Lightcyan = 0xe0ffff,
    "lightgoldenrodyellow" => Lightgoldenrodyellow = 0xfafad2,
    "lightgray" => Lightgray = 0xd3d3d3,
    "lightgreen" => Lightgreen = 0x90ee90,
    "lightgrey" => Lightgrey = 0xd3d3d3,
    "lightpink" => Lightpink = 0xffb6c1,
    "lightsalmon" => Lightsalmon = 0xffa07a,
    "lightseagreen" => Lightseagreen = 0x20b2aa,
    "lightskyblue" => Lightskyblue = 0x87cefa,
    "lightslategray" => Lightslategray = 0x778899,
    "lightslategrey" => Lightslategrey = 0x778899,
    "lightsteelblue" => Lightsteelblue = 0xb0c4de,
    "lightyellow" => Lightyellow = 0xffffe0,
    "lime" => Lime = 0x00ff00,
    "limegreen" => Limegreen = 0x32cd32,
    "linen" => Linen = 0xfaf0e6,
    "magenta" => Magenta = 0xff00ff,
    "maroon" => Maroon = 0x800000,
    "mediumaquamarine" => Mediumaquamarine = 0x66cdaa,
    "mediumblue" => Mediumblue = 0x0000cd,
    "mediumorchid" => Mediumorchid = 0xba55d3,
    "mediumpurple" => Mediumpurple = 0x9370db,
    "mediumseagreen" => Mediumseagreen = 0x3cb371,
    "mediumslateblue" => Mediumslateblue = 0x7b68ee,
    "mediumspringgreen" => Mediumspringgreen = 0x00fa9a,
    "mediumturquoise" => Mediumturquoise = 0x48d1cc,
    "mediumvioletred" => Mediumvioletred = 0xc71585,
    "midnightblue" => Midnightblue = 0x191970,
    "mintcream" => Mintcream = 0xf5fffa,
    "mistyrose" => Mistyrose = 0xffe4e1,
    "moccasin" => Moccasin = 0xffe4b5,
    "navajowhite" => Navajowhite = 0xffdead,
    "navy" => Navy = 0x000080,
    "oldlace" => Oldlace = 0xfdf5e6,
    "olive" => Olive = 0x808000,
    "olivedrab" => Olivedrab = 0x6b8e23,
    "orange" => Orange = 0xffa500,
    "orangered" => Orangered = 0xff4500,
    "orchid" => Orchid = 0xda70d6,
    "palegoldenrod" => Palegoldenrod = 0xeee8aa,
    "palegreen" => Palegreen = 0x98fb98,
    "paleturquoise" => Paleturquoise = 0xafeeee,
    "palevioletred" => Palevioletred = 0xdb7093,
    "papayawhip" => Papayawhip = 0xffefd5,
    "peachpuff" => Peachpuff = 0xffdab9,
    "peru" => Peru = 0xcd853f,
    "pink" => Pink = 0xffc0cb,
    "plum" => Plum = 0xdda0dd,
    "powderblue" => Powderblue = 0xb0e0e6,
    "purple" => Purple = 0x800080,
    "red" => Red = 0xff0000,
    "rosybrown" => Rosybrown = 0xbc8f8f,
    "royalblue" => Royalblue = 0x4169e1,
    "saddlebrown" => Saddlebrown = 0x8b4513,
    "salmon" => Salmon = 0xfa8072,
    "sandybrown" => Sandybrown = 0xf4a460,
    "seagreen" => Seagreen = 0x2e8b57,
    "seashell" => Seashell = 0xfff5ee,
    "sienna" => Sienna = 0xa0522d,
    "silver" => Silver = 0xc0c0c0,
    "skyblue" => Skyblue = 0x87ceeb,
    "slateblue" => Slateblue = 0x6a5acd,
    "slategray" => Slategray = 0x708090,
    "slategrey" => Slategrey = 0x708090,
    "snow" => Snow = 0xfffafa,
    "springgreen" => Springgreen = 0x00ff7f,
    "steelblue" => Steelblue = 0x4682b4,
    "tan" => Tan = 0xd2b48c,
    "teal" => Teal = 0x008080,
    "thistle" => Thistle = 0xd8bfd8,
    "tomato" => Tomato = 0xff6347,
    "turquoise" => Turquoise = 0x40e0d0,
    "violet" => Violet = 0xee82ee,
    "wheat" => Wheat = 0xf5deb3,
    "white" => White = 0xffffff,
    "whitesmoke" => Whitesmoke = 0xf5f5f5,
    "yellow" => Yellow = 0xffff00,
    "yellowgreen" => Yellowgreen = 0x9acd32,
);

impl CssColor {
    pub fn parse(value: &str) -> Option<Self> {
        if !value.bytes().any(|byte| byte.is_ascii_uppercase()) {
            if let Some(rgb) = value
                .strip_prefix('#')
                .filter(|hex| hex.len() == 6 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            {
                return Some(CssColor::Rgb(rgb));
            }
            if let Some(color) = CssColor::named(value) {
                return Some(color);
            }
        }

        (!value.is_empty()
            && value.len() <= MAX_OTHER_COLOR_LEN
            && value
                .bytes()
                .all(|byte| byte.is_ascii_graphic() || byte == b' '))
        .then(|| CssColor::Other(value.to_string()))
    }

    pub fn is_standard(&self) -> bool {
        match self {
            CssColor::Other(value) => {
                value.strip_prefix('#').is_some_and(|hex| {
                    matches!(hex.len(), 3 | 6) && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
                }) || CssColor::named(value).is_some()
            }
            _ => true,
        }
    }

    pub fn parse_rgb(value: &str) -> Option<u32> {
        let value = value.trim();
        match value.strip_prefix('#') {
            Some(hex) => expand_hex(hex),
            None => CssColor::named(value).and_then(|color| color.named_rgb()),
        }
    }
}

fn expand_hex(hex: &str) -> Option<u32> {
    if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let value = u32::from_str_radix(hex, 16).ok()?;
    let short = |v: u32| {
        ((((v >> 8) & 0xf) * 0x11) << 16) | ((((v >> 4) & 0xf) * 0x11) << 8) | ((v & 0xf) * 0x11)
    };
    match hex.len() {
        6 => Some(value),
        8 => Some(value >> 8),
        3 => Some(short(value)),
        4 => Some(short(value >> 4)),
        _ => None,
    }
}

impl Display for CssColor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CssColor::Rgb(rgb) => write!(f, "#{rgb:06x}"),
            CssColor::Other(value) => f.write_str(value),
            named => f.write_str(named.as_named_str().unwrap_or_default()),
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/calendar/color/tests.rs"]
mod tests;
