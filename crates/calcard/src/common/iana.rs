/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use std::borrow::Cow;

use crate::common::{IanaString, IanaType};

macro_rules! iana_names {
    ($type:ident, $archived:ident { $($name:literal => $variant:ident,)+ }) => {
        $crate::common::iana::iana_names!(@parse $type { $($name => $variant,)+ });

        impl $crate::common::IanaString for $type {
            fn as_str(&self) -> &'static str {
                match self {
                    $($type::$variant => $name,)+
                }
            }
        }

        #[cfg(feature = "rkyv")]
        impl $crate::common::IanaString for $archived {
            fn as_str(&self) -> &'static str {
                match self {
                    $($archived::$variant => $name,)+
                }
            }
        }

        #[cfg(feature = "rkyv")]
        impl $archived {
            pub fn to_native(&self) -> $type {
                match self {
                    $($archived::$variant => $type::$variant,)+
                }
            }
        }
    };
    ($type:ident, $archived:ident { $($name:literal => $variant:ident,)+ ..$other:ident }) => {
        $crate::common::iana::iana_names!(@parse $type { $($name => $variant,)+ });

        impl $type {
            pub fn as_str(&self) -> &str {
                match self {
                    $($type::$variant => $name,)+
                    $type::$other(name) => name.as_str(),
                }
            }

            pub fn into_string(self) -> std::borrow::Cow<'static, str> {
                match self {
                    $($type::$variant => std::borrow::Cow::Borrowed($name),)+
                    $type::$other(name) => std::borrow::Cow::Owned(name),
                }
            }
        }

        #[cfg(feature = "rkyv")]
        impl $archived {
            pub fn as_str(&self) -> &str {
                match self {
                    $($archived::$variant => $name,)+
                    $archived::$other(name) => name.as_str(),
                }
            }
        }
    };
    (@parse $type:ident { $($name:literal => $variant:ident,)+ }) => {
        impl $crate::common::IanaParse for $type {
            fn parse(value: &[u8]) -> Option<Self> {
                hashify::fnc_map_ignore_case!(value,
                    $($name => Some($type::$variant),)+
                    _ => None,
                )
            }
        }
    };
}

pub(crate) use iana_names;

impl<I, O> IanaType<I, O> {
    pub fn iana(&self) -> Option<&I> {
        match self {
            IanaType::Iana(iana) => Some(iana),
            _ => None,
        }
    }

    pub fn other(&self) -> Option<&O> {
        match self {
            IanaType::Other(s) => Some(s),
            _ => None,
        }
    }

    pub fn into_iana(self) -> Option<I> {
        match self {
            IanaType::Iana(iana) => Some(iana),
            _ => None,
        }
    }

    pub fn is_iana_and(&self, f: impl FnOnce(&I) -> bool) -> bool {
        match &self {
            IanaType::Iana(x) => f(x),
            _ => false,
        }
    }
}

impl<I, O> AsRef<str> for IanaType<I, O>
where
    I: IanaString,
    O: AsRef<str>,
{
    fn as_ref(&self) -> &str {
        match self {
            IanaType::Iana(iana) => iana.as_str(),
            IanaType::Other(s) => s.as_ref(),
        }
    }
}

impl<I> IanaType<I, String>
where
    I: IanaString,
{
    pub fn into_string(self) -> Cow<'static, str> {
        match self {
            IanaType::Iana(iana) => Cow::Borrowed(iana.as_str()),
            IanaType::Other(s) => Cow::Owned(s),
        }
    }
}

impl<I> From<I> for IanaType<I, String>
where
    I: IanaString,
{
    fn from(iana: I) -> Self {
        IanaType::Iana(iana)
    }
}

impl<I> From<String> for IanaType<I, String> {
    fn from(s: String) -> Self {
        IanaType::Other(s)
    }
}

impl<I, O> Default for IanaType<I, O>
where
    I: IanaString
        + std::fmt::Debug
        + Clone
        + PartialEq
        + Eq
        + PartialOrd
        + Ord
        + std::hash::Hash
        + Default,
    O: std::fmt::Debug + Clone + PartialEq + Eq + PartialOrd + Ord + std::hash::Hash,
{
    fn default() -> Self {
        IanaType::Iana(I::default())
    }
}
