/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{LevelTexts, ResolvedBrand};
use crate::i18n::{self, locale_or_default};
use registry::{
    schema::{
        enums::{Locale, PublicLinkKind},
        structs::BrandText,
    },
    types::EnumImpl,
};
use utils::map::vec_map::VecMap;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BrandTexts<'x> {
    pub display_name: Option<&'x str>,
    pub footer_text: Option<&'x str>,
    pub cookie_notice: Option<&'x str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrandLink<'x> {
    pub kind: PublicLinkKind,
    pub label: &'x str,
    pub url: Option<&'x str>,
    pub text: Option<&'x str>,
}

struct Translation<'x, T> {
    exact: Option<&'x T>,
    regional: Option<&'x T>,
    plain: Option<&'x T>,
}

impl ResolvedBrand {
    pub fn texts(&self, lang: &str) -> BrandTexts<'_> {
        let mut texts = BrandTexts::default();
        for level in self.levels() {
            let translation = level.texts.translation(lang);
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            if texts.display_name.is_none() {
                texts.display_name = translation.pick(|text| text.display_name.as_deref());
            }
            // SPDX-SnippetEnd
            if texts.footer_text.is_none() {
                texts.footer_text = translation.pick(|text| text.footer_text.as_deref());
            }
            if texts.cookie_notice.is_none() {
                texts.cookie_notice = translation.pick(|text| text.cookie_notice.as_deref());
            }
        }
        texts
    }

    pub fn links<'x>(&'x self, lang: &'x str) -> impl Iterator<Item = BrandLink<'x>> + 'x {
        let locale = locale_or_default(lang);
        self.links.iter().filter_map(move |link| {
            let translation = Translation::find(&link.translations, lang, None);
            let url = translation
                .pick(|text| text.url.as_deref())
                .or_else(|| non_empty(link.url.as_deref()));
            let text = translation
                .pick(|text| text.text.as_deref())
                .or_else(|| non_empty(link.text.as_deref()));
            if url.is_none() && text.is_none() {
                return None;
            }
            Some(BrandLink {
                kind: link.kind,
                label: translation
                    .pick(|text| text.label.as_deref())
                    .or_else(|| non_empty(link.label.as_deref()))
                    .unwrap_or_else(|| default_link_label(link.kind, locale)),
                url,
                text,
            })
        })
    }
}

impl LevelTexts {
    fn translation<'x>(&'x self, lang: &str) -> Translation<'x, BrandText> {
        Translation::find(&self.translations, lang, Some(&self.plain))
    }
}

impl<'x, T> Translation<'x, T> {
    fn find(map: &'x VecMap<Locale, T>, lang: &str, plain: Option<&'x T>) -> Self {
        let language = primary_subtag(lang);
        let mut exact = None;
        let mut regional = None;
        for (locale, value) in map.iter() {
            let tag = locale.as_str();
            if exact.is_none() && tags_equal(tag, lang) {
                exact = Some(value);
            } else if regional.is_none() && primary_subtag(tag).eq_ignore_ascii_case(language) {
                regional = Some(value);
            }
        }
        Translation {
            exact,
            regional,
            plain,
        }
    }

    fn pick(&self, field: impl Fn(&'x T) -> Option<&'x str>) -> Option<&'x str> {
        self.exact
            .and_then(&field)
            .and_then(|value| non_empty(Some(value)))
            .or_else(|| {
                self.regional
                    .and_then(&field)
                    .and_then(|value| non_empty(Some(value)))
            })
            .or_else(|| non_empty(self.plain.and_then(&field)))
    }
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.filter(|value| !value.trim().is_empty())
}

pub fn primary_subtag(tag: &str) -> &str {
    tag.split(['-', '_']).next().unwrap_or(tag)
}

pub fn tags_equal(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes().zip(b.bytes()).all(|(a, b)| {
            a.eq_ignore_ascii_case(&b) || (matches!(a, b'-' | b'_') && matches!(b, b'-' | b'_'))
        })
}

pub fn default_link_label(kind: PublicLinkKind, locale: &'static i18n::Locale) -> &'static str {
    match kind {
        PublicLinkKind::Privacy => locale.brand_link_privacy,
        PublicLinkKind::Imprint => locale.brand_link_imprint,
        PublicLinkKind::Terms => locale.brand_link_terms,
        PublicLinkKind::Accessibility => locale.brand_link_accessibility,
        PublicLinkKind::Cookies => locale.brand_link_cookies,
        PublicLinkKind::Support => locale.brand_link_support,
        PublicLinkKind::Contact => locale.brand_link_contact,
        PublicLinkKind::Abuse => locale.brand_link_abuse,
        PublicLinkKind::Other => locale.brand_link_other,
    }
}
