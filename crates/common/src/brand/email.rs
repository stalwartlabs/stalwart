/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    ResolvedBrand,
    color::{BrandPalette, DEFAULT_PALETTE, HexColor},
    text::{BrandLink, BrandTexts},
};
use crate::{
    config::groupware::CalendarTemplateVariable, i18n::locale_or_default,
    manager::application::Resource,
};
use bytes::Bytes;
use utils::template::Variables;

pub enum EmailLogo {
    Square(Resource<Bytes>),
    Wide(Resource<Bytes>),
    Text,
    BuiltIn,
}

pub struct EmailBrand<'x> {
    pub texts: BrandTexts<'x>,
    pub logo: EmailLogo,
    links: Vec<BrandLink<'x>>,
    powered_by: Option<&'static str>,
    colors: [(CalendarTemplateVariable, HexColor); 8],
}

impl ResolvedBrand {
    pub async fn email<'x>(&'x self, lang: &'x str) -> EmailBrand<'x> {
        let texts = self.texts(lang);
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let (palette, logo) = (
            self.style.palette.unwrap_or(DEFAULT_PALETTE),
            self.email_logo(texts.display_name).await,
        );
        // SPDX-SnippetEnd
        #[cfg(not(feature = "enterprise"))]
        let (palette, logo) = (DEFAULT_PALETTE, EmailLogo::BuiltIn);

        EmailBrand {
            texts,
            logo,
            links: self.links(lang).filter(|link| link.url.is_some()).collect(),
            powered_by: (!self.hide_powered_by()).then(|| locale_or_default(lang).brand_powered_by),
            colors: email_colors(&palette),
        }
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    async fn email_logo(&self, display_name: Option<&str>) -> EmailLogo {
        if let Some(icon) = &self.style.icon
            && let Some(icon) = icon.email_image().await
        {
            EmailLogo::Square(icon)
        } else if let Some(logo) = &self.style.logo
            && let Some(logo) = logo.email_image().await
        {
            EmailLogo::Wide(logo)
        } else if self.style.icon.is_some() || self.style.logo.is_some() || display_name.is_some() {
            EmailLogo::Text
        } else {
            EmailLogo::BuiltIn
        }
    }
    // SPDX-SnippetEnd
}

impl<'x> EmailBrand<'x> {
    pub fn sender_name(&self) -> Option<&'x str> {
        self.texts.display_name
    }

    pub fn insert_variables<'y, V>(&'y self, variables: &mut Variables<CalendarTemplateVariable, V>)
    where
        V: AsRef<str> + From<&'y str>,
        'x: 'y,
    {
        for (variable, color) in &self.colors {
            variables.insert_single(*variable, V::from(color.as_str()));
        }
        let logo = match &self.logo {
            EmailLogo::Square(_) => Some(CalendarTemplateVariable::LogoSquare),
            EmailLogo::Wide(_) | EmailLogo::BuiltIn => Some(CalendarTemplateVariable::LogoWide),
            EmailLogo::Text => self
                .texts
                .display_name
                .map(|_| CalendarTemplateVariable::LogoText),
        };
        if let Some(logo) = logo {
            variables.insert_single(logo, V::from("1"));
            variables.insert_single(CalendarTemplateVariable::BrandHeader, V::from("1"));
        }
        if let Some(name) = self.texts.display_name {
            variables.insert_single(CalendarTemplateVariable::BrandName, V::from(name));
        }
        if let Some(footer) = self.texts.footer_text {
            variables.insert_single(CalendarTemplateVariable::FooterText, V::from(footer));
        }
        if !self.links.is_empty() {
            variables.insert_block(
                CalendarTemplateVariable::Links,
                self.links.iter().map(|link| {
                    [
                        (CalendarTemplateVariable::Label, V::from(link.label)),
                        (
                            CalendarTemplateVariable::Url,
                            V::from(link.url.unwrap_or_default()),
                        ),
                    ]
                }),
            );
        }
        if let Some(powered_by) = self.powered_by {
            variables.insert_single(CalendarTemplateVariable::PoweredBy, V::from(powered_by));
        }
    }
}

fn email_colors(palette: &BrandPalette) -> [(CalendarTemplateVariable, HexColor); 8] {
    [
        (
            CalendarTemplateVariable::Accent,
            palette.light.primary.hex(),
        ),
        (
            CalendarTemplateVariable::AccentText,
            palette.light.primary_text.hex(),
        ),
        (CalendarTemplateVariable::AccentInk, palette.light.ink.hex()),
        (
            CalendarTemplateVariable::AccentTint,
            palette.light.tint.hex(),
        ),
        (
            CalendarTemplateVariable::AccentTintStrong,
            palette.light.tint_strong.hex(),
        ),
        (
            CalendarTemplateVariable::AccentInkDark,
            palette.dark.ink.hex(),
        ),
        (
            CalendarTemplateVariable::AccentTintDark,
            palette.dark.tint.hex(),
        ),
        (
            CalendarTemplateVariable::AccentTintStrongDark,
            palette.dark.tint_strong.hex(),
        ),
    ]
}
