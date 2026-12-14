/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{BrandScope, ResolvedBrand, text::BrandTexts};
use crate::Server;
use registry::types::EnumImpl;
use serde::{Serialize, Serializer};
use std::{fmt, sync::Arc};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use super::color::{HexColor, PaletteMode};
#[cfg(feature = "enterprise")]
use crate::enterprise::brand::image::BrandImage;
// SPDX-SnippetEnd

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrandImageField {
    Logo,
    LogoDark,
    Icon,
}

pub struct LocalizedBrand {
    brand: Arc<ResolvedBrand>,
    lang: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicBrand<'x> {
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<&'x str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logo_dark: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    icon: Option<String>,
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    #[serde(skip_serializing_if = "Option::is_none")]
    style: Option<PublicStyle>,
    // SPDX-SnippetEnd
    #[serde(skip_serializing_if = "Option::is_none")]
    footer_text: Option<&'x str>,
    links: Vec<PublicLink<'x>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cookie_notice: Option<&'x str>,
    hide_powered_by: bool,
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicStyle {
    #[serde(skip_serializing_if = "Option::is_none")]
    accent_color: Option<HexColor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accent_color_dark: Option<HexColor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    light: Option<PublicPalette>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dark: Option<PublicPalette>,
    #[serde(skip_serializing_if = "Option::is_none")]
    font: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    corners: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    color_scheme: Option<&'static str>,
}

#[cfg(feature = "enterprise")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicPalette {
    primary: HexColor,
    primary_hover: HexColor,
    primary_text: HexColor,
    ink: HexColor,
    tint: HexColor,
    tint_strong: HexColor,
}
// SPDX-SnippetEnd

#[derive(Serialize)]
struct PublicLink<'x> {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'x str>,
    url: &'x str,
}

impl BrandImageField {
    pub fn parse(value: &str) -> Option<Self> {
        hashify::map!(
            value.as_bytes(),
            BrandImageField,
            "logo" => BrandImageField::Logo,
            "logoDark" => BrandImageField::LogoDark,
            "icon" => BrandImageField::Icon,
        )
        .copied()
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            BrandImageField::Logo => "logo",
            BrandImageField::LogoDark => "logoDark",
            BrandImageField::Icon => "icon",
        }
    }
}

impl ResolvedBrand {
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    pub fn image(&self, field: BrandImageField) -> Option<&Arc<BrandImage>> {
        match field {
            BrandImageField::Logo => self.style.logo.as_ref(),
            BrandImageField::LogoDark => self.style.logo_dark.as_ref(),
            BrandImageField::Icon => self.style.icon.as_ref(),
        }
    }

    #[cfg(feature = "enterprise")]
    fn image_path(&self, field: BrandImageField) -> Option<String> {
        self.image(field).map(|image| {
            let mut path = String::with_capacity(48);
            path.push_str("/branding/image/");
            image.owner.write(&mut path);
            path.push('/');
            path.push_str(field.as_str());
            path.push('/');
            use std::fmt::Write;
            let _ = write!(path, "{:016x}", image.hash);
            path
        })
    }
    // SPDX-SnippetEnd

    pub fn public_json(&self, lang: &str) -> String {
        serde_json::to_string(&self.public(lang)).unwrap_or_default()
    }

    fn public<'x>(&'x self, lang: &'x str) -> PublicBrand<'x> {
        let BrandTexts {
            display_name,
            footer_text,
            cookie_notice,
        } = self.texts(lang);

        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let (logo, logo_dark, icon, style) = {
            let style = &self.style;
            let public = PublicStyle {
                accent_color: style.accent.map(|color| color.hex()),
                accent_color_dark: style.accent_dark.map(|color| color.hex()),
                light: style
                    .palette
                    .map(|palette| PublicPalette::from(palette.light)),
                dark: style
                    .palette
                    .map(|palette| PublicPalette::from(palette.dark)),
                font: style.font.map(|value| value.as_str()),
                corners: style.corners.map(|value| value.as_str()),
                color_scheme: style.color_scheme.map(|value| value.as_str()),
            };
            let has_style = public.accent_color.is_some()
                || public.light.is_some()
                || public.font.is_some()
                || public.corners.is_some()
                || public.color_scheme.is_some();
            (
                self.image_path(BrandImageField::Logo),
                self.image_path(BrandImageField::LogoDark),
                self.image_path(BrandImageField::Icon),
                has_style.then_some(public),
            )
        };
        // SPDX-SnippetEnd
        #[cfg(not(feature = "enterprise"))]
        let (logo, logo_dark, icon) = (None, None, None);

        PublicBrand {
            display_name,
            logo,
            logo_dark,
            icon,
            #[cfg(feature = "enterprise")]
            style,
            footer_text,
            links: self
                .links(lang)
                .filter_map(|link| {
                    link.url.map(|url| PublicLink {
                        kind: link.kind.as_str(),
                        label: link.label,
                        url,
                    })
                })
                .collect(),
            cookie_notice,
            hide_powered_by: self.hide_powered_by(),
        }
    }
}

impl Server {
    pub async fn account_brand(
        &self,
        account_id: u32,
        lang: Option<String>,
    ) -> trc::Result<Option<LocalizedBrand>> {
        match lang {
            Some(lang) => self
                .brand(BrandScope::Account(account_id))
                .await
                .map(|brand| Some(LocalizedBrand { brand, lang })),
            None => Ok(None),
        }
    }
}

impl Serialize for LocalizedBrand {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.brand.public(&self.lang).serialize(serializer)
    }
}

impl fmt::Debug for LocalizedBrand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalizedBrand")
            .field("key", &self.brand.key)
            .field("lang", &self.lang)
            .finish()
    }
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
impl From<PaletteMode> for PublicPalette {
    fn from(mode: PaletteMode) -> Self {
        PublicPalette {
            primary: mode.primary.hex(),
            primary_hover: mode.primary_hover.hex(),
            primary_text: mode.primary_text.hex(),
            ink: mode.ink.hex(),
            tint: mode.tint.hex(),
            tint_strong: mode.tint_strong.hex(),
        }
    }
}
// SPDX-SnippetEnd
