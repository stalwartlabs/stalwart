/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

pub mod image;
pub mod raster;

use crate::brand::{
    BrandKey,
    color::{BrandPalette, Rgb},
};
use image::{BrandImage, ImageKind};
use registry::schema::{
    enums::{BrandColorScheme, BrandCorners, BrandField, BrandFieldAccess, BrandFont},
    structs::Brand,
};
use std::sync::Arc;
use utils::{
    map::vec_map::VecMap,
    outbound::{OutboundAccess, OutboundPolicy, OutboundTarget, TrustedDestinations},
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BrandFields(u16);

const ENTERPRISE_FIELDS: BrandFields = BrandFields(
    BrandFields::bit(BrandField::DisplayName)
        | BrandFields::bit(BrandField::Logo)
        | BrandFields::bit(BrandField::LogoDark)
        | BrandFields::bit(BrandField::Icon)
        | BrandFields::bit(BrandField::AccentColor)
        | BrandFields::bit(BrandField::AccentColorDark)
        | BrandFields::bit(BrandField::Font)
        | BrandFields::bit(BrandField::Corners)
        | BrandFields::bit(BrandField::ColorScheme)
        | BrandFields::bit(BrandField::HidePoweredBy),
);

impl BrandFields {
    const fn bit(field: BrandField) -> u16 {
        1 << field as u16
    }

    pub fn contains(self, field: BrandField) -> bool {
        self.0 & Self::bit(field) != 0
    }

    pub fn insert(&mut self, field: BrandField) {
        self.0 |= Self::bit(field);
    }

    pub fn ignored(self, is_enterprise: bool) -> BrandFields {
        if is_enterprise {
            self
        } else {
            BrandFields(self.0 | ENTERPRISE_FIELDS.0)
        }
    }

    pub fn with_locks(mut self, access: &VecMap<BrandField, BrandFieldAccess>) -> BrandFields {
        for (field, access) in access.iter() {
            if *access == BrandFieldAccess::Locked {
                self.insert(*field);
            }
        }
        self
    }
}

#[derive(Default)]
pub struct BrandStyle {
    pub accent: Option<Rgb>,
    pub accent_dark: Option<Rgb>,
    pub palette: Option<BrandPalette>,
    pub font: Option<BrandFont>,
    pub corners: Option<BrandCorners>,
    pub color_scheme: Option<BrandColorScheme>,
    pub hide_powered_by: bool,
    pub logo: Option<Arc<BrandImage>>,
    pub logo_dark: Option<Arc<BrandImage>>,
    pub icon: Option<Arc<BrandImage>>,
}

impl BrandStyle {
    pub(crate) fn resolve(
        brand: &Brand,
        parent: Option<&BrandStyle>,
        ignored: BrandFields,
        policy: OutboundPolicy,
        trusted: &Arc<TrustedDestinations>,
        owner: BrandKey,
    ) -> Self {
        let own = |field: BrandField| !ignored.contains(field);
        let color = |field: BrandField, value: &Option<String>| {
            own(field)
                .then(|| value.as_deref().and_then(Rgb::parse))
                .flatten()
        };
        let image =
            |field: BrandField, value: &Option<String>, inherited: Option<&Arc<BrandImage>>| {
                let kind = if field == BrandField::Icon {
                    ImageKind::Icon
                } else {
                    ImageKind::Logo
                };
                own(field)
                    .then(|| {
                        value.as_deref().and_then(|value| {
                            parse_image(
                                value,
                                kind,
                                trusted.access_for(policy, OutboundTarget::Url(value)),
                                owner,
                            )
                        })
                    })
                    .flatten()
                    .or_else(|| inherited.cloned())
            };
        let own_accent = color(BrandField::AccentColor, &brand.accent_color);
        let accent = own_accent.or_else(|| parent.and_then(|parent| parent.accent));
        let accent_dark =
            color(BrandField::AccentColorDark, &brand.accent_color_dark).or_else(|| {
                if own_accent.is_some() {
                    None
                } else {
                    parent.and_then(|parent| parent.accent_dark)
                }
            });

        BrandStyle {
            accent,
            accent_dark,
            palette: BrandPalette::new(accent, accent_dark),
            font: own(BrandField::Font)
                .then_some(brand.font)
                .flatten()
                .or_else(|| parent.and_then(|parent| parent.font)),
            corners: own(BrandField::Corners)
                .then_some(brand.corners)
                .flatten()
                .or_else(|| parent.and_then(|parent| parent.corners)),
            color_scheme: own(BrandField::ColorScheme)
                .then_some(brand.color_scheme)
                .flatten()
                .or_else(|| parent.and_then(|parent| parent.color_scheme)),
            hide_powered_by: own(BrandField::HidePoweredBy)
                .then_some(brand.hide_powered_by)
                .flatten()
                .or_else(|| parent.map(|parent| parent.hide_powered_by))
                .unwrap_or_default(),
            logo: image(
                BrandField::Logo,
                &brand.logo,
                parent.and_then(|parent| parent.logo.as_ref()),
            ),
            logo_dark: image(
                BrandField::LogoDark,
                &brand.logo_dark,
                parent.and_then(|parent| parent.logo_dark.as_ref()),
            ),
            icon: image(
                BrandField::Icon,
                &brand.icon,
                parent.and_then(|parent| parent.icon.as_ref()),
            ),
        }
    }
}

fn parse_image(
    value: &str,
    kind: ImageKind,
    access: OutboundAccess,
    owner: BrandKey,
) -> Option<Arc<BrandImage>> {
    if value.trim().is_empty() {
        return None;
    }
    match BrandImage::parse(value, kind, access, owner) {
        Ok(image) => Some(Arc::new(image)),
        Err(err) => {
            trc::error!(trc::Error::from(err).details("Invalid branding image"));
            None
        }
    }
}
