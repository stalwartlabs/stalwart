/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::Server;
use jmap_proto::error::set::{InvalidProperty, SetError};
use registry::schema::{
    prelude::Property,
    structs::{Brand, PublicLink},
};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use common::{
    brand::BrandKey,
    brand::color::{DARK_BACKGROUND, LIGHT_BACKGROUND, validate_accent},
    enterprise::brand::BrandFields,
    enterprise::brand::image::{ImageKind, validate_image},
};
#[cfg(feature = "enterprise")]
use registry::schema::{
    enums::{BrandField, Locale},
    structs::BrandText,
};
#[cfg(feature = "enterprise")]
use trc::AddContext;
#[cfg(feature = "enterprise")]
use utils::{
    map::vec_map::VecMap,
    outbound::{OutboundPolicy, OutboundTarget},
};
// SPDX-SnippetEnd

const LINK_SCHEMES: [&str; 3] = ["https", "http", "mailto"];

pub(crate) struct BrandTarget {
    pub parent: Option<Property>,
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    pub locks: BrandLocks,
    #[cfg(feature = "enterprise")]
    pub own_locks: OwnLocks,
    #[cfg(feature = "enterprise")]
    pub policy: OutboundPolicy,
    // SPDX-SnippetEnd
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
pub(crate) enum BrandLocks {
    None,
    Unchanged(BrandKey),
    Moved(BrandKey),
}

#[cfg(feature = "enterprise")]
#[derive(Clone, Copy, Default)]
pub(crate) struct OwnLocks {
    pub new: BrandFields,
    pub old: BrandFields,
}
// SPDX-SnippetEnd

pub(crate) async fn validate_brand(
    server: &Server,
    target: BrandTarget,
    brand: &Brand,
    old: Option<&Brand>,
) -> trc::Result<Result<(), SetError<Property>>> {
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    {
        let (key, lock_base) = match target.locks {
            BrandLocks::None => (None, old),
            BrandLocks::Unchanged(key) => (Some(key), old),
            BrandLocks::Moved(key) => (Some(key), None),
        };
        if let Some(key) = key {
            let locked = server
                .brand_by_key(key)
                .await
                .caused_by(trc::location!())?
                .locked_below();
            let mut conflicts = BRAND_FIELDS
                .into_iter()
                .filter(|&field| {
                    locked.contains(field)
                        && (field_changed(field, brand, lock_base)
                            || target.own_locks.new.contains(field)
                                != target.own_locks.old.contains(field))
                })
                .map(|field| brand_property(&target, field_property(field)))
                .peekable();
            if conflicts.peek().is_some() {
                return Ok(Err(if matches!(target.locks, BrandLocks::Moved(_)) {
                    SetError::invalid_properties()
                        .with_properties(
                            conflicts.chain([InvalidProperty::from(Property::MemberTenantId)]),
                        )
                        .with_description(
                            "These fields are locked by the new tenant or the server; clear them before moving the domain",
                        )
                } else {
                    SetError::invalid_properties()
                        .with_properties(conflicts)
                        .with_description(
                            "These fields are locked by a higher level and cannot be changed",
                        )
                }));
            }
        }

        for (property, value, old_value, kind) in [
            (
                Property::Logo,
                &brand.logo,
                old.map(|old| &old.logo),
                ImageKind::Logo,
            ),
            (
                Property::LogoDark,
                &brand.logo_dark,
                old.map(|old| &old.logo_dark),
                ImageKind::Logo,
            ),
            (
                Property::Icon,
                &brand.icon,
                old.map(|old| &old.icon),
                ImageKind::Icon,
            ),
        ] {
            if let Some(value) = value
                && old_value.is_none_or(|old| old.as_ref() != Some(value))
                && !value.trim().is_empty()
                && let Err(err) = validate_image(
                    value,
                    kind,
                    &server
                        .core
                        .network
                        .tenant_trusted_destinations
                        .access_for(target.policy, OutboundTarget::Url(value)),
                )
            {
                return Ok(Err(invalid(&target, property).with_description(err)));
            }
        }

        for (property, value, old_value, background) in [
            (
                Property::AccentColor,
                &brand.accent_color,
                old.map(|old| &old.accent_color),
                LIGHT_BACKGROUND,
            ),
            (
                Property::AccentColorDark,
                &brand.accent_color_dark,
                old.map(|old| &old.accent_color_dark),
                DARK_BACKGROUND,
            ),
        ] {
            if let Some(value) = value
                && old_value.is_none_or(|old| old.as_ref() != Some(value))
                && let Err(err) = validate_accent(value, background)
            {
                return Ok(Err(invalid(&target, property).with_description(err)));
            }
        }
    }
    // SPDX-SnippetEnd
    #[cfg(not(feature = "enterprise"))]
    let _ = server;

    if old.is_none_or(|old| old.links != brand.links)
        && let Some(err) = brand.links.iter().find_map(validate_link)
    {
        return Ok(Err(invalid(&target, Property::Links).with_description(err)));
    }

    Ok(Ok(()))
}

fn validate_link(link: &PublicLink) -> Option<&'static str> {
    let has_target = |url: &Option<String>, text: &Option<String>| {
        url.as_deref().is_some_and(|url| !url.trim().is_empty())
            || text.as_deref().is_some_and(|text| !text.trim().is_empty())
    };
    if !has_target(&link.url, &link.text)
        && !link
            .translations
            .values()
            .any(|translation| has_target(&translation.url, &translation.text))
    {
        return Some("Links must have an address or a text");
    }
    link.url
        .iter()
        .chain(link.translations.values().filter_map(|t| t.url.as_ref()))
        .any(|url| !is_valid_link_url(url))
        .then_some("Link addresses must use https, http or mailto")
}

fn is_valid_link_url(url: &str) -> bool {
    url.trim().is_empty()
        || (url.split_once(':').is_some_and(|(scheme, rest)| {
            LINK_SCHEMES
                .iter()
                .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
                && !rest.is_empty()
        }) && !url
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' '))
}

fn invalid(target: &BrandTarget, property: Property) -> SetError<Property> {
    SetError::invalid_properties().with_property(brand_property(target, property))
}

fn brand_property(target: &BrandTarget, property: Property) -> InvalidProperty<Property> {
    match target.parent {
        Some(parent) => InvalidProperty::from((parent, property)),
        None => InvalidProperty::from(property),
    }
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
const BRAND_FIELDS: [BrandField; 13] = [
    BrandField::DisplayName,
    BrandField::Logo,
    BrandField::LogoDark,
    BrandField::Icon,
    BrandField::AccentColor,
    BrandField::AccentColorDark,
    BrandField::Font,
    BrandField::Corners,
    BrandField::ColorScheme,
    BrandField::FooterText,
    BrandField::Links,
    BrandField::CookieNotice,
    BrandField::HidePoweredBy,
];

#[cfg(feature = "enterprise")]
fn field_property(field: BrandField) -> Property {
    match field {
        BrandField::DisplayName => Property::DisplayName,
        BrandField::Logo => Property::Logo,
        BrandField::LogoDark => Property::LogoDark,
        BrandField::Icon => Property::Icon,
        BrandField::AccentColor => Property::AccentColor,
        BrandField::AccentColorDark => Property::AccentColorDark,
        BrandField::Font => Property::Font,
        BrandField::Corners => Property::Corners,
        BrandField::ColorScheme => Property::ColorScheme,
        BrandField::FooterText => Property::FooterText,
        BrandField::Links => Property::Links,
        BrandField::CookieNotice => Property::CookieNotice,
        BrandField::HidePoweredBy => Property::HidePoweredBy,
    }
}

#[cfg(feature = "enterprise")]
fn field_changed(field: BrandField, brand: &Brand, old: Option<&Brand>) -> bool {
    fn differs<T: PartialEq + Default>(new: &T, old: Option<&T>) -> bool {
        match old {
            Some(old) => old != new,
            None => *new != T::default(),
        }
    }

    match field {
        BrandField::DisplayName => {
            differs(&brand.display_name, old.map(|old| &old.display_name))
                || text_changed(brand, old, |text| &text.display_name)
        }
        BrandField::Logo => differs(&brand.logo, old.map(|old| &old.logo)),
        BrandField::LogoDark => differs(&brand.logo_dark, old.map(|old| &old.logo_dark)),
        BrandField::Icon => differs(&brand.icon, old.map(|old| &old.icon)),
        BrandField::AccentColor => differs(&brand.accent_color, old.map(|old| &old.accent_color)),
        BrandField::AccentColorDark => differs(
            &brand.accent_color_dark,
            old.map(|old| &old.accent_color_dark),
        ),
        BrandField::Font => differs(&brand.font, old.map(|old| &old.font)),
        BrandField::Corners => differs(&brand.corners, old.map(|old| &old.corners)),
        BrandField::ColorScheme => differs(&brand.color_scheme, old.map(|old| &old.color_scheme)),
        BrandField::FooterText => {
            differs(&brand.footer_text, old.map(|old| &old.footer_text))
                || text_changed(brand, old, |text| &text.footer_text)
        }
        BrandField::Links => old.map_or(!brand.links.is_empty(), |old| old.links != brand.links),
        BrandField::CookieNotice => {
            differs(&brand.cookie_notice, old.map(|old| &old.cookie_notice))
                || text_changed(brand, old, |text| &text.cookie_notice)
        }
        BrandField::HidePoweredBy => {
            differs(&brand.hide_powered_by, old.map(|old| &old.hide_powered_by))
        }
    }
}

#[cfg(feature = "enterprise")]
fn text_changed(
    brand: &Brand,
    old: Option<&Brand>,
    field: fn(&BrandText) -> &Option<String>,
) -> bool {
    let translated = |translations: &VecMap<Locale, BrandText>| {
        translations
            .values()
            .filter(|text| field(text).is_some())
            .count()
    };
    match old {
        Some(old) => {
            translated(&brand.translations) != translated(&old.translations)
                || brand.translations.iter().any(|(locale, text)| {
                    field(text).is_some()
                        && old
                            .translations
                            .get(locale)
                            .is_none_or(|old_text| field(old_text) != field(text))
                })
        }
        None => translated(&brand.translations) > 0,
    }
}
// SPDX-SnippetEnd

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/jmap/src/registry/mapping/branding/tests.rs"]
mod tests;
