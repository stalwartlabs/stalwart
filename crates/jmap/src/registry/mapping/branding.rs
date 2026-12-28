/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::set::SetFailure,
    registry::{
        mapping::ObjectResponse,
        prepare::{PrepareContext, PrepareObject, PrepareResult},
    },
};
use common::{Server, brand::BrandLevel};
use jmap_proto::error::set::{InvalidProperty, SetError};
use registry::schema::{
    prelude::Property,
    structs::{Brand, Branding, PublicLink},
};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use common::{
    brand::color::{DARK_BACKGROUND, LIGHT_BACKGROUND, validate_accent},
    brand::{BrandKey, split_managed_brand},
    enterprise::brand::BrandFields,
    enterprise::brand::image::{ImageKind, validate_image},
};
#[cfg(feature = "enterprise")]
use registry::schema::{
    enums::{BrandField, Locale, Permission},
    structs::{BrandText, Permissions, Tenant},
};
#[cfg(feature = "enterprise")]
use trc::AddContext;
#[cfg(feature = "enterprise")]
use utils::{
    map::vec_map::VecMap,
    outbound::{OutboundPolicy, OutboundTarget},
};
// SPDX-SnippetEnd

pub(crate) struct BrandTarget {
    pub parent: Option<Property>,
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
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
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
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

trait LinkProblem {
    fn problem(&self) -> Option<&'static str>;
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
trait BrandFieldChange {
    fn property(&self) -> Property;

    fn is_changed(&self, brand: &Brand, old: Option<&Brand>) -> bool;
}

#[cfg(feature = "enterprise")]
trait BrandTexts {
    fn text_changed(&self, old: Option<&Self>, field: fn(&BrandText) -> &Option<String>) -> bool;
}

#[cfg(feature = "enterprise")]
trait ImpersonateGrant {
    fn grants_impersonate(&self) -> bool;
}
// SPDX-SnippetEnd

impl PrepareObject for Branding {
    async fn prepare(&mut self, old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        BrandTarget {
            parent: None,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            locks: BrandLocks::None,
            #[cfg(feature = "enterprise")]
            own_locks: OwnLocks::default(),
            #[cfg(feature = "enterprise")]
            policy: cx.outbound_policy,
            // SPDX-SnippetEnd
        }
        .check(
            cx.server,
            &BrandLevel::global(self.clone()).brand,
            old.map(|old| BrandLevel::global(old.clone()).brand)
                .as_ref(),
        )
        .await?;
        Ok(ObjectResponse::default())
    }
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
impl PrepareObject for Tenant {
    async fn prepare(&mut self, old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        if self.grants_impersonate() && !old.is_some_and(Tenant::grants_impersonate) {
            return Err(SetError::invalid_property(
                Property::Permissions,
                "The impersonate permission is reserved for server administrators",
            )
            .into());
        }
        let old = old.map(|old| &old.branding);
        if old.is_some_and(|old| *old == self.branding) {
            return Ok(ObjectResponse::default());
        }
        BrandTarget {
            parent: Some(Property::Branding),
            locks: BrandLocks::Unchanged(BrandKey::Global),
            own_locks: OwnLocks {
                new: BrandFields::default().with_locks(&self.branding.field_access),
                old: old.map_or_else(BrandFields::default, |old| {
                    BrandFields::default().with_locks(&old.field_access)
                }),
            },
            policy: OutboundPolicy::PublicOnly,
        }
        .check(
            cx.server,
            &split_managed_brand(self.branding.clone()).0,
            old.map(|old| split_managed_brand(old.clone()).0).as_ref(),
        )
        .await?;
        Ok(ObjectResponse::default())
    }
}

#[cfg(feature = "enterprise")]
impl ImpersonateGrant for Tenant {
    fn grants_impersonate(&self) -> bool {
        match &self.permissions {
            Permissions::Merge(list) | Permissions::Replace(list) => {
                list.enabled_permissions.contains(&Permission::Impersonate)
            }
            Permissions::Inherit => false,
        }
    }
}
// SPDX-SnippetEnd

impl BrandTarget {
    pub async fn check(
        &self,
        server: &Server,
        brand: &Brand,
        old: Option<&Brand>,
    ) -> Result<(), SetFailure<Property>> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        {
            let (key, lock_base) = match self.locks {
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
                            && (field.is_changed(brand, lock_base)
                                || self.own_locks.new.contains(field)
                                    != self.own_locks.old.contains(field))
                    })
                    .map(|field| self.property(field.property()))
                    .peekable();
                if conflicts.peek().is_some() {
                    return Err(if matches!(self.locks, BrandLocks::Moved(_)) {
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
                }
                .into());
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
                            .access_for(self.policy, OutboundTarget::Url(value)),
                    )
                {
                    return Err(self.invalid(property).with_description(err).into());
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
                    return Err(self.invalid(property).with_description(err).into());
                }
            }
        }
        // SPDX-SnippetEnd
        #[cfg(not(feature = "enterprise"))]
        let _ = server;

        if old.is_none_or(|old| old.links != brand.links)
            && let Some(err) = brand.links.iter().find_map(PublicLink::problem)
        {
            return Err(self.invalid(Property::Links).with_description(err).into());
        }

        Ok(())
    }

    fn invalid(&self, property: Property) -> SetError<Property> {
        SetError::invalid_properties().with_property(self.property(property))
    }

    fn property(&self, property: Property) -> InvalidProperty<Property> {
        match self.parent {
            Some(parent) => InvalidProperty::from((parent, property)),
            None => InvalidProperty::from(property),
        }
    }
}

impl LinkProblem for PublicLink {
    fn problem(&self) -> Option<&'static str> {
        let has_target = |url: &Option<String>, text: &Option<String>| {
            url.as_deref().is_some_and(|url| !url.trim().is_empty())
                || text.as_deref().is_some_and(|text| !text.trim().is_empty())
        };
        if !has_target(&self.url, &self.text)
            && !self
                .translations
                .values()
                .any(|translation| has_target(&translation.url, &translation.text))
        {
            return Some("Links must have an address or a text");
        }
        self.url
            .iter()
            .chain(self.translations.values().filter_map(|t| t.url.as_ref()))
            .any(|url| !is_valid_link_url(url))
            .then_some("Link addresses must use https, http or mailto")
    }
}

fn is_valid_link_url(url: &str) -> bool {
    url.trim().is_empty()
        || (url.split_once(':').is_some_and(|(scheme, rest)| {
            hashify::set_ignore_case!(scheme.as_bytes(), "https", "http", "mailto")
                && !rest.is_empty()
        }) && !url
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' '))
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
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
impl BrandFieldChange for BrandField {
    fn property(&self) -> Property {
        match self {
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

    fn is_changed(&self, brand: &Brand, old: Option<&Brand>) -> bool {
        fn differs<T: PartialEq + Default>(new: &T, old: Option<&T>) -> bool {
            match old {
                Some(old) => old != new,
                None => *new != T::default(),
            }
        }

        match self {
            BrandField::DisplayName => {
                differs(&brand.display_name, old.map(|old| &old.display_name))
                    || brand.text_changed(old, |text| &text.display_name)
            }
            BrandField::Logo => differs(&brand.logo, old.map(|old| &old.logo)),
            BrandField::LogoDark => differs(&brand.logo_dark, old.map(|old| &old.logo_dark)),
            BrandField::Icon => differs(&brand.icon, old.map(|old| &old.icon)),
            BrandField::AccentColor => {
                differs(&brand.accent_color, old.map(|old| &old.accent_color))
            }
            BrandField::AccentColorDark => differs(
                &brand.accent_color_dark,
                old.map(|old| &old.accent_color_dark),
            ),
            BrandField::Font => differs(&brand.font, old.map(|old| &old.font)),
            BrandField::Corners => differs(&brand.corners, old.map(|old| &old.corners)),
            BrandField::ColorScheme => {
                differs(&brand.color_scheme, old.map(|old| &old.color_scheme))
            }
            BrandField::FooterText => {
                differs(&brand.footer_text, old.map(|old| &old.footer_text))
                    || brand.text_changed(old, |text| &text.footer_text)
            }
            BrandField::Links => {
                old.map_or(!brand.links.is_empty(), |old| old.links != brand.links)
            }
            BrandField::CookieNotice => {
                differs(&brand.cookie_notice, old.map(|old| &old.cookie_notice))
                    || brand.text_changed(old, |text| &text.cookie_notice)
            }
            BrandField::HidePoweredBy => {
                differs(&brand.hide_powered_by, old.map(|old| &old.hide_powered_by))
            }
        }
    }
}

#[cfg(feature = "enterprise")]
impl BrandTexts for Brand {
    fn text_changed(&self, old: Option<&Self>, field: fn(&BrandText) -> &Option<String>) -> bool {
        let translated = |translations: &VecMap<Locale, BrandText>| {
            translations
                .values()
                .filter(|text| field(text).is_some())
                .count()
        };
        match old {
            Some(old) => {
                translated(&self.translations) != translated(&old.translations)
                    || self.translations.iter().any(|(locale, text)| {
                        field(text).is_some()
                            && old
                                .translations
                                .get(locale)
                                .is_none_or(|old_text| field(old_text) != field(text))
                    })
            }
            None => translated(&self.translations) > 0,
        }
    }
}
// SPDX-SnippetEnd

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/jmap/src/registry/mapping/branding/tests.rs"]
mod tests;
