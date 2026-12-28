/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    jscontact::{
        JSContactGrammaticalGender, JSContactKind, JSContactLevel, JSContactPhoneticSystem,
    },
    vcard::{VCardGramGender, VCardKind, VCardLevel, VCardPhonetic},
};

impl From<VCardKind> for JSContactKind {
    fn from(kind: VCardKind) -> Self {
        match kind {
            VCardKind::Application => JSContactKind::Application,
            VCardKind::Device => JSContactKind::Device,
            VCardKind::Group => JSContactKind::Group,
            VCardKind::Individual => JSContactKind::Individual,
            VCardKind::Location => JSContactKind::Location,
            VCardKind::Org => JSContactKind::Org,
        }
    }
}

impl TryFrom<JSContactKind> for VCardKind {
    type Error = JSContactKind;

    fn try_from(kind: JSContactKind) -> Result<Self, Self::Error> {
        match kind {
            JSContactKind::Application => Ok(VCardKind::Application),
            JSContactKind::Device => Ok(VCardKind::Device),
            JSContactKind::Group => Ok(VCardKind::Group),
            JSContactKind::Individual => Ok(VCardKind::Individual),
            JSContactKind::Location => Ok(VCardKind::Location),
            JSContactKind::Org => Ok(VCardKind::Org),
            other => Err(other),
        }
    }
}

impl From<VCardGramGender> for JSContactGrammaticalGender {
    fn from(gender: VCardGramGender) -> Self {
        match gender {
            VCardGramGender::Animate => JSContactGrammaticalGender::Animate,
            VCardGramGender::Common => JSContactGrammaticalGender::Common,
            VCardGramGender::Feminine => JSContactGrammaticalGender::Feminine,
            VCardGramGender::Inanimate => JSContactGrammaticalGender::Inanimate,
            VCardGramGender::Masculine => JSContactGrammaticalGender::Masculine,
            VCardGramGender::Neuter => JSContactGrammaticalGender::Neuter,
        }
    }
}

impl From<JSContactGrammaticalGender> for VCardGramGender {
    fn from(gender: JSContactGrammaticalGender) -> Self {
        match gender {
            JSContactGrammaticalGender::Animate => VCardGramGender::Animate,
            JSContactGrammaticalGender::Common => VCardGramGender::Common,
            JSContactGrammaticalGender::Feminine => VCardGramGender::Feminine,
            JSContactGrammaticalGender::Inanimate => VCardGramGender::Inanimate,
            JSContactGrammaticalGender::Masculine => VCardGramGender::Masculine,
            JSContactGrammaticalGender::Neuter => VCardGramGender::Neuter,
        }
    }
}

impl From<VCardPhonetic> for JSContactPhoneticSystem {
    fn from(system: VCardPhonetic) -> Self {
        match system {
            VCardPhonetic::Ipa => JSContactPhoneticSystem::Ipa,
            VCardPhonetic::Jyut => JSContactPhoneticSystem::Jyut,
            VCardPhonetic::Piny => JSContactPhoneticSystem::Piny,
            VCardPhonetic::Script => JSContactPhoneticSystem::Script,
        }
    }
}

impl From<JSContactPhoneticSystem> for VCardPhonetic {
    fn from(system: JSContactPhoneticSystem) -> Self {
        match system {
            JSContactPhoneticSystem::Ipa => VCardPhonetic::Ipa,
            JSContactPhoneticSystem::Jyut => VCardPhonetic::Jyut,
            JSContactPhoneticSystem::Piny => VCardPhonetic::Piny,
            JSContactPhoneticSystem::Script => VCardPhonetic::Script,
        }
    }
}

impl From<VCardLevel> for JSContactLevel {
    fn from(level: VCardLevel) -> Self {
        match level {
            VCardLevel::Beginner | VCardLevel::Low => JSContactLevel::Low,
            VCardLevel::Average | VCardLevel::Medium => JSContactLevel::Medium,
            VCardLevel::Expert | VCardLevel::High => JSContactLevel::High,
        }
    }
}

impl From<JSContactLevel> for VCardLevel {
    fn from(level: JSContactLevel) -> Self {
        match level {
            JSContactLevel::High => VCardLevel::High,
            JSContactLevel::Low => VCardLevel::Low,
            JSContactLevel::Medium => VCardLevel::Medium,
        }
    }
}
