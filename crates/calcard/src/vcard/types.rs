/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::common::iana::iana_names;

use super::*;

iana_names!(VCardProperty, ArchivedVCardProperty {
    "BEGIN" => Begin,
    "END" => End,
    "SOURCE" => Source,
    "KIND" => Kind,
    "XML" => Xml,
    "FN" => Fn,
    "N" => N,
    "NICKNAME" => Nickname,
    "PHOTO" => Photo,
    "BDAY" => Bday,
    "ANNIVERSARY" => Anniversary,
    "GENDER" => Gender,
    "ADR" => Adr,
    "TEL" => Tel,
    "EMAIL" => Email,
    "IMPP" => Impp,
    "LANG" => Lang,
    "TZ" => Tz,
    "GEO" => Geo,
    "TITLE" => Title,
    "ROLE" => Role,
    "LOGO" => Logo,
    "ORG" => Org,
    "MEMBER" => Member,
    "RELATED" => Related,
    "CATEGORIES" => Categories,
    "NOTE" => Note,
    "PRODID" => Prodid,
    "REV" => Rev,
    "SOUND" => Sound,
    "UID" => Uid,
    "CLIENTPIDMAP" => Clientpidmap,
    "URL" => Url,
    "VERSION" => Version,
    "KEY" => Key,
    "FBURL" => Fburl,
    "CALADRURI" => Caladruri,
    "CALURI" => Caluri,
    "BIRTHPLACE" => Birthplace,
    "DEATHPLACE" => Deathplace,
    "DEATHDATE" => Deathdate,
    "EXPERTISE" => Expertise,
    "HOBBY" => Hobby,
    "INTEREST" => Interest,
    "ORG-DIRECTORY" => OrgDirectory,
    "CONTACT-URI" => ContactUri,
    "CREATED" => Created,
    "GRAMGENDER" => Gramgender,
    "LANGUAGE" => Language,
    "PRONOUNS" => Pronouns,
    "SOCIALPROFILE" => Socialprofile,
    "JSPROP" => Jsprop,
    ..Other
});

pub(crate) const LEGACY_N_COMPONENTS: usize = 5;
pub(crate) const LEGACY_ADR_COMPONENTS: usize = 7;

macro_rules! default_types {
    ($property:ident) => {
        impl $property {
            pub(crate) fn default_types(&self) -> (ValueType, ValueSeparator) {
                match self {
                    $property::Source
                    | $property::Photo
                    | $property::Impp
                    | $property::Geo
                    | $property::Logo
                    | $property::Member
                    | $property::Related
                    | $property::Sound
                    | $property::Uid
                    | $property::Url
                    | $property::Key
                    | $property::Fburl
                    | $property::Caladruri
                    | $property::Caluri
                    | $property::OrgDirectory
                    | $property::ContactUri
                    | $property::Socialprofile => {
                        (ValueType::Vcard(VCardValueType::Uri), ValueSeparator::None)
                    }
                    $property::Kind => (ValueType::Kind, ValueSeparator::None),
                    $property::Xml
                    | $property::Fn
                    | $property::Tel
                    | $property::Email
                    | $property::Lang
                    | $property::Title
                    | $property::Role
                    | $property::Note
                    | $property::Prodid
                    | $property::Version
                    | $property::Birthplace
                    | $property::Deathplace
                    | $property::Expertise
                    | $property::Hobby
                    | $property::Interest
                    | $property::Pronouns
                    | $property::Jsprop
                    | $property::Other(_) => {
                        (ValueType::Vcard(VCardValueType::Text), ValueSeparator::None)
                    }
                    $property::N | $property::Adr => (
                        ValueType::Vcard(VCardValueType::Text),
                        ValueSeparator::SemicolonAndComma,
                    ),
                    $property::Nickname | $property::Categories => (
                        ValueType::Vcard(VCardValueType::Text),
                        ValueSeparator::Comma,
                    ),
                    $property::Bday | $property::Anniversary | $property::Deathdate => (
                        ValueType::Vcard(VCardValueType::DateAndOrTime),
                        ValueSeparator::None,
                    ),
                    $property::Gender => (ValueType::Sex, ValueSeparator::Semicolon),
                    $property::Tz => (
                        ValueType::Vcard(VCardValueType::UtcOffset),
                        ValueSeparator::None,
                    ),
                    $property::Org | $property::Clientpidmap => (
                        ValueType::Vcard(VCardValueType::Text),
                        ValueSeparator::Semicolon,
                    ),
                    $property::Rev | $property::Created => (
                        ValueType::Vcard(VCardValueType::Timestamp),
                        ValueSeparator::None,
                    ),
                    $property::Gramgender => (ValueType::GramGender, ValueSeparator::None),
                    $property::Language => (
                        ValueType::Vcard(VCardValueType::LanguageTag),
                        ValueSeparator::None,
                    ),
                    $property::Begin | $property::End => {
                        (ValueType::Vcard(VCardValueType::Text), ValueSeparator::Skip)
                    }
                }
            }
        }
    };
}

default_types!(VCardProperty);
#[cfg(feature = "rkyv")]
default_types!(ArchivedVCardProperty);

impl Eq for VCardValue {}

iana_names!(VCardValueType, ArchivedVCardValueType {
    "BOOLEAN" => Boolean,
    "DATE" => Date,
    "DATE-AND-OR-TIME" => DateAndOrTime,
    "DATE-TIME" => DateTime,
    "FLOAT" => Float,
    "INTEGER" => Integer,
    "LANGUAGE-TAG" => LanguageTag,
    "TEXT" => Text,
    "TIME" => Time,
    "TIMESTAMP" => Timestamp,
    "URI" => Uri,
    "UTC-OFFSET" => UtcOffset,
});

iana_names!(VCardLevel, ArchivedVCardLevel {
    "BEGINNER" => Beginner,
    "AVERAGE" => Average,
    "EXPERT" => Expert,
    "HIGH" => High,
    "MEDIUM" => Medium,
    "LOW" => Low,
});

iana_names!(VCardPhonetic, ArchivedVCardPhonetic {
    "IPA" => Ipa,
    "JYUT" => Jyut,
    "PINY" => Piny,
    "SCRIPT" => Script,
});

iana_names!(VCardType, ArchivedVCardType {
    "WORK" => Work,
    "HOME" => Home,
    "BILLING" => Billing,
    "DELIVERY" => Delivery,
    "CONTACT" => Contact,
    "ACQUAINTANCE" => Acquaintance,
    "FRIEND" => Friend,
    "MET" => Met,
    "CO-WORKER" => CoWorker,
    "COLLEAGUE" => Colleague,
    "CO-RESIDENT" => CoResident,
    "NEIGHBOR" => Neighbor,
    "CHILD" => Child,
    "PARENT" => Parent,
    "SIBLING" => Sibling,
    "SPOUSE" => Spouse,
    "KIN" => Kin,
    "MUSE" => Muse,
    "CRUSH" => Crush,
    "DATE" => Date,
    "SWEETHEART" => Sweetheart,
    "ME" => Me,
    "AGENT" => Agent,
    "EMERGENCY" => Emergency,
    "TEXT" => Text,
    "VOICE" => Voice,
    "FAX" => Fax,
    "CELL" => Cell,
    "VIDEO" => Video,
    "PAGER" => Pager,
    "TEXTPHONE" => Textphone,
    "MAIN-NUMBER" => MainNumber,
});

iana_names!(VCardGramGender, ArchivedVCardGramGender {
    "ANIMATE" => Animate,
    "COMMON" => Common,
    "FEMININE" => Feminine,
    "INANIMATE" => Inanimate,
    "MASCULINE" => Masculine,
    "NEUTER" => Neuter,
});

iana_names!(VCardSex, ArchivedVCardSex {
    "M" => Male,
    "F" => Female,
    "O" => Other,
    "N" => NoneOrNotApplicable,
    "U" => Unknown,
});

iana_names!(VCardKind, ArchivedVCardKind {
    "INDIVIDUAL" => Individual,
    "GROUP" => Group,
    "ORG" => Org,
    "LOCATION" => Location,
    "APPLICATION" => Application,
    "DEVICE" => Device,
});

iana_names!(VCardParameterName, ArchivedVCardParameterName {
    "LANGUAGE" => Language,
    "VALUE" => Value,
    "PREF" => Pref,
    "ALTID" => Altid,
    "PID" => Pid,
    "TYPE" => Type,
    "MEDIATYPE" => Mediatype,
    "CALSCALE" => Calscale,
    "SORT-AS" => SortAs,
    "GEO" => Geo,
    "TZ" => Tz,
    "INDEX" => Index,
    "LEVEL" => Level,
    "GROUP" => Group,
    "CC" => Cc,
    "AUTHOR" => Author,
    "AUTHOR-NAME" => AuthorName,
    "CREATED" => Created,
    "DERIVED" => Derived,
    "LABEL" => Label,
    "PHONETIC" => Phonetic,
    "PROP-ID" => PropId,
    "SCRIPT" => Script,
    "SERVICE-TYPE" => ServiceType,
    "USERNAME" => Username,
    "JSPTR" => Jsptr,
    "JSCOMPS" => Jscomps,
    ..Other
});

impl VCardParameterName {
    pub fn try_parse(input: &[u8]) -> Option<Self> {
        <Self as IanaParse>::parse(input)
    }

    pub fn parse(input: &str) -> Self {
        Self::try_parse(input.as_bytes()).unwrap_or_else(|| VCardParameterName::Other(input.into()))
    }
}

impl VCardVersion {
    pub fn try_parse(input: &str) -> Option<Self> {
        hashify::map!(input.as_bytes(), VCardVersion,
            b"4.0" => VCardVersion::V4_0,
            b"3.0" => VCardVersion::V3_0,
            b"2.1" => VCardVersion::V2_1,
            b"2.0" => VCardVersion::V2_0,
        )
        .copied()
    }
}
