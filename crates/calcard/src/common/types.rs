/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    iana::iana_names,
    timezone::{Tz, ZonedDateTime},
    *,
};
use jiff::Timestamp;

#[cfg(feature = "jmap")]
impl CalendarScale {
    pub(crate) fn as_js_str(&self) -> &'static str {
        match self {
            CalendarScale::Gregorian => "gregorian",
            CalendarScale::Chinese => "chinese",
            CalendarScale::IslamicCivil => "islamic-civil",
            CalendarScale::Hebrew => "hebrew",
            CalendarScale::Ethiopic => "ethiopic",
        }
    }
}

iana_names!(CalendarScale, ArchivedCalendarScale {
    "GREGORIAN" => Gregorian,
    "CHINESE" => Chinese,
    "ISLAMIC-CIVIL" => IslamicCivil,
    "HEBREW" => Hebrew,
    "ETHIOPIC" => Ethiopic,
});

impl Encoding {
    pub fn parse(value: &[u8]) -> Option<Self> {
        hashify::map_ignore_case!(value, Encoding,
            b"QUOTED-PRINTABLE" => Encoding::QuotedPrintable,
            b"BASE64" => Encoding::Base64,
            b"Q" => Encoding::QuotedPrintable,
            b"B" => Encoding::Base64,
        )
        .copied()
    }
}

impl PartialDateTime {
    pub fn now() -> Self {
        Self::from_utc_timestamp(Timestamp::now().as_second())
    }

    pub fn from_utc_timestamp(value: i64) -> Self {
        let dt = DateTime::from_timestamp(value);

        PartialDateTime {
            year: dt.year.into(),
            month: dt.month.into(),
            day: dt.day.into(),
            hour: dt.hour.into(),
            minute: dt.minute.into(),
            second: dt.second.into(),
            tz_hour: dt.tz_hour.into(),
            tz_minute: dt.tz_minute.into(),
            tz_minus: false,
        }
    }

    pub fn from_date_timestamp(value: i64) -> Self {
        let dt = DateTime::from_timestamp(value);

        PartialDateTime {
            year: dt.year.into(),
            month: dt.month.into(),
            day: dt.day.into(),
            ..Default::default()
        }
    }

    pub fn from_naive_timestamp(value: i64) -> Self {
        let dt = DateTime::from_timestamp(value);

        PartialDateTime {
            year: dt.year.into(),
            month: dt.month.into(),
            day: dt.day.into(),
            hour: dt.hour.into(),
            minute: dt.minute.into(),
            second: dt.second.into(),
            ..Default::default()
        }
    }
}

macro_rules! partial_date_time {
    ($date:ident) => {
        impl $date {
            pub fn to_date_time(&self) -> Option<DateTimeResult> {
                let mut dt = DateTimeResult {
                    date_time: civil::DateTime::new(
                        i16::try_from(self.year.as_ref()?.to_native()).ok()?,
                        i8::try_from(*self.month.as_ref()?).ok()?,
                        i8::try_from(*self.day.as_ref()?).ok()?,
                        i8::try_from(self.hour.unwrap_or(0)).ok()?,
                        i8::try_from(self.minute.unwrap_or(0)).ok()?,
                        i8::try_from(self.second.unwrap_or(0)).ok()?,
                        0,
                    )
                    .ok()?,
                    offset: None,
                };
                if let Some(tz_hour) = self.tz_hour.as_ref() {
                    let secs = (i32::from(*tz_hour) * 3600)
                        + (i32::from(self.tz_minute.unwrap_or(0)) * 60);
                    if i64::from(secs) >= timezone::SECONDS_PER_DAY {
                        return None;
                    }
                    dt.offset =
                        Some(Offset::from_seconds(if self.tz_minus { -secs } else { secs }).ok()?);
                }
                Some(dt)
            }

            pub fn to_date_time_with_tz(&self, tz: Tz) -> Option<ZonedDateTime> {
                self.to_date_time()
                    .and_then(|dt| dt.to_date_time_with_tz(tz))
            }

            #[inline(always)]
            pub fn has_date(&self) -> bool {
                self.year.is_some() && self.month.is_some() && self.day.is_some()
            }

            #[inline(always)]
            pub fn has_time(&self) -> bool {
                self.hour.is_some() && self.minute.is_some()
            }

            #[inline(always)]
            pub fn has_zone(&self) -> bool {
                self.tz_hour.is_some()
            }

            #[inline(always)]
            pub fn has_date_and_time(&self) -> bool {
                self.has_date() && self.has_time()
            }
        }
    };
}

partial_date_time!(PartialDateTime);
#[cfg(feature = "rkyv")]
partial_date_time!(ArchivedPartialDateTime);

#[cfg(feature = "rkyv")]
impl From<&ArchivedPartialDateTime> for PartialDateTime {
    fn from(date: &ArchivedPartialDateTime) -> Self {
        PartialDateTime {
            year: date.year.as_ref().map(|year| year.to_native()),
            month: date.month.as_ref().copied(),
            day: date.day.as_ref().copied(),
            hour: date.hour.as_ref().copied(),
            minute: date.minute.as_ref().copied(),
            second: date.second.as_ref().copied(),
            tz_hour: date.tz_hour.as_ref().copied(),
            tz_minute: date.tz_minute.as_ref().copied(),
            tz_minus: date.tz_minus,
        }
    }
}

iana_names!(LinkRelation, ArchivedLinkRelation {
    "about" => About,
    "acl" => Acl,
    "alternate" => Alternate,
    "amphtml" => Amphtml,
    "api-catalog" => ApiCatalog,
    "appendix" => Appendix,
    "apple-touch-icon" => AppleTouchIcon,
    "apple-touch-startup-image" => AppleTouchStartupImage,
    "archives" => Archives,
    "author" => Author,
    "blocked-by" => BlockedBy,
    "bookmark" => Bookmark,
    "c2pa-manifest" => C2paManifest,
    "canonical" => Canonical,
    "chapter" => Chapter,
    "cite-as" => CiteAs,
    "collection" => Collection,
    "compression-dictionary" => CompressionDictionary,
    "contents" => Contents,
    "convertedfrom" => Convertedfrom,
    "copyright" => Copyright,
    "create-form" => CreateForm,
    "current" => Current,
    "deprecation" => Deprecation,
    "describedby" => Describedby,
    "describes" => Describes,
    "disclosure" => Disclosure,
    "dns-prefetch" => DnsPrefetch,
    "duplicate" => Duplicate,
    "edit" => Edit,
    "edit-form" => EditForm,
    "edit-media" => EditMedia,
    "enclosure" => Enclosure,
    "external" => External,
    "first" => First,
    "geofeed" => Geofeed,
    "glossary" => Glossary,
    "help" => Help,
    "hosts" => Hosts,
    "hub" => Hub,
    "ice-server" => IceServer,
    "icon" => Icon,
    "index" => Index,
    "intervalafter" => Intervalafter,
    "intervalbefore" => Intervalbefore,
    "intervalcontains" => Intervalcontains,
    "intervaldisjoint" => Intervaldisjoint,
    "intervalduring" => Intervalduring,
    "intervalequals" => Intervalequals,
    "intervalfinishedby" => Intervalfinishedby,
    "intervalfinishes" => Intervalfinishes,
    "intervalin" => Intervalin,
    "intervalmeets" => Intervalmeets,
    "intervalmetby" => Intervalmetby,
    "intervaloverlappedby" => Intervaloverlappedby,
    "intervaloverlaps" => Intervaloverlaps,
    "intervalstartedby" => Intervalstartedby,
    "intervalstarts" => Intervalstarts,
    "item" => Item,
    "last" => Last,
    "latest-version" => LatestVersion,
    "license" => License,
    "linkset" => Linkset,
    "lrdd" => Lrdd,
    "manifest" => Manifest,
    "mask-icon" => MaskIcon,
    "me" => Me,
    "media-feed" => MediaFeed,
    "memento" => Memento,
    "micropub" => Micropub,
    "modulepreload" => Modulepreload,
    "monitor" => Monitor,
    "monitor-group" => MonitorGroup,
    "next" => Next,
    "next-archive" => NextArchive,
    "nofollow" => Nofollow,
    "noopener" => Noopener,
    "noreferrer" => Noreferrer,
    "opener" => Opener,
    "openid2.local_id" => Openid2LocalId,
    "openid2.provider" => Openid2Provider,
    "original" => Original,
    "p3pv1" => P3pv1,
    "payment" => Payment,
    "pingback" => Pingback,
    "preconnect" => Preconnect,
    "predecessor-version" => PredecessorVersion,
    "prefetch" => Prefetch,
    "preload" => Preload,
    "prerender" => Prerender,
    "prev" => Prev,
    "preview" => Preview,
    "previous" => Previous,
    "prev-archive" => PrevArchive,
    "privacy-policy" => PrivacyPolicy,
    "profile" => Profile,
    "publication" => Publication,
    "rdap-active" => RdapActive,
    "rdap-bottom" => RdapBottom,
    "rdap-down" => RdapDown,
    "rdap-top" => RdapTop,
    "rdap-up" => RdapUp,
    "related" => Related,
    "restconf" => Restconf,
    "replies" => Replies,
    "ruleinput" => Ruleinput,
    "search" => Search,
    "section" => Section,
    "self" => Self_,
    "service" => Service,
    "service-desc" => ServiceDesc,
    "service-doc" => ServiceDoc,
    "service-meta" => ServiceMeta,
    "sip-trunking-capability" => SipTrunkingCapability,
    "sponsored" => Sponsored,
    "start" => Start,
    "status" => Status,
    "stylesheet" => Stylesheet,
    "subsection" => Subsection,
    "successor-version" => SuccessorVersion,
    "sunset" => Sunset,
    "tag" => Tag,
    "terms-of-service" => TermsOfService,
    "timegate" => Timegate,
    "timemap" => Timemap,
    "type" => Type,
    "ugc" => Ugc,
    "up" => Up,
    "version-history" => VersionHistory,
    "via" => Via,
    "webmention" => Webmention,
    "working-copy" => WorkingCopy,
    "working-copy-of" => WorkingCopyOf,
});
