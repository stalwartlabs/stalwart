/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::Scheduler;
use crate::{
    api::{ApiError, ApiResult, Ctx},
    objects::Loaded,
};
use registry::schema::{
    prelude::{ObjectType, Property},
    structs::{BookingPage, BookingProfile, Domain, Poll},
};
use store::{U32_LEN, registry::RegistryQuery, write::key::KeySerializer};
use trc::AddContext;
use types::id::Id;

pub(crate) const LINK_ID_LEN: usize = 16;

pub(crate) struct Site {
    pub domain_id: u32,
    pub domain_name: String,
    pub short: bool,
}

pub(crate) struct ResolvedProfile {
    pub site: Site,
    pub profile: Loaded<BookingProfile>,
    pub canonical: bool,
}

pub(crate) struct ResolvedPage {
    pub profile: ResolvedProfile,
    pub page: Loaded<BookingPage>,
}

pub(crate) enum ResolvedBooking {
    Profile(Box<ResolvedProfile>),
    Page(Box<ResolvedPage>),
}

impl Scheduler<'_> {
    async fn path_site<'x>(
        &self,
        ctx: &Ctx<'_>,
        segments: &mut impl Iterator<Item = &'x str>,
    ) -> ApiResult<Site> {
        if let Some(domain_id) = self.public_hostname_domain(ctx.host).await? {
            let domain = self
                .domain_by_id(domain_id)
                .await?
                .ok_or(ApiError::NotAvailable)?;
            return Ok(Site {
                domain_id,
                domain_name: domain.name().to_string(),
                short: true,
            });
        }
        let name = segments.next().ok_or(ApiError::NotAvailable)?;
        let domain = self.domain(name).await?.ok_or(ApiError::NotAvailable)?;
        Ok(Site {
            domain_id: domain.id,
            domain_name: domain.name().to_string(),
            short: false,
        })
    }

    pub(crate) async fn resolve_booking_path(
        &self,
        ctx: &Ctx<'_>,
        path: &str,
    ) -> ApiResult<ResolvedBooking> {
        if !self.core.groupware.scheduling.booking.enable {
            return Err(ApiError::Disabled);
        }
        let mut segments = path_segments(path, "book")?;
        let site = self.path_site(ctx, &mut segments).await?;
        let profile_slug = segments.next().ok_or(ApiError::NotAvailable)?;
        let page_slug = segments.next();
        if segments.next().is_some() {
            return Err(ApiError::NotAvailable);
        }
        let profile = self.profile_by_slug(&site, profile_slug, ctx.now).await?;
        let Some(page_slug) = page_slug else {
            return Ok(ResolvedBooking::Profile(Box::new(profile)));
        };
        let page_id = self
            .registry()
            .primary_key(
                None,
                Property::BookingPageSlug,
                composite_key(
                    &page_slug.to_ascii_lowercase(),
                    profile.profile.id.document_id(),
                ),
            )
            .await?
            .ok_or(ApiError::NotAvailable)?;
        if page_id.object() != ObjectType::BookingPage {
            return Err(ApiError::NotAvailable);
        }
        let page = self
            .load::<BookingPage>(page_id.id())
            .await?
            .filter(|page| !page.object.is_template)
            .ok_or(ApiError::NotAvailable)?;
        Ok(ResolvedBooking::Page(Box::new(ResolvedPage {
            profile,
            page,
        })))
    }

    async fn profile_by_slug(
        &self,
        site: &Site,
        slug: &str,
        now: u64,
    ) -> ApiResult<ResolvedProfile> {
        let slug = slug.to_ascii_lowercase();
        if let Some(id) = self
            .registry()
            .primary_key(
                None,
                Property::BookingSlug,
                composite_key(&slug, site.domain_id),
            )
            .await?
            .filter(|id| id.object() == ObjectType::BookingProfile)
        {
            let profile = self
                .load::<BookingProfile>(id.id())
                .await?
                .filter(|profile| profile.object.enable)
                .ok_or(ApiError::NotAvailable)?;
            return Ok(ResolvedProfile {
                site: Site {
                    domain_id: site.domain_id,
                    domain_name: site.domain_name.clone(),
                    short: site.short,
                },
                profile,
                canonical: true,
            });
        }

        let grace = self.core.groupware.scheduling.booking.slug_grace_period;
        let ids = self
            .registry()
            .query::<Vec<Id>>(
                RegistryQuery::new(ObjectType::BookingProfile)
                    .equal(Property::PreviousSlugs, slug.as_str())
                    .equal(Property::DomainId, u64::from(site.domain_id)),
            )
            .await?;
        for id in ids {
            if let Some(profile) = self.load::<BookingProfile>(id).await?
                && profile.object.enable
                && profile.object.previous_slugs.contains(&slug)
                && profile.object.slug_changed_at.is_some_and(|changed| {
                    u64::try_from(changed.timestamp())
                        .unwrap_or_default()
                        .saturating_add(grace)
                        > now
                })
            {
                return Ok(ResolvedProfile {
                    site: Site {
                        domain_id: site.domain_id,
                        domain_name: site.domain_name.clone(),
                        short: site.short,
                    },
                    profile,
                    canonical: false,
                });
            }
        }
        Err(ApiError::NotAvailable)
    }

    pub(crate) async fn resolve_poll_path(
        &self,
        ctx: &Ctx<'_>,
        path: &str,
    ) -> ApiResult<Loaded<Poll>> {
        if !self.core.groupware.scheduling.poll.enable {
            return Err(ApiError::Disabled);
        }
        let mut segments = path_segments(path, "poll")?;
        let first = segments.next().ok_or(ApiError::NotAvailable)?;
        let second = segments.next();
        if segments.next().is_some() {
            return Err(ApiError::NotAvailable);
        }
        if second.is_none() && is_link_id(first) {
            let poll = self.poll_by_link_id(first).await?;
            if let Some(domain_id) = self.public_hostname_domain(ctx.host).await?
                && domain_id != poll.object.domain_id.document_id()
            {
                return Err(ApiError::NotAvailable);
            }
            return Ok(poll);
        }
        let mut segments = std::iter::once(first).chain(second);
        let site = self.path_site(ctx, &mut segments).await?;
        let slug = segments.next().ok_or(ApiError::NotAvailable)?;
        if segments.next().is_some() {
            return Err(ApiError::NotAvailable);
        }
        let id = self
            .registry()
            .primary_key(
                None,
                Property::PollSlug,
                composite_key(&slug.to_ascii_lowercase(), site.domain_id),
            )
            .await?
            .filter(|id| id.object() == ObjectType::Poll)
            .ok_or(ApiError::NotAvailable)?;
        self.load::<Poll>(id.id())
            .await?
            .ok_or(ApiError::NotAvailable)
    }

    pub(crate) async fn poll_by_link_id(&self, link_id: &str) -> ApiResult<Loaded<Poll>> {
        let id = self
            .registry()
            .primary_key(
                ObjectType::Poll.into(),
                Property::LinkId,
                link_id.as_bytes().to_vec(),
            )
            .await?
            .ok_or(ApiError::NotAvailable)?;
        self.load::<Poll>(id.id())
            .await?
            .ok_or(ApiError::NotAvailable)
    }

    pub(crate) async fn site_for(&self, domain_id: u32, host: &str) -> trc::Result<Option<Site>> {
        let Some(domain) = self.domain_by_id(domain_id).await? else {
            return Ok(None);
        };
        Ok(Some(Site {
            domain_id,
            domain_name: domain.name().to_string(),
            short: self.public_hostname_domain(host).await? == Some(domain_id),
        }))
    }

    pub(crate) async fn email_site(&self, domain_id: u32) -> trc::Result<Option<(String, Site)>> {
        let Some(domain) = self.domain_by_id(domain_id).await? else {
            return Ok(None);
        };
        let public_hostname = self
            .registry()
            .object::<Domain>(Id::from(domain_id))
            .await
            .caused_by(trc::location!())?
            .and_then(|domain| domain.public_hostname)
            .filter(|hostname| !hostname.is_empty());
        let (base_url, short) = match public_hostname {
            Some(hostname) => (format!("https://{hostname}"), true),
            None => (self.core.groupware.scheduling.public_url.clone(), false),
        };
        Ok(Some((
            base_url,
            Site {
                domain_id,
                domain_name: domain.name().to_string(),
                short,
            },
        )))
    }
}

impl Site {
    pub fn profile_path(&self, profile_slug: &str) -> String {
        if self.short {
            format!("/book/{profile_slug}")
        } else {
            format!("/book/{}/{profile_slug}", self.domain_name)
        }
    }

    pub fn page_path(&self, profile_slug: &str, page_slug: &str) -> String {
        if self.short {
            format!("/book/{profile_slug}/{page_slug}")
        } else {
            format!("/book/{}/{profile_slug}/{page_slug}", self.domain_name)
        }
    }

    pub fn poll_path(&self, slug: &str) -> String {
        if self.short {
            format!("/poll/{slug}")
        } else {
            format!("/poll/{}/{slug}", self.domain_name)
        }
    }

    pub fn poll_url(&self, base_url: &str, poll: &Poll) -> String {
        match poll.slug.as_deref() {
            Some(slug) => format!("{base_url}{}", self.poll_path(slug)),
            None => format!("{base_url}/poll/{}", poll.link_id),
        }
    }
}

pub(crate) fn path_segments<'x>(
    path: &'x str,
    root: &str,
) -> ApiResult<impl Iterator<Item = &'x str>> {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let mut segments = path.split('/').filter(|segment| !segment.is_empty());
    if segments.next() == Some(root) {
        Ok(segments)
    } else {
        Err(ApiError::NotAvailable)
    }
}

pub(crate) fn is_link_id(value: &str) -> bool {
    value.len() == LINK_ID_LEN
        && value
            .bytes()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
}

pub(crate) fn composite_key(slug: &str, scope: u32) -> Vec<u8> {
    KeySerializer::new(slug.len() + U32_LEN)
        .write(slug.as_bytes())
        .write(scope)
        .finalize()
}
