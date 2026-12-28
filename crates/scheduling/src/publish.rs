/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod feed;
mod tag;

pub use feed::{CalendarFeed, FeedBody, FeedChunks};
pub use tag::FeedTag;

use crate::{
    Scheduler,
    api::guard::TAG_FEED,
    booking::account_label,
    objects::Loaded,
    registry::{HookError, HookResult, UNKNOWN_CALENDAR, within_quota},
};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use common::{
    KV_RATE_LIMIT_SCHEDULING, Server,
    auth::{AccessToken, AccountCache, BuildAccessToken},
    i18n::locale_or_default,
};
use groupware::{
    cache::GroupwareCache,
    calendar::{
        Calendar,
        identity::ParticipantIdentityAddresses,
        publish::{CalendarPublisher, PublishedEvents, PublishedPeriod, PublishedView},
    },
};
use registry::{
    schema::{
        enums::{CalendarLinkDetail, Permission, StorageQuota},
        prelude::{Object, ObjectInner, ObjectType, Property},
        structs::CalendarLink,
    },
    types::{EnumImpl, datetime::UTCDateTime, id::ObjectId},
};
use std::{str::FromStr, sync::Arc};
use store::{
    ValueKey,
    rand::{RngExt, distr::Alphanumeric, rng},
    registry::RegistryQuery,
    write::{Archive, ArchiveBytes, now},
};
use tag::FeedView;
use trc::AddContext;
use types::{
    collection::{Collection, SyncCollection},
    id::Id,
};

pub const FEED_PATH: &str = "/calfeed/";
pub const FEED_EXTENSION: &str = ".ics";
const LINK_SECRET_LEN: usize = 26;
const LAST_USED_INTERVAL: i64 = 3600;
const HISTORY_STEP: i64 = 28 * 86_400;
const PUBLISHING_DISABLED: &str = "Calendar links are disabled on this server";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedRequest {
    Check,
    Download,
}

pub enum FeedReply {
    NotFound,
    NotModified(FeedTag),
    Found(FeedTag),
    Content {
        tag: FeedTag,
        feed: Box<CalendarFeed>,
    },
}

pub async fn calendar_feed(
    server: &Server,
    file_name: &str,
    if_none_match: Option<&str>,
    request: FeedRequest,
) -> trc::Result<FeedReply> {
    let scheduler = Scheduler(server);
    let now = now() as i64;
    let Some((link, account)) = scheduler.usable_link(file_name, now).await? else {
        return Ok(FeedReply::NotFound);
    };
    let reply = scheduler
        .feed_reply(&link, &account, if_none_match, request, now)
        .await?;
    if !matches!(reply, FeedReply::NotFound) {
        scheduler.touch_link(link, now).await;
    }
    Ok(reply)
}

impl Scheduler<'_> {
    async fn usable_link(
        &self,
        file_name: &str,
        now: i64,
    ) -> trc::Result<Option<(Loaded<CalendarLink>, Arc<AccountCache>)>> {
        let Some((id, secret)) = file_name
            .strip_suffix(FEED_EXTENSION)
            .and_then(|name| name.split_once('-'))
            .and_then(|(id, secret)| Some((Id::from_str(id).ok()?, secret)))
        else {
            return Ok(None);
        };
        if !self.core.groupware.publish.enable {
            return Ok(None);
        }
        let Some(link) = self.load::<CalendarLink>(id).await?.filter(|link| {
            verify_slices_are_equal(link.object.secret.as_bytes(), secret.as_bytes()).is_ok()
                && link.object.enable
                && !is_expired(&link.object, now)
        }) else {
            return Ok(None);
        };
        let account_id = link.object.account_id.document_id();
        let Some(account) = self
            .try_account(account_id)
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(None);
        };
        Ok(self
            .may_publish(account_id, &account)
            .await?
            .then_some((link, account)))
    }

    async fn may_publish(&self, account_id: u32, account: &AccountCache) -> trc::Result<bool> {
        self.access_token(account_id)
            .await
            .caused_by(trc::location!())
            .map(|token| {
                let token = token.build();
                token.has_permission(Permission::CalendarLinkPublish)
                    && (!account.is_user_account()
                        || token.has_permission(Permission::Authenticate))
            })
    }

    async fn feed_reply(
        &self,
        link: &Loaded<CalendarLink>,
        account: &AccountCache,
        if_none_match: Option<&str>,
        request: FeedRequest,
        now: i64,
    ) -> trc::Result<FeedReply> {
        let account_id = link.object.account_id.document_id();
        let calendar_id = link.object.calendar_id.document_id();
        let period = PublishedPeriod {
            cutoff: self.core.groupware.publish.history.map(|history| {
                now.saturating_sub_unsigned(history)
                    .div_euclid(HISTORY_STEP)
                    .saturating_mul(HISTORY_STEP)
            }),
            max_instances: self.core.groupware.max_ical_instances,
        };
        let locale = locale_or_default(account.locale.as_str());
        let view = FeedView {
            detail: link.object.detail,
            period,
            busy_title: locale.calendar_busy,
            owner_name: account_label(account),
        };
        let view_hash = view.hash();
        let known = if_none_match.and_then(|tags| FeedTag::find(tags, view_hash));

        let change_id = self
            .store()
            .get_last_change_id(account_id, SyncCollection::Calendar.into())
            .await
            .caused_by(trc::location!())?
            .unwrap_or_default();
        if let Some(known) = known
            && known.change_id == change_id
        {
            return Ok(FeedReply::NotModified(known));
        }

        let resources = self
            .fetch_groupware_resources_at(
                account_id,
                account_id,
                SyncCollection::Calendar,
                change_id,
            )
            .await
            .caused_by(trc::location!())?;
        let Some(calendar) = resources.container_resource_by_id(calendar_id) else {
            return Ok(FeedReply::NotFound);
        };
        let events = PublishedEvents::select(&resources, calendar_id, period);
        let tag = FeedTag {
            change_id: resources.highest_change_id,
            view: view_hash,
            content: match link.object.detail {
                CalendarLinkDetail::Busy => events.content_hash(),
                CalendarLinkDetail::Full => {
                    events.content_hash().rotate_left(1) ^ u64::from(calendar.etag())
                }
            },
        };
        if known.is_some_and(|known| known.content == tag.content) {
            return Ok(FeedReply::NotModified(tag));
        }
        if request == FeedRequest::Check {
            return Ok(FeedReply::Found(tag));
        }
        self.limit_downloads(link.id).await?;

        let (published_view, name) = match link.object.detail {
            CalendarLinkDetail::Busy => (PublishedView::Busy, None),
            CalendarLinkDetail::Full => (
                PublishedView::Full,
                self.calendar_name(account_id, calendar_id).await?,
            ),
        };
        let publisher = CalendarPublisher::new(
            published_view,
            self.account_identity_addresses(account_id)
                .await
                .caused_by(trc::location!())?,
            link.id.to_string(),
            view.busy_title,
            &events,
            now,
        );
        Ok(FeedReply::Content {
            tag,
            feed: Box::new(CalendarFeed::new(
                self.0.clone(),
                account_id,
                events,
                publisher,
                name.as_deref().unwrap_or(&view.owner_name),
            )),
        })
    }

    async fn limit_downloads(&self, link_id: Id) -> trc::Result<()> {
        let Some(rate) = &self.core.groupware.publish.rate else {
            return Ok(());
        };
        let mut key = [0u8; 9];
        key[0] = TAG_FEED;
        key[1..].copy_from_slice(&link_id.id().to_be_bytes());
        match self
            .in_memory_store()
            .is_rate_allowed(KV_RATE_LIMIT_SCHEDULING, &key, rate)
            .await
            .caused_by(trc::location!())?
        {
            Some(reset) => Err(trc::LimitEvent::TooManyRequests
                .into_err()
                .id(link_id.id())
                .ctx(trc::Key::Expires, reset)
                .ctx(trc::Key::Limit, rate.count)),
            None => Ok(()),
        }
    }

    async fn calendar_name(
        &self,
        account_id: u32,
        calendar_id: u32,
    ) -> trc::Result<Option<String>> {
        let Some(archive) = self
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                Collection::Calendar,
                calendar_id,
            ))
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(None);
        };
        Ok(archive
            .unarchive::<Calendar>()
            .caused_by(trc::location!())?
            .preferences(account_id)
            .map(|preferences| preferences.name.to_string())
            .filter(|name| !name.is_empty()))
    }

    async fn touch_link(&self, link: Loaded<CalendarLink>, now: i64) {
        if link
            .object
            .last_used_at
            .is_some_and(|last| now.saturating_sub(last.timestamp()) < LAST_USED_INTERVAL)
        {
            return;
        }
        let id = link.id;
        let mut updated = link.object.clone();
        updated.last_used_at = Some(UTCDateTime::from_timestamp(now));
        if let Err(err) = self.save(link, updated).await {
            trc::error!(err.id(id.id()).caused_by(trc::location!()));
        }
    }

    pub(crate) async fn prepare_link(
        &self,
        access_token: &AccessToken,
        link: &mut CalendarLink,
        old: Option<&CalendarLink>,
        now: UTCDateTime,
    ) -> trc::Result<HookResult> {
        if let Some(old) = old {
            return Ok(
                if !widens_access(old, link)
                    || access_token.has_permission(Permission::CalendarLinkPublish)
                {
                    Ok(())
                } else {
                    Err(HookError::Forbidden(None))
                },
            );
        }
        let account_id = link.account_id.document_id();
        if !self.core.groupware.publish.enable {
            return Ok(Err(HookError::Blocked(PUBLISHING_DISABLED)));
        }
        if !access_token.is_member(account_id)
            || !access_token.has_permission(Permission::CalendarLinkPublish)
            || !self
                .may_publish(account_id, &*self.account(account_id).await?)
                .await?
        {
            return Ok(Err(HookError::Forbidden(None)));
        }
        if !self.has_calendar(link.account_id, link.calendar_id).await? {
            return Ok(Err(HookError::InvalidProperty(
                Property::CalendarId,
                UNKNOWN_CALENDAR,
            )));
        }
        if !within_quota(
            self,
            account_id,
            ObjectType::CalendarLink,
            StorageQuota::MaxCalendarLinks,
        )
        .await?
        {
            return Ok(Err(HookError::OverQuota));
        }
        replace_secret(link);
        link.created_at = now;
        Ok(Ok(()))
    }
}

pub fn replace_secret(link: &mut CalendarLink) {
    link.secret = rng()
        .sample_iter(Alphanumeric)
        .map(|ch| char::from(ch.to_ascii_lowercase()))
        .take(LINK_SECRET_LEN)
        .collect();
}

pub async fn purge_orphaned_links(server: &Server, account_id: u32) -> trc::Result<()> {
    let ids = server
        .registry()
        .query::<Vec<Id>>(RegistryQuery::new(ObjectType::CalendarLink).with_account(account_id))
        .await
        .caused_by(trc::location!())?;
    if ids.is_empty() {
        return Ok(());
    }
    let scheduler = Scheduler(server);
    for id in ids {
        if let Some(link) = scheduler.load::<CalendarLink>(id).await?
            && !server
                .store()
                .key_exists(ValueKey::archive(
                    account_id,
                    Collection::Calendar,
                    link.object.calendar_id.document_id(),
                ))
                .await
                .caused_by(trc::location!())?
        {
            scheduler.remove(link).await?;
        }
    }
    Ok(())
}

pub async fn link_after_use(
    server: &Server,
    id: Id,
    old: &ObjectInner,
) -> trc::Result<Option<Object>> {
    let ObjectInner::CalendarLink(old) = old else {
        return Ok(None);
    };
    Ok(server
        .registry()
        .get_fresh(ObjectId::new(ObjectType::CalendarLink, id))
        .await
        .caused_by(trc::location!())?
        .filter(|object| match &object.inner {
            ObjectInner::CalendarLink(current) => {
                **old
                    == CalendarLink {
                        last_used_at: old.last_used_at,
                        ..current.as_ref().clone()
                    }
            }
            _ => false,
        }))
}

pub fn keep_last_use(link: &mut ObjectInner, current: &ObjectInner) {
    if let (ObjectInner::CalendarLink(link), ObjectInner::CalendarLink(current)) = (link, current) {
        link.last_used_at = current.last_used_at;
    }
}

fn widens_access(old: &CalendarLink, new: &CalendarLink) -> bool {
    (new.detail != old.detail && new.detail == CalendarLinkDetail::Full)
        || (new.enable && !old.enable)
        || match (&old.expires_at, &new.expires_at) {
            (Some(old), Some(new)) => new.timestamp() > old.timestamp(),
            (Some(_), None) => true,
            (None, _) => false,
        }
}

fn is_expired(link: &CalendarLink, now: i64) -> bool {
    link.expires_at
        .is_some_and(|expires_at| expires_at.timestamp() <= now)
}
