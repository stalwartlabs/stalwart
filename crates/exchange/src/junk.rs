/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use common::{Server, auth::AccessToken};
use email::sieve::rules::{
    RuleError, SenderEntry, SenderList, SenderListKind,
    managed::{ManagedSieveScript, SaveError},
};
use exchange_proto::{
    convert::model::PropBag,
    mapi::junk_rule::{JunkLists, JunkRule},
};
use registry::schema::enums::Permission;
use std::{cmp::Ordering, iter::Peekable, mem};
use trc::AddContext;

const MAX_SYNC_ATTEMPTS: usize = 3;

#[derive(Debug, Default, PartialEq, Eq)]
struct SenderDelta {
    removed: Vec<u64>,
    added: Vec<String>,
}

#[derive(Debug, Default)]
pub(crate) struct JunkChange {
    blocked: SenderDelta,
    safe: SenderDelta,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ListGrant {
    create: bool,
    destroy: bool,
}

#[derive(Default)]
struct Skipped {
    count: usize,
    first: Option<RuleError>,
}

pub(crate) fn junk_rule(props: &PropBag, account_id: u32) -> Option<JunkRule> {
    match JunkRule::from_props(props)? {
        Ok(rule) => Some(rule),
        Err(err) => {
            trc::event!(
                Sieve(trc::SieveEvent::NotSupported),
                AccountId = account_id,
                Details = "Undecodable junk e-mail rule condition",
                Reason = format!("{err:?}"),
            );
            None
        }
    }
}

pub(crate) fn junk_baseline(props: &PropBag) -> JunkLists {
    match JunkRule::from_props(props) {
        Some(Ok(JunkRule {
            is_enabled: true,
            lists,
        })) => lists,
        _ => JunkLists::default(),
    }
}

pub(crate) static NO_JUNK_LISTS: JunkLists = JunkLists {
    blocked_senders: Vec::new(),
    safe_senders: Vec::new(),
    safe_recipients: Vec::new(),
};

fn applied_lists(rule: &JunkRule) -> &JunkLists {
    if rule.is_enabled {
        &rule.lists
    } else {
        &NO_JUNK_LISTS
    }
}

pub(crate) async fn apply_junk_rule(
    server: &Server,
    access_token: &AccessToken,
    account_id: u32,
    rule: &JunkRule,
    baseline: &JunkLists,
) -> trc::Result<JunkChange> {
    let lists = applied_lists(rule);
    if !lists.safe_recipients.is_empty() && lists.safe_recipients != baseline.safe_recipients {
        trc::event!(
            Sieve(trc::SieveEvent::NotSupported),
            AccountId = account_id,
            Details = "Junk e-mail safe recipients are not applied",
            Total = lists.safe_recipients.len(),
        );
    }
    sync_junk_lists(server, access_token, account_id, baseline, lists).await
}

pub(crate) type JunkShift<'x> = (&'x JunkLists, &'x JunkLists);

pub(crate) async fn shift_junk_lists(
    server: &Server,
    access_token: &AccessToken,
    account_id: u32,
    shifts: &[JunkShift<'_>],
) -> trc::Result<Vec<JunkChange>> {
    let mut undo = Vec::with_capacity(shifts.len());
    for (from, to) in shifts {
        match sync_junk_lists(server, access_token, account_id, from, to).await {
            Ok(change) => undo.push(change),
            Err(err) => {
                revert_junk_changes(server, access_token, account_id, &undo).await;
                return Err(err);
            }
        }
    }
    Ok(undo)
}

pub(crate) async fn revert_junk_changes(
    server: &Server,
    access_token: &AccessToken,
    account_id: u32,
    undo: &[JunkChange],
) {
    for change in undo.iter().rev().filter(|change| !change.is_empty()) {
        if let Err(err) = write_junk_change(server, access_token, account_id, change).await {
            trc::error!(err.details("Failed to revert the junk e-mail lists"));
        }
    }
}

async fn sync_junk_lists(
    server: &Server,
    access_token: &AccessToken,
    account_id: u32,
    baseline: &JunkLists,
    lists: &JunkLists,
) -> trc::Result<JunkChange> {
    let change = JunkChange {
        blocked: SenderDelta::between(
            &sender_list(&baseline.blocked_senders),
            &sender_list(&lists.blocked_senders),
        ),
        safe: SenderDelta::between(
            &sender_list(&baseline.safe_senders),
            &sender_list(&lists.safe_senders),
        ),
    };
    write_permitted(server, access_token, account_id, change).await
}

pub(crate) async fn list_senders(
    server: &Server,
    access_token: &AccessToken,
    account_id: u32,
    listed: SenderListKind,
    senders: Vec<String>,
) -> trc::Result<()> {
    let unlisted = SenderDelta {
        removed: senders
            .iter()
            .map(|sender| SenderList::entry_id(sender))
            .collect(),
        added: Vec::new(),
    };
    let listed_delta = SenderDelta {
        removed: Vec::new(),
        added: senders,
    };
    let change = match listed {
        SenderListKind::Blocked => JunkChange {
            blocked: listed_delta,
            safe: unlisted,
        },
        SenderListKind::Safe => JunkChange {
            blocked: unlisted,
            safe: listed_delta,
        },
    };
    write_permitted(server, access_token, account_id, change)
        .await
        .map(|_| ())
}

async fn write_permitted(
    server: &Server,
    access_token: &AccessToken,
    account_id: u32,
    mut change: JunkChange,
) -> trc::Result<JunkChange> {
    let denied = change
        .blocked
        .restrict(ListGrant::of(access_token, SenderListKind::Blocked))
        | change
            .safe
            .restrict(ListGrant::of(access_token, SenderListKind::Safe));
    if denied {
        trc::event!(
            Security(trc::SecurityEvent::Unauthorized),
            AccountId = account_id,
            Details = "Junk e-mail list changes not permitted for this credential",
        );
    }
    if change.is_empty() {
        return Ok(JunkChange::default());
    }
    write_junk_change(server, access_token, account_id, &change).await
}

async fn write_junk_change(
    server: &Server,
    access_token: &AccessToken,
    account_id: u32,
    change: &JunkChange,
) -> trc::Result<JunkChange> {
    for _ in 0..MAX_SYNC_ATTEMPTS {
        let mut state = server
            .managed_script_load(account_id)
            .await
            .caused_by(trc::location!())?;
        let mut skipped = Skipped::default();
        let undo = JunkChange {
            blocked: change.blocked.apply(
                state.script.senders_mut(SenderListKind::Blocked),
                &mut skipped,
            ),
            safe: change
                .safe
                .apply(state.script.senders_mut(SenderListKind::Safe), &mut skipped),
        };
        if undo.is_empty() {
            skipped.log(account_id);
            return Ok(undo);
        }
        match server
            .managed_script_save(access_token, account_id, state)
            .await
            .caused_by(trc::location!())?
        {
            Ok(_) => {
                skipped.log(account_id);
                return Ok(undo);
            }
            Err(SaveError::Conflict) => {}
            Err(SaveError::Invalid(err)) => {
                trc::error!(invalid(account_id, err));
                return Ok(JunkChange::default());
            }
        }
    }
    Err(trc::StoreEvent::AssertValueFailed
        .into_err()
        .account_id(account_id)
        .details("Junk e-mail rule save kept conflicting")
        .caused_by(trc::location!()))
}

fn sender_list(entries: &[String]) -> SenderList {
    let mut list = SenderList::default();
    for entry in entries {
        let _ = list.insert(entry);
    }
    list
}

impl SenderDelta {
    fn between(baseline: &SenderList, current: &SenderList) -> Self {
        let mut delta = SenderDelta::default();
        let mut baseline = baseline.iter().peekable();
        let mut current = current.iter().peekable();
        while let Some(order) = next_order(&mut baseline, &mut current) {
            match order {
                Ordering::Less => {
                    if let Some(entry) = baseline.next() {
                        delta.removed.push(entry.id);
                    }
                }
                Ordering::Greater => {
                    if let Some(entry) = current.next() {
                        delta.added.push(entry.entry.clone());
                    }
                }
                Ordering::Equal => {
                    baseline.next();
                    current.next();
                }
            }
        }
        delta
    }

    fn is_empty(&self) -> bool {
        self.removed.is_empty() && self.added.is_empty()
    }

    fn restrict(&mut self, grant: ListGrant) -> bool {
        let mut denied = false;
        if !grant.create {
            denied |= !mem::take(&mut self.added).is_empty();
        }
        if !grant.destroy {
            denied |= !mem::take(&mut self.removed).is_empty();
        }
        denied
    }

    fn apply(&self, list: &mut SenderList, skipped: &mut Skipped) -> SenderDelta {
        let mut undo = SenderDelta::default();
        for id in &self.removed {
            if let Some(entry) = list.remove(*id) {
                undo.added.push(entry.entry);
            }
        }
        for entry in &self.added {
            match list.insert(entry) {
                Ok(id) => undo.removed.push(id),
                Err(RuleError::EntryExists(_)) => {}
                Err(err) => skipped.record(err),
            }
        }
        undo
    }
}

impl JunkChange {
    fn is_empty(&self) -> bool {
        self.blocked.is_empty() && self.safe.is_empty()
    }
}

impl ListGrant {
    fn of(access_token: &AccessToken, kind: SenderListKind) -> Self {
        let (create, destroy) = match kind {
            SenderListKind::Blocked => (
                Permission::SysBlockedSenderCreate,
                Permission::SysBlockedSenderDestroy,
            ),
            SenderListKind::Safe => (
                Permission::SysSafeSenderCreate,
                Permission::SysSafeSenderDestroy,
            ),
        };
        ListGrant {
            create: access_token.has_permission(create),
            destroy: access_token.has_permission(destroy),
        }
    }
}

fn next_order<'x, B, C>(baseline: &mut Peekable<B>, current: &mut Peekable<C>) -> Option<Ordering>
where
    B: Iterator<Item = &'x SenderEntry>,
    C: Iterator<Item = &'x SenderEntry>,
{
    match (baseline.peek(), current.peek()) {
        (Some(old), Some(new)) => Some(old.entry.cmp(&new.entry)),
        (Some(_), None) => Some(Ordering::Less),
        (None, Some(_)) => Some(Ordering::Greater),
        (None, None) => None,
    }
}

impl Skipped {
    fn record(&mut self, err: RuleError) {
        self.count += 1;
        self.first.get_or_insert(err);
    }

    fn log(self, account_id: u32) {
        if let Some(err) = self.first {
            trc::event!(
                Sieve(trc::SieveEvent::NotSupported),
                AccountId = account_id,
                Details = "Junk e-mail list entries skipped",
                Total = self.count,
                Reason = err.to_string(),
            );
        }
    }
}

fn invalid(account_id: u32, err: RuleError) -> trc::Error {
    trc::StoreEvent::UnexpectedError
        .into_err()
        .account_id(account_id)
        .reason(err)
        .caused_by(trc::location!())
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/exchange/src/junk/tests.rs"]
mod tests;
