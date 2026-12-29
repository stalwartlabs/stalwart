/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::{
    eas::folder_sync::MAX_STATE_ATTEMPTS,
    ews::config::write_work_hours_config,
    folders::{FolderNode, FolderTree, SpecialFolder},
    store::{FolderKind, FolderRef, folder::FaiFolder},
};
use common::{Server, auth::AccessToken};
use exchange_proto::{
    convert::{
        blob::{TERRITORY_ZONES, TzDefinition, TzRule},
        work_hours::WorkHours,
    },
    ews::{schema::DayOfWeek, types::recurrence::DaysOfWeek},
};
use groupware::calendar::working_hours::{
    MINUTES_PER_DAY, ResolveTz, WorkingHoursChange, WorkingHoursHandler, WorkingHoursState,
    WorkingHoursUpdate,
};
use jiff::{Timestamp, tz::Offset};
use registry::{
    schema::{
        enums::{TimeZone, Weekday},
        structs::{WorkingHours, WorkingHoursSlot},
    },
    types::{EnumImpl, list::List, localtime::LocalTime, map::Map},
};
use trc::AddContext;

const WORK_HOURS_CLASS: &str = "IPM.Configuration.WorkHours";

pub(crate) async fn core_work_hours(
    server: &Server,
    account_id: u32,
    year: i16,
) -> trc::Result<Vec<WorkHours>> {
    let account = server
        .account(account_id)
        .await
        .caused_by(trc::location!())?;
    Ok(server
        .working_hours(&account)
        .await
        .caused_by(trc::location!())?
        .map(|(hours, account_tz)| periods(&hours, account_tz, year))
        .unwrap_or_default())
}

pub(crate) fn current_year() -> i16 {
    Offset::UTC.to_datetime(Timestamp::now()).year()
}

pub(crate) fn year_of(seconds: i64) -> i16 {
    Timestamp::from_second(seconds)
        .map_or_else(|_| current_year(), |at| Offset::UTC.to_datetime(at).year())
}

pub(crate) async fn save_work_hours(
    server: &Server,
    account_id: u32,
    saved: &WorkHours,
    year: i16,
) -> trc::Result<()> {
    for _ in 0..MAX_STATE_ATTEMPTS {
        let (current, account_tz) = stored_hours(server, account_id).await?;
        if current.is_active()
            && reduce(&current, account_tz, year).is_some_and(|hours| same_hours(&hours, saved))
        {
            return Ok(());
        }
        let current_zone = current.time_zone.or(account_tz);
        let time_zone = if same_rule(&zone_rule(current_zone, year), &saved.zone) {
            current_zone
        } else {
            matching_zone(saved, year).or(current_zone)
        };
        match server
            .update_working_hours(
                account_id,
                WorkingHoursChange::Replace(WorkingHours {
                    enable: true,
                    time_zone,
                    slots: List::from(vec![WorkingHoursSlot {
                        days: Map::new(saved.days.iter().filter_map(weekday).collect()),
                        start: LocalTime::from_minutes(saved.start_minutes),
                        end: LocalTime::from_minutes(saved.end_minutes),
                    }]),
                }),
            )
            .await
            .caused_by(trc::location!())?
        {
            WorkingHoursUpdate::Updated | WorkingHoursUpdate::NotSupported => return Ok(()),
            WorkingHoursUpdate::Rejected => {}
        }
    }
    Err(trc::StoreEvent::UnexpectedError
        .into_err()
        .account_id(account_id)
        .reason("Outlook working hours dropped after repeated write conflicts")
        .caused_by(trc::location!()))
}

pub(crate) async fn reconcile_work_hours(
    server: &Server,
    access_token: &AccessToken,
    account_id: u32,
    tree: &FolderTree,
    folder: FaiFolder,
) -> trc::Result<()> {
    match target_work_hours(server, account_id, tree, folder).await? {
        Some(hours) => {
            write_work_hours_config(server, access_token, account_id, folder, &hours).await
        }
        None => Ok(()),
    }
}

pub(crate) async fn target_work_hours(
    server: &Server,
    account_id: u32,
    tree: &FolderTree,
    folder: FaiFolder,
) -> trc::Result<Option<WorkHours>> {
    if !is_default_calendar(tree, folder) {
        return Ok(None);
    }
    let (current, account_tz) = stored_hours(server, account_id).await?;
    if !current.is_active() {
        return Ok(None);
    }
    let Some(hours) = reduce(&current, account_tz, current_year()) else {
        return Ok(None);
    };
    Ok(Some(WorkHours {
        zone: normalized(hours.zone),
        territory_zone: current.time_zone.or(account_tz).map(|zone| zone.as_str()),
        ..hours
    }))
}

async fn stored_hours(
    server: &Server,
    account_id: u32,
) -> trc::Result<(WorkingHours, Option<TimeZone>)> {
    let current = server
        .calendar_settings(account_id)
        .await
        .caused_by(trc::location!())?
        .settings
        .working_hours;
    let account_tz = if current.time_zone.is_none() {
        server
            .account_time_zone(account_id)
            .await
            .caused_by(trc::location!())?
    } else {
        None
    };
    Ok((current, account_tz))
}

pub(crate) async fn apply_work_hours(
    server: &Server,
    account_id: u32,
    work_hours: Option<WorkHours>,
) {
    if let Some(work_hours) = work_hours
        && let Err(err) = save_work_hours(server, account_id, &work_hours, current_year()).await
    {
        trc::error!(err.details("Failed to apply the Outlook working hours"));
    }
}

pub(crate) fn is_default_calendar(tree: &FolderTree, folder: FaiFolder) -> bool {
    tree.special(SpecialFolder::Calendar).is_some_and(|entry| {
        matches!(entry.node, FolderNode::Stored(calendar) if FaiFolder::from(calendar) == folder)
    })
}

pub(crate) fn is_calendar(folder: FaiFolder) -> bool {
    folder
        == FaiFolder::from(FolderRef {
            kind: FolderKind::Calendar,
            id: folder.exchange_folder().id,
        })
}

pub(crate) fn is_work_hours_class(message_class: &str) -> bool {
    message_class.eq_ignore_ascii_case(WORK_HOURS_CLASS)
}

pub(crate) fn same_hours(current: &WorkHours, saved: &WorkHours) -> bool {
    current.start_minutes == saved.start_minutes
        && current.end_minutes == saved.end_minutes
        && current.days == saved.days
        && same_rule(&current.zone, &saved.zone)
}

pub(crate) fn same_rule(a: &TzRule, b: &TzRule) -> bool {
    normalized(*a).same_zone(&normalized(*b))
}

fn normalized(rule: TzRule) -> TzRule {
    if rule.daylight_bias > rule.standard_bias {
        let standard = rule.bias.saturating_add(rule.standard_bias);
        let daylight = rule.bias.saturating_add(rule.daylight_bias);
        TzRule {
            bias: daylight,
            standard_bias: 0,
            daylight_bias: standard.saturating_sub(daylight),
            standard_date: rule.daylight_date,
            daylight_date: rule.standard_date,
            ..rule
        }
    } else {
        rule
    }
}

fn matching_zone(saved: &WorkHours, year: i16) -> Option<TimeZone> {
    let matches = |name: &str| {
        let zone = TimeZone::parse(name)?;
        same_rule(&zone_rule(Some(zone), year), &saved.zone).then_some(zone)
    };
    saved
        .territory_zone
        .and_then(matches)
        .or_else(|| TERRITORY_ZONES.iter().copied().find_map(matches))
}

pub(crate) fn periods(
    hours: &WorkingHours,
    account_tz: Option<TimeZone>,
    year: i16,
) -> Vec<WorkHours> {
    let mut periods: Vec<WorkHours> = Vec::with_capacity(hours.slots.len());
    let mut zone = None;
    for slot in hours.slots.values() {
        let (start_minutes, end_minutes) = (slot.start.minutes(), slot.end.minutes());
        if start_minutes >= end_minutes || end_minutes > MINUTES_PER_DAY || slot.days.is_empty() {
            continue;
        }
        let days = slot.days.iter().map(|day| day_of_week(*day));
        if let Some(period) = periods.iter_mut().find(|period| {
            period.start_minutes == start_minutes && period.end_minutes == end_minutes
        }) {
            for day in days {
                period.days.insert(day);
            }
        } else {
            periods.push(WorkHours {
                zone: *zone.get_or_insert_with(|| zone_rule(hours.time_zone.or(account_tz), year)),
                start_minutes,
                end_minutes,
                days: DaysOfWeek::from_iter(days),
                territory_zone: None,
            });
        }
    }
    periods
}

pub(crate) fn reduce(
    hours: &WorkingHours,
    account_tz: Option<TimeZone>,
    year: i16,
) -> Option<WorkHours> {
    periods(hours, account_tz, year)
        .into_iter()
        .reduce(|mut union, period| {
            union.start_minutes = union.start_minutes.min(period.start_minutes);
            union.end_minutes = union.end_minutes.max(period.end_minutes);
            for day in period.days.iter() {
                union.days.insert(day);
            }
            union
        })
}

fn zone_rule(time_zone: Option<TimeZone>, year: i16) -> TzRule {
    time_zone
        .resolve_tz()
        .time_zone()
        .and_then(|zone| {
            TzDefinition::from_time_zone("", zone, year..=year)
                .effective()
                .copied()
        })
        .unwrap_or_default()
}

fn weekday(day: DayOfWeek) -> Option<Weekday> {
    match day {
        DayOfWeek::Monday => Some(Weekday::Monday),
        DayOfWeek::Tuesday => Some(Weekday::Tuesday),
        DayOfWeek::Wednesday => Some(Weekday::Wednesday),
        DayOfWeek::Thursday => Some(Weekday::Thursday),
        DayOfWeek::Friday => Some(Weekday::Friday),
        DayOfWeek::Saturday => Some(Weekday::Saturday),
        DayOfWeek::Sunday => Some(Weekday::Sunday),
        DayOfWeek::Day | DayOfWeek::Weekday | DayOfWeek::WeekendDay => None,
    }
}

fn day_of_week(day: Weekday) -> DayOfWeek {
    match day {
        Weekday::Monday => DayOfWeek::Monday,
        Weekday::Tuesday => DayOfWeek::Tuesday,
        Weekday::Wednesday => DayOfWeek::Wednesday,
        Weekday::Thursday => DayOfWeek::Thursday,
        Weekday::Friday => DayOfWeek::Friday,
        Weekday::Saturday => DayOfWeek::Saturday,
        Weekday::Sunday => DayOfWeek::Sunday,
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/exchange/src/work_hours/tests.rs"]
mod tests;
