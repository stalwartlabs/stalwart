/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::observances::{Observances, TZ_RULE_ACTIVE_SECONDS, TzRuleKey};
use crate::{
    common::PartialDateTime,
    icalendar::{
        ICalendarDay, ICalendarFrequency, ICalendarMonth, ICalendarRecurrenceRule, ICalendarWeekday,
    },
};
use std::ops::Range;

impl Observances {
    pub(super) fn collapse(&mut self, to: i64) {
        let observances = &mut self.0;
        let mut discard = vec![false; observances.len()];
        let mut unbounded: [Option<(usize, i64)>; 2] = [None, None];
        let mut trailing: [Option<(usize, u8, i16, ICalendarWeekday)>; 2] = [None, None];

        let mut onsets: Vec<(usize, i32, TzRuleKey)> = Vec::new();
        let mut runs: Vec<Range<usize>> = Vec::new();

        for is_dst in [false, true] {
            onsets.clear();
            runs.clear();

            for (index, observance) in observances.iter().enumerate() {
                if index == 0 || observance.is_dst != is_dst {
                    continue;
                }
                let Some((year, key)) = observance.rule_key() else {
                    continue;
                };
                let extends = onsets
                    .last()
                    .is_some_and(|(last_index, last_year, last_key)| {
                        last_year.saturating_add(1) == year
                            && last_key == &key
                            && observances[*last_index].name == observance.name
                    });

                onsets.push((index, year, key));
                match runs.last_mut() {
                    Some(run) if extends => run.end = onsets.len(),
                    _ => runs.push(onsets.len() - 1..onsets.len()),
                }
            }

            for (position, run) in runs.iter().enumerate() {
                let (Some((first, _, key)), Some((last, _, _))) =
                    (onsets.get(run.start), onsets.get(run.end - 1))
                else {
                    continue;
                };
                if run.len() < 2 {
                    continue;
                }

                let last_at = observances[*last].at;
                let is_expired = last_at.saturating_add(TZ_RULE_ACTIVE_SECONDS) < to;
                let is_final = position + 1 == runs.len() && !is_expired;
                observances[*first].rrule = Some(ICalendarRecurrenceRule {
                    freq: ICalendarFrequency::Yearly,
                    until: (!is_final).then(|| PartialDateTime::from_utc_timestamp(last_at)),
                    bymonth: vec![ICalendarMonth::new(key.month, false)],
                    byday: vec![ICalendarDay {
                        ordwk: Some(key.ordwk),
                        weekday: key.weekday,
                    }],
                    ..Default::default()
                });
                if is_final {
                    unbounded[usize::from(is_dst)] = Some((*first, last_at));
                }

                for (index, _, _) in &onsets[run.start + 1..run.end] {
                    discard[*index] = true;
                }
            }

            if let Some(run) = runs.last()
                && run.len() == 1
                && let Some((index, _, key)) = onsets.get(run.start)
            {
                trailing[usize::from(is_dst)] = Some((*index, key.month, key.ordwk, key.weekday));
            }
        }

        for is_dst in [false, true] {
            let class = usize::from(is_dst);
            let (None, Some((other_index, other_at))) =
                (unbounded[class], unbounded[usize::from(!is_dst)])
            else {
                continue;
            };

            match trailing[class] {
                Some((index, month, ordwk, weekday))
                    if observances[index].at.saturating_add(TZ_RULE_ACTIVE_SECONDS) >= to =>
                {
                    observances[index].rrule = Some(ICalendarRecurrenceRule {
                        freq: ICalendarFrequency::Yearly,
                        bymonth: vec![ICalendarMonth::new(month, false)],
                        byday: vec![ICalendarDay {
                            ordwk: Some(ordwk),
                            weekday,
                        }],
                        ..Default::default()
                    });
                    unbounded[class] = Some((index, observances[index].at));
                }
                _ => {
                    if let Some(rrule) = observances[other_index].rrule.as_mut() {
                        rrule.until = Some(PartialDateTime::from_utc_timestamp(other_at));
                        unbounded[usize::from(!is_dst)] = None;
                    }
                }
            }
        }

        let mut index = 0;
        observances.retain(|_| {
            let keep = !discard[index];
            index += 1;
            keep
        });
    }
}
