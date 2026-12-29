/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use ahash::{AHashMap, AHashSet};
use calcard::icalendar::{
    ICalendar, ICalendarComponent, ICalendarEntry, ICalendarParticipationStatus, ICalendarProperty,
};
use jiff::{
    SignedDuration,
    civil::{Date, Time},
    tz::TimeZone,
};
use std::{
    cell::LazyCell,
    fmt::{self, Write},
};

use super::{
    RecurrenceId,
    carrier::RenderedPattern,
    eas::MeetingRevision,
    itip::response_status,
    participation::{
        attendee_status, has_recorded_reply, is_own, own_partstat, set_own_status,
        set_participation,
    },
    patch::{TimeTarget, create_override, timestamp},
    props::{
        ATTACHMENT_FLAG_EXCEPTION, ATTACHMENT_FLAGS, EXCEPTION_REPLACE, EXCEPTION_REPLACE_TIME,
        REPLY_TIME, RESPONSE_STATUS, SEQUENCE, STATE_FLAGS, SUB_TYPE, state_flags, track_status,
    },
    series::{Series, sequence},
};
use crate::{
    convert::{
        BlobLimits,
        model::{AttachData, Attachment, MessageContent, PropBag},
    },
    mapi::prop::{OwnedPropValue, PropKeyRef},
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct OccurrenceAnswer {
    id: RecurrenceId,
    day: Option<Date>,
    status: ICalendarParticipationStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeetingAnswers {
    series: Option<ICalendarParticipationStatus>,
    occurrences: Vec<OccurrenceAnswer>,
}

#[derive(Debug, Clone, Copy)]
enum Slot {
    Answered(usize),
    Bare(usize),
    Missing(RecurrenceId),
}

struct Seed {
    master: usize,
    form: TimeTarget,
    all_day: bool,
    duration: Option<SignedDuration>,
    size: usize,
}

struct Invitation {
    entries: Vec<ICalendarEntry>,
    size: usize,
}

pub(super) struct Size(usize);

const ENTRY_RESERVE: usize = 256;

impl MeetingAnswers {
    pub fn of(content: &MessageContent, changes: &PropBag) -> Self {
        let mut seen = AHashSet::new();
        let occurrences: Vec<OccurrenceAnswer> = exceptions(content)
            .filter_map(|(attachment, exception)| {
                Some(OccurrenceAnswer {
                    id: replaced(&exception.props)?,
                    day: replaced_day(&attachment.props),
                    status: answer(&exception.props)?,
                })
            })
            .filter(|answer| seen.insert(answer.id))
            .take(usize::from(BlobLimits::DEFAULT.max_exceptions))
            .collect();
        let replied = has_reply_time(&content.props);
        MeetingAnswers {
            series: response_status(changes).filter(|status| {
                replied
                    || (occurrences.is_empty()
                        && *status != ICalendarParticipationStatus::Tentative)
            }),
            occurrences,
        }
    }

    pub(super) fn keep(&mut self, id: RecurrenceId, status: ICalendarParticipationStatus) {
        self.occurrences.push(OccurrenceAnswer {
            id,
            day: None,
            status,
        });
    }

    pub fn counted(
        &self,
        stored: &ICalendar,
        uploaded: &MessageContent,
        own_addresses: &[String],
    ) -> Self {
        let Some(series) = Series::new(stored) else {
            return self.clone();
        };
        let Some(main) = series.component(series.main) else {
            return self.clone();
        };
        let all_day = series.span(main).is_some_and(|span| span.all_day);
        let copied = MeetingRevision::of(&uploaded.props).sequence;
        let copies: AHashMap<RecurrenceId, i32> = exceptions(uploaded)
            .filter(|(_, exception)| exception.props.get_any(SEQUENCE.prop()).is_some())
            .filter_map(|(attachment, exception)| {
                Some((
                    instance(
                        replaced(&exception.props)?,
                        replaced_day(&attachment.props),
                        all_day,
                    ),
                    MeetingRevision::of(&exception.props).sequence,
                ))
            })
            .collect();
        let counts = |id: &RecurrenceId, stored: i64| {
            i64::from(copies.get(id).copied().unwrap_or(copied)) >= stored
        };
        let current = sequence(main);
        let dates: AHashMap<RecurrenceId, &ICalendarComponent> = series
            .overrides()
            .map(|(_, component, id)| (id, component))
            .collect();
        let stored_sequence = |id: &RecurrenceId| {
            dates
                .get(id)
                .filter(|component| component.has_property(&ICalendarProperty::Sequence))
                .map_or(current, |component| sequence(component))
        };
        let mut counted = MeetingAnswers {
            series: self.series.clone().filter(|_| i64::from(copied) >= current),
            occurrences: self
                .occurrences
                .iter()
                .filter(|answer| {
                    let id = answer.target(all_day);
                    counts(&id, stored_sequence(&id))
                })
                .cloned()
                .collect(),
        };
        if counted.series.is_some() {
            for (id, component) in &dates {
                if !counts(id, stored_sequence(id))
                    && attendee_status(component, own_addresses).is_some()
                {
                    counted.keep(
                        *id,
                        own_partstat(component, own_addresses)
                            .cloned()
                            .unwrap_or(ICalendarParticipationStatus::NeedsAction),
                    );
                }
            }
        }
        counted
    }

    pub fn adds_to(&self, stored: &MessageContent) -> bool {
        if self.occurrences.is_empty() {
            return false;
        }
        let series = answer(&stored.props);
        let all_day = matches!(
            stored.props.get_any(SUB_TYPE.prop()),
            Some(OwnedPropValue::Bool(true))
        );
        let known: AHashMap<RecurrenceId, ICalendarParticipationStatus> = exceptions(stored)
            .filter_map(|(_, exception)| {
                Some((
                    replaced(&exception.props)?,
                    response_status(&exception.props)?,
                ))
            })
            .collect();
        self.occurrences.iter().any(|answer| {
            known.get(&answer.target(all_day)).or(series.as_ref()) != Some(&answer.status)
        })
    }

    pub fn record(&self, ical: &mut ICalendar, own_addresses: &[String], max_size: usize) {
        if let Some(status) = &self.series
            && (*status != ICalendarParticipationStatus::NeedsAction
                || !has_recorded_reply(ical, own_addresses))
        {
            let _ = set_participation(ical, own_addresses, None, status.clone());
        }
        if self.series.is_some() || !self.occurrences.is_empty() {
            self.record_occurrences(ical, own_addresses, max_size);
        }
    }

    fn record_occurrences(
        &self,
        ical: &mut ICalendar,
        own_addresses: &[String],
        max_size: usize,
    ) -> Option<()> {
        let series = Series::new(ical)?;
        let main = series.component(series.main)?;
        if !has_other_organizer(main, own_addresses) {
            return None;
        }
        let slots = self.slots(&series);
        let listed = attendee_status(main, own_addresses).is_some();
        let grows = listed
            && slots
                .iter()
                .any(|(slot, _)| !matches!(slot, Slot::Answered(_)));
        let full = grows.then(|| Invitation::of(main, |_| true));
        let own = grows.then(|| {
            Invitation::of(main, |entry| {
                entry.name == ICalendarProperty::Organizer || is_own(entry, own_addresses)
            })
        });
        let seed = grows.then(|| Seed::of(&series)).flatten();
        let mut room = if grows {
            max_size.saturating_sub(Size::of_calendar(ical))
        } else {
            0
        };
        let is_own = |entry: &ICalendarEntry| is_own(entry, own_addresses);
        for (slot, status) in slots {
            let index = match slot {
                Slot::Answered(index) => index,
                Slot::Bare(index) => {
                    let Some(invitation) = [&full, &own]
                        .into_iter()
                        .flatten()
                        .find(|invitation| invitation.size <= room)
                    else {
                        continue;
                    };
                    let Some(component) = ical.components.get_mut(index) else {
                        continue;
                    };
                    room -= invitation.size;
                    component.entries.retain(|entry| !is_invitation(entry));
                    component.entries.extend_from_slice(&invitation.entries);
                    index
                }
                Slot::Missing(id) => {
                    let Some(seed) = seed.as_ref().filter(|seed| seed.size <= room) else {
                        continue;
                    };
                    room -= seed.size;
                    create_override(
                        ical,
                        seed.master,
                        id.0,
                        &seed.form,
                        seed.all_day,
                        seed.duration,
                    )
                }
            };
            if let Some(status) = status
                && let Some(component) = ical.components.get_mut(index)
            {
                set_own_status(component, &is_own, status);
            }
        }
        Some(())
    }

    fn slots(&self, series: &Series<'_>) -> Vec<(Slot, Option<&ICalendarParticipationStatus>)> {
        let all_day = series
            .component(series.main)
            .and_then(|main| series.span(main))
            .is_some_and(|span| span.all_day);
        let overrides: AHashMap<RecurrenceId, Slot> = series
            .overrides()
            .map(|(index, component, id)| {
                let slot = if component.has_property(&ICalendarProperty::Attendee) {
                    Slot::Answered(index)
                } else {
                    Slot::Bare(index)
                };
                (id, slot)
            })
            .collect();
        let mut instances: Vec<RecurrenceId> = self
            .occurrences
            .iter()
            .map(|answer| answer.target(all_day))
            .filter(|id| !overrides.contains_key(id))
            .collect();
        series.retain_instances(&mut instances);
        let carrier = LazyCell::new(|| match series.rendered_pattern() {
            Some(RenderedPattern::Carrier(carrier)) => Some(carrier),
            _ => None,
        });
        let mut taken = AHashSet::with_capacity(self.occurrences.len());
        let mut slots: Vec<(Slot, Option<&ICalendarParticipationStatus>)> = self
            .occurrences
            .iter()
            .filter_map(|answer| {
                let target = answer.target(all_day);
                let found = overrides
                    .get(&target)
                    .map(|slot| (target, *slot))
                    .or_else(|| {
                        instances
                            .binary_search(&target)
                            .is_ok()
                            .then_some((target, Slot::Missing(target)))
                    });
                let (id, slot) = match found {
                    Some(found) => found,
                    None if all_day && answer.day.is_some() => return None,
                    None => {
                        let member = carrier.as_ref()?.slot(series.local(target.0).date())?;
                        let id = RecurrenceId(member.instance);
                        let slot = overrides
                            .get(&id)
                            .copied()
                            .or_else(|| (!member.excluded).then_some(Slot::Missing(id)))?;
                        (id, slot)
                    }
                };
                taken.insert(id).then_some((slot, Some(&answer.status)))
            })
            .collect();
        if self.series.is_some() {
            slots.extend(
                series
                    .overrides()
                    .filter(|(_, component, id)| {
                        !component.has_property(&ICalendarProperty::Attendee) && taken.insert(*id)
                    })
                    .map(|(index, _, _)| (Slot::Bare(index), None)),
            );
        }
        slots
    }
}

impl OccurrenceAnswer {
    fn target(&self, all_day: bool) -> RecurrenceId {
        instance(self.id, self.day, all_day)
    }
}

fn instance(id: RecurrenceId, day: Option<Date>, all_day: bool) -> RecurrenceId {
    day.filter(|_| all_day)
        .and_then(|day| {
            day.to_datetime(Time::midnight())
                .to_zoned_datetime(TimeZone::UTC)
                .ok()
        })
        .map_or(id, |midnight| RecurrenceId(midnight.timestamp()))
}

pub fn set_occurrence_answers(
    content: &mut MessageContent,
    ical: &ICalendar,
    own_addresses: &[String],
) {
    let Some(series) = Series::new(ical) else {
        return;
    };
    let Some(main) = series.component(series.main) else {
        return;
    };
    if !has_other_organizer(main, own_addresses) {
        return;
    }
    let series_status = attendee_status(main, own_addresses);
    let statuses: AHashMap<RecurrenceId, i32> = series
        .overrides()
        .filter_map(|(_, component, id)| Some((id, attendee_status(component, own_addresses)?)))
        .filter(|(_, status)| Some(*status) != series_status)
        .collect();
    if statuses.is_empty() {
        return;
    }
    for attachment in content
        .attachments
        .iter_mut()
        .filter(|attachment| is_exception(attachment))
    {
        if let AttachData::Embedded(exception) = &mut attachment.data
            && let Some(status) = replaced(&exception.props).and_then(|id| statuses.get(&id))
        {
            exception
                .props
                .set(RESPONSE_STATUS.key(), OwnedPropValue::I32(*status));
        }
    }
}

impl Seed {
    fn of(series: &Series<'_>) -> Option<Self> {
        let master = series.master?;
        let component = series
            .component(master)
            .filter(|component| component.is_recurrent())?;
        let span = series.span(component)?;
        let start = component.property(&ICalendarProperty::Dtstart)?;
        let size = component
            .component_ids
            .iter()
            .filter_map(|id| series.component(usize::try_from(*id).ok()?))
            .chain([component])
            .map(|component| Size::of_entries(&component.entries))
            .sum();
        Some(Seed {
            master,
            form: TimeTarget::of_start(series, start),
            all_day: span.all_day,
            duration: component
                .has_property(&ICalendarProperty::Dtend)
                .then(|| span.duration()),
            size,
        })
    }
}

impl Invitation {
    fn of(main: &ICalendarComponent, keep: impl Fn(&ICalendarEntry) -> bool) -> Self {
        let entries: Vec<ICalendarEntry> = main
            .entries
            .iter()
            .filter(|entry| is_invitation(entry) && keep(entry))
            .cloned()
            .collect();
        Invitation {
            size: Size::of_entries(&entries),
            entries,
        }
    }
}

impl Size {
    pub(super) fn of_calendar(ical: &ICalendar) -> usize {
        let mut size = Size(0);
        let _ = ical.write_to(&mut size);
        size.0
    }

    pub(super) fn of_entry(entry: &ICalendarEntry) -> usize {
        let mut size = Size(0);
        let _ = entry.write_to(&mut size);
        size.0
    }

    pub(super) fn of_entries(entries: &[ICalendarEntry]) -> usize {
        let mut size = Size(ENTRY_RESERVE);
        for entry in entries {
            let _ = entry.write_to(&mut size);
        }
        size.0
    }
}

impl Write for Size {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0 += text.len();
        Ok(())
    }
}

pub fn is_received_copy(props: &PropBag, ical: &ICalendar, own_addresses: &[String]) -> bool {
    is_meeting_attendee(props)
        && Series::new(ical)
            .and_then(|series| series.component(series.main))
            .is_some_and(|main| has_other_organizer(main, own_addresses))
}

pub fn is_meeting_attendee(props: &PropBag) -> bool {
    matches!(
        props.get_any(STATE_FLAGS.prop()),
        Some(OwnedPropValue::I32(flags)) if flags & state_flags::RECEIVED != 0
    ) && matches!(
        props.get_any(RESPONSE_STATUS.prop()),
        Some(OwnedPropValue::I32(
            track_status::TENTATIVE
                | track_status::ACCEPTED
                | track_status::DECLINED
                | track_status::NOT_RESPONDED
        ))
    )
}

pub(super) fn has_other_organizer(main: &ICalendarComponent, own_addresses: &[String]) -> bool {
    main.property(&ICalendarProperty::Organizer)
        .is_some_and(|organizer| !is_own(organizer, own_addresses))
}

fn is_invitation(entry: &ICalendarEntry) -> bool {
    matches!(
        entry.name,
        ICalendarProperty::Organizer | ICalendarProperty::Attendee
    )
}

fn exceptions(content: &MessageContent) -> impl Iterator<Item = (&Attachment, &MessageContent)> {
    content
        .attachments
        .iter()
        .filter(|attachment| is_exception(attachment))
        .filter_map(|attachment| match &attachment.data {
            AttachData::Embedded(exception) => Some((attachment, exception.as_ref())),
            _ => None,
        })
}

pub fn is_exception(attachment: &Attachment) -> bool {
    matches!(
        attachment.props.get_any(PropKeyRef::Tag(ATTACHMENT_FLAGS)),
        Some(OwnedPropValue::I32(flags)) if flags & ATTACHMENT_FLAG_EXCEPTION != 0
    )
}

fn answer(props: &PropBag) -> Option<ICalendarParticipationStatus> {
    response_status(props).filter(|status| *status != ICalendarParticipationStatus::NeedsAction)
}

fn has_reply_time(props: &PropBag) -> bool {
    matches!(
        props.get_any(REPLY_TIME.prop()),
        Some(OwnedPropValue::Time(_))
    )
}

fn replaced(props: &PropBag) -> Option<RecurrenceId> {
    match props.get_any(EXCEPTION_REPLACE.prop()) {
        Some(OwnedPropValue::Time(time)) => Some(RecurrenceId(timestamp(*time))),
        _ => None,
    }
}

fn replaced_day(props: &PropBag) -> Option<Date> {
    match props.get_any(PropKeyRef::Tag(EXCEPTION_REPLACE_TIME)) {
        Some(OwnedPropValue::Time(time)) => {
            Some(timestamp(*time).to_zoned_datetime(TimeZone::UTC).date())
        }
        _ => None,
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/exchange-proto/src/convert/ical/answers/tests.rs"]
mod tests;
