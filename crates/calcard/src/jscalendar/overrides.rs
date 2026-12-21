/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        IanaParse,
        budget::CopyBudget,
        elements::Elements,
        jsprop::{
            ordered::{PositionIndex, SCAN_LIMIT},
            text::ConvertedKeys,
        },
    },
    icalendar::ICalendarProperty,
    jscalendar::{
        JSCalendarDateTime, JSCalendarId, JSCalendarProperty, JSCalendarValue,
        ext::{JSCalendarKeyExt, JSCalendarObjectExt, JSCalendarPatch},
    },
};
use ahash::AHashMap;
use jmap_tools::{JsonPointerHandler, JsonPointerItem, Key, Map, Value};
use smallvec::SmallVec;
use std::{
    mem::{self, Discriminant},
    ptr,
    str::FromStr,
};

const NULL_COST: usize = 64;
const WRITTEN_MEMBER_SIZE: usize = 8;

type JSCalendarMap<'x, I, B> = Map<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>>;
type JSCalendarObject<'x, I, B> = Value<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>>;
type JSCalendarMember<I, B> = (
    Key<'static, JSCalendarProperty<I>>,
    JSCalendarObject<'static, I, B>,
);
type MemberIndexes<'x, I> = AHashMap<
    Discriminant<JSCalendarProperty<I>>,
    AHashMap<&'x Key<'static, JSCalendarProperty<I>>, usize>,
>;

#[derive(Debug, Clone, Copy, Default)]
struct SeriesDates {
    start: Option<JSCalendarDateTime>,
    due: Option<JSCalendarDateTime>,
}

pub(crate) struct OverrideTemplate<'x, I: JSCalendarId, B: JSCalendarId> {
    entries: JSCalendarMap<'x, I, B>,
    dates: SeriesDates,
    has_participants: bool,
    uses: usize,
}

impl SeriesDates {
    fn new<I: JSCalendarId, B: JSCalendarId>(base: &JSCalendarMap<'_, I, B>) -> Self {
        let mut dates = SeriesDates::default();
        for (key, value) in base.iter() {
            match (key, value) {
                (
                    Key::Property(JSCalendarProperty::Start),
                    Value::Element(JSCalendarValue::DateTime(dt)),
                ) => dates.start = Some(*dt),
                (
                    Key::Property(JSCalendarProperty::Due),
                    Value::Element(JSCalendarValue::DateTime(dt)),
                ) => dates.due = Some(*dt),
                _ => {}
            }
        }
        dates
    }

    fn instance(
        &self,
        recurrence_id: JSCalendarDateTime,
    ) -> (Option<JSCalendarDateTime>, Option<JSCalendarDateTime>) {
        let Some(start) = self.start else {
            return (None, self.due);
        };
        let rid = JSCalendarDateTime::new(recurrence_id.timestamp, true);
        (
            Some(rid),
            self.due.map(|due| {
                JSCalendarDateTime::new(
                    due.timestamp + (rid.timestamp - start.timestamp),
                    due.is_local,
                )
            }),
        )
    }
}

trait OverrideMapExt<I: JSCalendarId>: Sized {
    fn last_object(&self, property: &JSCalendarProperty<I>) -> Option<&Self>;
    fn converted_override_dates(&self) -> Vec<JSCalendarDateTime>;
    fn reaches_template(&self, is_converted: impl FnMut() -> bool) -> bool;
}

impl<I: JSCalendarId, B: JSCalendarId> OverrideMapExt<I> for JSCalendarMap<'_, I, B> {
    fn last_object(&self, property: &JSCalendarProperty<I>) -> Option<&Self> {
        self.as_vec()
            .iter()
            .rev()
            .find_map(|(key, value)| match (key, value) {
                (Key::Property(key), Value::Object(obj)) if key == property => Some(obj),
                _ => None,
            })
    }

    fn converted_override_dates(&self) -> Vec<JSCalendarDateTime> {
        self.last_object(&JSCalendarProperty::ICalendar)
            .into_iter()
            .flat_map(|ical| ical.iter())
            .filter_map(|(key, value)| match (key, value) {
                (Key::Property(JSCalendarProperty::ConvertedProperties), Value::Object(props)) => {
                    Some(props.keys())
                }
                _ => None,
            })
            .flatten()
            .filter_map(|key| match key.clone().into_converted_keys().as_slice() {
                [
                    Key::Property(JSCalendarProperty::RecurrenceOverrides),
                    Key::Property(JSCalendarProperty::DateTime(dt)),
                    ..,
                ] => Some(*dt),
                _ => None,
            })
            .collect()
    }

    fn reaches_template(&self, mut is_converted: impl FnMut() -> bool) -> bool {
        let exported = || {
            self.iter().filter(|(key, value)| {
                !key.is_forbidden_override_key()
                    && (!matches!(key, Key::Property(JSCalendarProperty::Excluded))
                        || matches!(value, Value::Bool(true)))
            })
        };
        let mut members = exported();
        match (members.next(), members.next()) {
            (None, _) => false,
            (Some((key, Value::Element(JSCalendarValue::Duration(_)))), None)
                if key.same_key(&Key::Property(JSCalendarProperty::Duration)) && is_converted() =>
            {
                false
            }
            _ => !exported().any(|(key, value)| {
                matches!(value, Value::Bool(true))
                    && key.same_key(&Key::Property(JSCalendarProperty::Excluded))
            }),
        }
    }
}

impl<'x, I: JSCalendarId, B: JSCalendarId> OverrideTemplate<'x, I, B> {
    pub(crate) fn uses(
        base: &JSCalendarMap<'x, I, B>,
        overrides: &JSCalendarMap<'x, I, B>,
    ) -> usize {
        let instances = overrides
            .values()
            .filter(|patch| patch.is_instance_patch())
            .count();
        if instances == 0
            || !base
                .last_object(&JSCalendarProperty::RecurrenceOverrides)
                .is_some_and(|exported| ptr::eq(exported, overrides))
        {
            return instances;
        }
        let mut converted = None;
        let has_instance = overrides.iter().any(|(key, patch)| match (key, patch) {
            (Key::Property(JSCalendarProperty::DateTime(dt)), Value::Object(patch)) => patch
                .reaches_template(|| {
                    converted
                        .get_or_insert_with(|| base.converted_override_dates())
                        .contains(dt)
                }),
            _ => false,
        });
        if has_instance { instances } else { 0 }
    }

    pub(crate) fn new(base: &JSCalendarMap<'x, I, B>, uses: usize) -> Self {
        let mut entries = Map::from(Vec::with_capacity(base.len()));
        let mut has_participants = false;

        for (key, value) in base.iter() {
            match (key, value) {
                (Key::Property(property), _) if property.is_series_property() => {}
                (Key::Property(JSCalendarProperty::ICalendar), Value::Object(obj)) => {
                    if let Some(obj) = instance_ical_clone(obj) {
                        entries.insert_unchecked(key.clone(), Value::Object(obj));
                    }
                }
                (Key::Property(JSCalendarProperty::Participants), Value::Object(obj)) => {
                    has_participants = !obj.is_empty();
                    entries.insert_unchecked(key.clone(), value.clone());
                }
                _ => {
                    entries.insert_unchecked(key.clone(), value.clone());
                }
            }
        }

        Self {
            entries,
            dates: SeriesDates::new(base),
            has_participants,
            uses,
        }
    }

    pub(crate) fn text_size(&self) -> usize {
        self.entries.values().map(text_size).sum()
    }

    pub(crate) fn written_size(&self) -> usize {
        members_size(&self.entries, WRITTEN_MEMBER_SIZE)
    }

    pub(crate) fn blob_uses(&self) -> impl Iterator<Item = &B> {
        Elements::from_values(self.entries.values())
            .filter_map(|element| match element {
                JSCalendarValue::BlobId(blob_id) => Some(blob_id),
                _ => None,
            })
            .flat_map(|blob_id| std::iter::repeat_n(blob_id, self.uses))
    }

    pub(crate) fn instance(
        &mut self,
        recurrence_id: JSCalendarDateTime,
    ) -> JSCalendarMap<'x, I, B> {
        let (start, due) = self.dates.instance(recurrence_id);
        for (property, dt) in [
            (JSCalendarProperty::Start, start),
            (JSCalendarProperty::Due, due),
        ] {
            if let Some(dt) = dt
                && let Some(value) = self.entries.lookup_mut(&Key::Property(property))
            {
                *value = Value::Element(JSCalendarValue::DateTime(dt));
            }
        }

        self.uses = self.uses.saturating_sub(1);
        if self.uses == 0 {
            std::mem::take(&mut self.entries)
        } else {
            self.entries.clone()
        }
    }

    pub(crate) fn apply_patch(
        &self,
        instance: JSCalendarMap<'x, I, B>,
        patch: JSCalendarMap<'x, I, B>,
    ) -> Result<JSCalendarMap<'x, I, B>, String> {
        let mut instance = Value::Object(instance);
        let mut invalid_pointer = None;

        for (key, value) in patch.into_vec() {
            match key {
                Key::Property(JSCalendarProperty::Pointer(pointer)) => {
                    if !instance.patch_jptr(pointer.iter(), value) && invalid_pointer.is_none() {
                        invalid_pointer = Some(pointer.to_string());
                    }
                }
                Key::Property(JSCalendarProperty::Excluded) => {}
                key => {
                    if let Value::Object(entries) = &mut instance {
                        if value.is_null() {
                            if let Some(pos) = entries.key_position(&key) {
                                entries.as_mut_vec().remove(pos);
                            }
                        } else {
                            entries.upsert(key, value);
                        }
                    }
                }
            }
        }

        let Value::Object(mut instance) = instance else {
            return Err(invalid_pointer.unwrap_or_default());
        };

        if self.has_participants
            && instance
                .lookup(&Key::Property(JSCalendarProperty::Participants))
                .and_then(Value::as_object)
                .is_none_or(|participants| participants.is_empty())
        {
            instance.as_mut_vec().retain(|(key, _)| {
                !matches!(
                    key,
                    Key::Property(
                        JSCalendarProperty::OrganizerCalendarAddress | JSCalendarProperty::SentBy
                    )
                )
            });
        }

        match invalid_pointer {
            Some(pointer) => Err(pointer),
            None => Ok(instance),
        }
    }
}

fn instance_ical_clone<'x, I: JSCalendarId, B: JSCalendarId>(
    obj: &JSCalendarMap<'x, I, B>,
) -> Option<JSCalendarMap<'x, I, B>> {
    let mut obj = obj.clone();
    remove_series_ical(&mut obj);
    retain_ical_contents(&mut obj).then_some(obj)
}

fn remove_series_ical<I: JSCalendarId, B: JSCalendarId>(obj: &mut JSCalendarMap<'_, I, B>) {
    for (key, value) in obj.as_mut_vec() {
        match (key, value) {
            (Key::Property(JSCalendarProperty::ConvertedProperties), Value::Object(props)) => {
                props
                    .as_mut_vec()
                    .retain(|(key, _)| !key.is_series_converted_property());
            }
            (Key::Property(JSCalendarProperty::Properties), Value::Array(props)) => {
                props.retain(|property| !is_series_ical_property(property));
            }
            _ => {}
        }
    }
}

fn retain_ical_contents<I: JSCalendarId, B: JSCalendarId>(
    obj: &mut JSCalendarMap<'_, I, B>,
) -> bool {
    let mut has_contents = false;
    obj.as_mut_vec().retain(|(key, value)| {
        if matches!(key, Key::Property(JSCalendarProperty::Name)) {
            return true;
        }
        let keep = !is_empty_ical_member(key, value);
        has_contents |= keep;
        keep
    });
    has_contents
}

fn is_empty_ical_member<I: JSCalendarId, B: JSCalendarId>(
    key: &Key<'_, JSCalendarProperty<I>>,
    value: &JSCalendarObject<'_, I, B>,
) -> bool {
    match (key, value) {
        (Key::Property(JSCalendarProperty::ConvertedProperties), Value::Object(props)) => {
            props.is_empty()
        }
        (Key::Property(JSCalendarProperty::Properties), Value::Array(props)) => props.is_empty(),
        _ => false,
    }
}

fn is_series_ical_property<I: JSCalendarId, B: JSCalendarId>(
    property: &JSCalendarObject<'_, I, B>,
) -> bool {
    property
        .as_array()
        .and_then(|items| items.first())
        .and_then(Value::as_str)
        .is_some_and(|name| {
            matches!(
                ICalendarProperty::parse(name.as_bytes()),
                Some(
                    ICalendarProperty::Rrule
                        | ICalendarProperty::Rdate
                        | ICalendarProperty::Exdate
                        | ICalendarProperty::Exrule
                        | ICalendarProperty::RecurrenceId
                )
            )
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inherited {
    Nothing,
    Start,
    StartAndEnd,
}

impl Inherited {
    fn covers<I: JSCalendarId>(self, property: &JSCalendarProperty<I>) -> bool {
        match (self, property) {
            (Inherited::Nothing, _) => false,
            (
                _,
                JSCalendarProperty::Start
                | JSCalendarProperty::TimeZone
                | JSCalendarProperty::ShowWithoutTime,
            ) => true,
            (
                Inherited::StartAndEnd,
                JSCalendarProperty::Duration
                | JSCalendarProperty::Due
                | JSCalendarProperty::EndTimeZone,
            ) => true,
            _ => false,
        }
    }

    fn covers_key<I: JSCalendarId>(self, key: &Key<'_, JSCalendarProperty<I>>) -> bool {
        match key {
            Key::Property(JSCalendarProperty::Pointer(pointer)) => {
                let mut items = pointer
                    .iter()
                    .filter(|item| !matches!(item, JsonPointerItem::Root));
                matches!(
                    (items.next(), items.next()),
                    (Some(JsonPointerItem::Key(Key::Property(property))), None)
                        if self.covers(property)
                )
            }
            Key::Property(property) => self.covers(property),
            Key::Borrowed(_) | Key::Owned(_) => {
                JSCalendarProperty::<I>::from_str(key.to_string().as_ref())
                    .is_ok_and(|property| self.covers(&property))
            }
        }
    }
}

pub struct OverrideDiff<'a, I: JSCalendarId, B: JSCalendarId> {
    base: &'a JSCalendarMap<'static, I, B>,
    base_ical: Option<JSCalendarMap<'static, I, B>>,
    dates: SeriesDates,
    conversions: SmallVec<[DateConversion; 4]>,
    named: Vec<usize>,
    base_index: PositionIndex,
    conversion_index: PositionIndex,
    member_indexes: MemberIndexes<'a, I>,
    budget: CopyBudget,
}

#[derive(Debug, Clone, Copy)]
struct DateConversion {
    position: usize,
    size: usize,
}

impl<'a, I: JSCalendarId, B: JSCalendarId> OverrideDiff<'a, I, B> {
    pub fn new(base: &'a JSCalendarMap<'static, I, B>) -> Self {
        Self::with_budget(base, CopyBudget::unlimited())
    }

    pub(crate) fn with_budget(base: &'a JSCalendarMap<'static, I, B>, budget: CopyBudget) -> Self {
        let base_ical = base
            .lookup(&Key::Property(JSCalendarProperty::ICalendar))
            .and_then(Value::as_object)
            .and_then(instance_ical_clone);
        let conversions = base_ical
            .as_ref()
            .and_then(converted_properties)
            .into_iter()
            .flat_map(|converted| converted.iter().enumerate())
            .filter(|(_, (key, _))| Inherited::StartAndEnd.covers_key(key))
            .map(|(position, (key, value))| DateConversion {
                position,
                size: NULL_COST + key_len(key) + value_size(value, NULL_COST),
            })
            .collect();

        Self {
            base,
            base_ical,
            dates: SeriesDates::new(base),
            conversions,
            named: base
                .keys()
                .enumerate()
                .filter(|(_, key)| is_named(key))
                .map(|(position, _)| position)
                .collect(),
            base_index: PositionIndex::default(),
            conversion_index: PositionIndex::default(),
            member_indexes: AHashMap::new(),
            budget,
        }
    }

    pub(crate) fn into_budget(self) -> CopyBudget {
        self.budget
    }

    pub fn diff(
        &mut self,
        recurrence_id: JSCalendarDateTime,
        mut instance: JSCalendarMap<'static, I, B>,
        inherited: Inherited,
    ) -> JSCalendarMap<'static, I, B> {
        let (start, due) = self.dates.instance(recurrence_id);
        let mut patch = Map::from(Vec::new());
        let ical_key = Key::Property(JSCalendarProperty::ICalendar);

        self.remove_missing(&mut patch, &instance, inherited);

        if let Some(Value::Object(ical)) = instance.lookup_mut(&ical_key) {
            remove_series_ical(ical);
        }
        let is_base_ical = inherited != Inherited::Nothing
            && self.inherit_date_conversions(&mut instance, inherited);
        let has_ical = !is_base_ical
            && match instance.lookup_mut(&ical_key) {
                Some(Value::Object(obj)) => retain_ical_contents(obj),
                _ => false,
            };
        if !has_ical {
            if let Some(pos) = instance.key_position(&ical_key) {
                instance.as_mut_vec().remove(pos);
            }
            if self.base_ical.is_some() && !is_base_ical {
                patch.insert_unchecked(ical_key, Value::Null);
            }
        }

        for (key, value) in instance.into_vec() {
            if key.is_ignored_override_key() {
                continue;
            }
            let base_value = match (&key, &value) {
                (
                    Key::Property(JSCalendarProperty::Start),
                    Value::Element(JSCalendarValue::DateTime(dt)),
                ) if start == Some(*dt) => continue,
                (
                    Key::Property(JSCalendarProperty::Due),
                    Value::Element(JSCalendarValue::DateTime(dt)),
                ) if due == Some(*dt) => continue,
                (Key::Property(JSCalendarProperty::ICalendar), Value::Object(ical))
                    if self
                        .base_ical
                        .as_ref()
                        .is_some_and(|base| same_members(base, ical)) =>
                {
                    continue;
                }
                (
                    Key::Property(
                        JSCalendarProperty::Start
                        | JSCalendarProperty::Due
                        | JSCalendarProperty::ICalendar,
                    ),
                    _,
                ) => None,
                (key, _) => indexed_lookup(self.base, &mut self.base_index, key),
            };

            match (base_value, key, value) {
                (
                    Some(Value::Object(base_members)),
                    Key::Property(property),
                    Value::Object(members),
                ) if property.is_member_map() => {
                    self.diff_members(&mut patch, property, base_members, members);
                }
                (Some(base_value), _, value) if same_value(base_value, &value) => {}
                (_, key, value) => {
                    patch.insert_unchecked(key, value);
                }
            }
        }

        patch
    }

    fn remove_missing(
        &mut self,
        patch: &mut JSCalendarMap<'static, I, B>,
        instance: &JSCalendarMap<'static, I, B>,
        inherited: Inherited,
    ) {
        let base = self.base.as_vec();
        let mut index = PositionIndex::default();

        let unnamed = base.len() - self.named.len();
        let min_cost = unnamed
            .saturating_sub(instance.len())
            .saturating_mul(NULL_COST);
        if unnamed > 0 && self.budget.allows(min_cost) {
            let missing = base
                .iter()
                .map(|(key, _)| key)
                .filter(|key| is_missing(instance, &mut index, key, inherited))
                .collect::<Vec<_>>();
            let cost = missing
                .iter()
                .filter(|key| !is_named(key))
                .map(|key| NULL_COST + key_len(key))
                .sum();
            let has_budget = self.budget.take_or_charge(cost, min_cost);
            for key in missing {
                if has_budget || is_named(key) {
                    patch.insert_unchecked(key.to_owned(), Value::Null);
                }
            }
        } else {
            for (key, _) in self.named.iter().filter_map(|position| base.get(*position)) {
                if is_missing(instance, &mut index, key, inherited) {
                    patch.insert_unchecked(key.to_owned(), Value::Null);
                }
            }
        }
    }

    fn inherit_date_conversions(
        &mut self,
        instance: &mut JSCalendarMap<'static, I, B>,
        inherited: Inherited,
    ) -> bool {
        let Some(base_ical) = &self.base_ical else {
            return false;
        };
        let Some(base_converted) = converted_properties(base_ical) else {
            return false;
        };
        let ical_key = Key::Property(JSCalendarProperty::ICalendar);
        let ical = match instance.lookup(&ical_key) {
            Some(Value::Object(ical)) => Some(ical),
            Some(_) => return false,
            None => None,
        };
        let converted = ical.and_then(converted_properties);
        let mut size = 0;
        let mut missing = SmallVec::<[_; 4]>::new();
        for conversion in &self.conversions {
            if let Some((key, value)) = base_converted.as_vec().get(conversion.position)
                && inherited.covers_key(key)
                && converted.is_none_or(|converted| converted.key_position(key).is_none())
            {
                size += conversion.size;
                missing.push((key, value));
            }
        }
        if missing.is_empty() {
            return false;
        }

        if converted.map_or(0, Map::len) + missing.len() == base_converted.len()
            && same_contents(base_ical, ical)
            && converted.is_none_or(|converted| {
                converted.iter().all(|(key, value)| {
                    indexed_lookup(base_converted, &mut self.conversion_index, key)
                        .is_some_and(|base| same_value(base, value))
                })
            })
        {
            return true;
        }
        if !self
            .budget
            .take_or_charge(size, missing.len().saturating_mul(NULL_COST))
        {
            return false;
        }

        let Value::Object(ical) = instance.upsert_or_get_mut(ical_key, Value::new_object) else {
            return false;
        };
        let name_key = Key::Property(JSCalendarProperty::Name);
        if ical.key_position(&name_key).is_none()
            && let Some(name) = base_ical.lookup(&name_key)
        {
            ical.insert_unchecked(name_key, name.clone());
        }
        if let Value::Object(converted) = ical.upsert_or_get_mut(
            Key::Property(JSCalendarProperty::ConvertedProperties),
            Value::new_object,
        ) {
            for (key, value) in missing {
                converted.insert_unchecked(key.clone(), value.clone());
            }
        }
        false
    }

    fn diff_members(
        &mut self,
        patch: &mut JSCalendarMap<'static, I, B>,
        property: JSCalendarProperty<I>,
        base_members: &'a JSCalendarMap<'static, I, B>,
        members: JSCalendarMap<'static, I, B>,
    ) {
        let base_members = base_members.as_vec();
        let min_cost = base_members
            .len()
            .saturating_sub(members.len())
            .saturating_mul(NULL_COST);
        if !self.budget.allows(min_cost) {
            patch.insert_unchecked(Key::Property(property), Value::Object(members));
            return;
        }

        let tag = mem::discriminant(&property);
        let mut positions = SmallVec::<[Option<usize>; 16]>::with_capacity(members.len());
        let mut next_pos = 0;
        for (id, _) in members.iter() {
            let position = if base_members
                .get(next_pos)
                .is_some_and(|(base_id, _)| base_id.same_key(id))
            {
                Some(next_pos)
            } else {
                self.member_position(tag, base_members, id)
            };
            if let Some(position) = position {
                next_pos = position + 1;
            }
            positions.push(position);
        }

        let removed = missing_positions(base_members.len(), &positions);
        let cost = removed
            .iter()
            .filter_map(|position| base_members.get(*position))
            .map(|(id, _)| NULL_COST + key_len(id))
            .sum();
        if !self.budget.take_or_charge(cost, min_cost) {
            patch.insert_unchecked(Key::Property(property), Value::Object(members));
            return;
        }

        for ((id, member), position) in members.into_vec().into_iter().zip(positions) {
            match (
                position
                    .and_then(|position| base_members.get(position))
                    .map(|(_, member)| member),
                member,
            ) {
                (Some(base_member), member) if same_value(base_member, &member) => {}
                (Some(Value::Object(base_member)), Value::Object(member)) => {
                    self.diff_member(patch, &property, id, base_member, member);
                }
                (_, member) => {
                    patch.insert_unchecked(property.member_pointer([id]), member);
                }
            }
        }

        for (id, _) in removed
            .into_iter()
            .filter_map(|position| base_members.get(position))
        {
            patch.insert_unchecked(property.member_pointer([id.to_owned()]), Value::Null);
        }
    }

    fn member_position(
        &mut self,
        tag: Discriminant<JSCalendarProperty<I>>,
        base_members: &'a [JSCalendarMember<I, B>],
        id: &Key<'static, JSCalendarProperty<I>>,
    ) -> Option<usize> {
        if base_members.len() <= SCAN_LIMIT {
            base_members
                .iter()
                .rposition(|(base_id, _)| base_id.same_key(id))
        } else {
            self.member_indexes
                .entry(tag)
                .or_insert_with(|| {
                    base_members
                        .iter()
                        .enumerate()
                        .map(|(position, (base_id, _))| (base_id, position))
                        .collect()
                })
                .get(id)
                .copied()
        }
    }

    fn diff_member(
        &mut self,
        patch: &mut JSCalendarMap<'static, I, B>,
        property: &JSCalendarProperty<I>,
        id: Key<'static, JSCalendarProperty<I>>,
        base_member: &JSCalendarMap<'static, I, B>,
        member: JSCalendarMap<'static, I, B>,
    ) {
        let min_cost = base_member
            .len()
            .saturating_sub(member.len())
            .saturating_mul(NULL_COST);
        let address = Key::Property(JSCalendarProperty::CalendarAddress);
        let removed = if self.budget.allows(min_cost)
            && (*property != JSCalendarProperty::Participants
                || base_member.lookup(&address) == member.lookup(&address))
        {
            let id_len = key_len(&id);
            let removed = missing_keys(base_member, &member);
            self.budget
                .take_or_charge(
                    nulls_size(&removed, id_len).saturating_add(member.len() * id_len),
                    min_cost,
                )
                .then_some(removed)
        } else {
            None
        };
        let Some(removed) = removed else {
            patch.insert_unchecked(property.member_pointer([id]), Value::Object(member));
            return;
        };

        for sub_property in removed {
            patch.insert_unchecked(
                property.member_pointer([id.clone(), sub_property.to_owned()]),
                Value::Null,
            );
        }
        let mut index = PositionIndex::default();
        for (sub_property, value) in member.into_vec() {
            match (
                indexed_lookup(base_member, &mut index, &sub_property),
                value,
            ) {
                (Some(base_value), value) if same_value(base_value, &value) => {}
                (Some(Value::Object(base_set)), Value::Object(set)) => {
                    self.diff_set(patch, property, &id, sub_property, base_set, set);
                }
                (_, value) => {
                    patch.insert_unchecked(
                        property.member_pointer([id.clone(), sub_property]),
                        value,
                    );
                }
            }
        }
    }

    fn diff_set(
        &mut self,
        patch: &mut JSCalendarMap<'static, I, B>,
        property: &JSCalendarProperty<I>,
        id: &Key<'static, JSCalendarProperty<I>>,
        sub_property: Key<'static, JSCalendarProperty<I>>,
        base_set: &JSCalendarMap<'static, I, B>,
        set: JSCalendarMap<'static, I, B>,
    ) {
        let min_cost = base_set
            .len()
            .saturating_sub(set.len())
            .saturating_mul(NULL_COST);
        let removed = if !self.budget.allows(min_cost) || !is_boolean_set(&set) {
            None
        } else if is_boolean_set(base_set) {
            let prefix_len = key_len(id) + key_len(&sub_property);
            let removed = missing_keys(base_set, &set);
            self.budget
                .take_or_charge(
                    nulls_size(&removed, prefix_len).saturating_add(set.len() * prefix_len),
                    min_cost,
                )
                .then_some(removed)
        } else {
            self.budget.take(min_cost);
            None
        };
        let Some(removed) = removed else {
            patch.insert_unchecked(
                property.member_pointer([id.clone(), sub_property]),
                Value::Object(set),
            );
            return;
        };

        for key in removed {
            patch.insert_unchecked(
                property.member_pointer([id.clone(), sub_property.clone(), key.to_owned()]),
                Value::Null,
            );
        }
        let mut index = PositionIndex::default();
        for (key, value) in set.into_vec() {
            if !indexed_lookup(base_set, &mut index, &key)
                .is_some_and(|base| same_value(base, &value))
            {
                patch.insert_unchecked(
                    property.member_pointer([id.clone(), sub_property.clone(), key]),
                    value,
                );
            }
        }
    }
}

#[inline(always)]
fn is_missing<I: JSCalendarId, B: JSCalendarId>(
    instance: &JSCalendarMap<'static, I, B>,
    index: &mut PositionIndex,
    key: &Key<'static, JSCalendarProperty<I>>,
    inherited: Inherited,
) -> bool {
    !key.is_ignored_override_key()
        && !matches!(
            key,
            Key::Property(JSCalendarProperty::Start | JSCalendarProperty::ICalendar)
        )
        && !inherited.covers_key(key)
        && indexed_position(instance, index, key).is_none()
}

fn converted_properties<'x, 'y, I: JSCalendarId, B: JSCalendarId>(
    ical: &'x JSCalendarMap<'y, I, B>,
) -> Option<&'x JSCalendarMap<'y, I, B>> {
    ical.lookup(&Key::Property(JSCalendarProperty::ConvertedProperties))
        .and_then(Value::as_object)
}

fn same_contents<I: JSCalendarId, B: JSCalendarId>(
    base: &JSCalendarMap<'_, I, B>,
    ical: Option<&JSCalendarMap<'_, I, B>>,
) -> bool {
    let is_compared = |key: &Key<'_, JSCalendarProperty<I>>| {
        !matches!(key, Key::Property(JSCalendarProperty::ConvertedProperties))
    };
    let mut contents = 0;
    let mut index = PositionIndex::default();
    ical.is_none_or(|ical| {
        ical.iter()
            .filter(|(key, value)| is_compared(key) && !is_empty_ical_member(key, value))
            .all(|(key, value)| {
                contents += usize::from(!matches!(key, Key::Property(JSCalendarProperty::Name)));
                indexed_lookup(base, &mut index, key).is_some_and(|base| same_value(base, value))
            })
    }) && contents
        == base
            .keys()
            .filter(|key| {
                is_compared(key) && !matches!(key, Key::Property(JSCalendarProperty::Name))
            })
            .count()
}

fn missing_positions(len: usize, positions: &[Option<usize>]) -> Vec<usize> {
    if positions.len() == len
        && positions
            .iter()
            .enumerate()
            .all(|(expected, position)| *position == Some(expected))
    {
        return Vec::new();
    }
    let mut matched = vec![false; len];
    for position in positions.iter().flatten() {
        if let Some(matched) = matched.get_mut(*position) {
            *matched = true;
        }
    }
    matched
        .into_iter()
        .enumerate()
        .filter(|(_, matched)| !matched)
        .map(|(position, _)| position)
        .collect()
}

fn missing_keys<'x, I: JSCalendarId, B: JSCalendarId>(
    base: &'x JSCalendarMap<'static, I, B>,
    current: &JSCalendarMap<'static, I, B>,
) -> Vec<&'x Key<'static, JSCalendarProperty<I>>> {
    let mut index = PositionIndex::default();
    base.keys()
        .filter(|key| indexed_position(current, &mut index, key).is_none())
        .collect()
}

fn nulls_size<I: JSCalendarId>(
    keys: &[&Key<'static, JSCalendarProperty<I>>],
    prefix_len: usize,
) -> usize {
    keys.iter()
        .map(|key| NULL_COST + prefix_len + key_len(key))
        .sum()
}

fn is_named<I: JSCalendarId>(key: &Key<'_, JSCalendarProperty<I>>) -> bool {
    matches!(key, Key::Property(property) if !property.has_data())
}

fn key_len<I: JSCalendarId>(key: &Key<'_, JSCalendarProperty<I>>) -> usize {
    key.to_string().len()
}

fn value_size<I: JSCalendarId, B: JSCalendarId>(
    value: &JSCalendarObject<'_, I, B>,
    member_cost: usize,
) -> usize {
    match value {
        Value::Str(text) => text.len(),
        Value::Array(values) => values
            .iter()
            .map(|value| member_cost + value_size(value, member_cost))
            .sum(),
        Value::Object(members) => members_size(members, member_cost),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Element(_) => 0,
    }
}

fn members_size<I: JSCalendarId, B: JSCalendarId>(
    members: &JSCalendarMap<'_, I, B>,
    member_cost: usize,
) -> usize {
    members
        .iter()
        .map(|(key, value)| member_cost + key_len(key) + value_size(value, member_cost))
        .sum()
}

fn text_size<I: JSCalendarId, B: JSCalendarId>(value: &JSCalendarObject<'_, I, B>) -> usize {
    match value {
        Value::Str(text) => text.len(),
        Value::Array(values) => values.iter().map(text_size).sum(),
        Value::Object(members) => members.values().map(text_size).sum(),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Element(_) => 0,
    }
}

fn indexed_position<'x, I: JSCalendarId, B: JSCalendarId>(
    map: &JSCalendarMap<'x, I, B>,
    index: &mut PositionIndex,
    key: &Key<'x, JSCalendarProperty<I>>,
) -> Option<usize> {
    if map.len() <= SCAN_LIMIT {
        map.key_position(key)
    } else {
        index.position(map.as_vec(), key)
    }
}

fn indexed_lookup<'x, 'y, I: JSCalendarId, B: JSCalendarId>(
    map: &'y JSCalendarMap<'x, I, B>,
    index: &mut PositionIndex,
    key: &Key<'x, JSCalendarProperty<I>>,
) -> Option<&'y JSCalendarObject<'x, I, B>> {
    indexed_position(map, index, key)
        .and_then(|position| map.as_vec().get(position))
        .map(|(_, value)| value)
}

fn same_value<I: JSCalendarId, B: JSCalendarId>(
    a: &JSCalendarObject<'_, I, B>,
    b: &JSCalendarObject<'_, I, B>,
) -> bool {
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => same_members(a, b),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same_value(a, b))
        }
        _ => a == b,
    }
}

fn same_members<I: JSCalendarId, B: JSCalendarId>(
    a: &JSCalendarMap<'_, I, B>,
    b: &JSCalendarMap<'_, I, B>,
) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for (pos, ((a_key, a_value), (b_key, b_value))) in a.iter().zip(b.iter()).enumerate() {
        if !a_key.same_key(b_key) {
            let index = b
                .iter()
                .skip(pos)
                .map(|(key, value)| (key.to_string(), value))
                .collect::<AHashMap<_, _>>();
            return index.len() == a.len() - pos
                && a.iter().skip(pos).all(|(key, a_value)| {
                    index
                        .get(key.to_string().as_ref())
                        .is_some_and(|b_value| same_value(a_value, b_value))
                });
        } else if !same_value(a_value, b_value) {
            return false;
        }
    }
    true
}

fn is_boolean_set<I: JSCalendarId, B: JSCalendarId>(set: &JSCalendarMap<'_, I, B>) -> bool {
    set.values().all(|value| matches!(value, Value::Bool(_)))
}
