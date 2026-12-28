/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    Inherited, JSCalendarMap, JSCalendarMember, MemberIndexes,
    ext::{NULL_COST, OverrideKeyExt, OverrideMapExt, OverrideValueExt},
    template::SeriesDates,
};
use crate::{
    common::{
        budget::CopyBudget,
        jsprop::ordered::{MEMBER_SCAN_LIMIT, PositionIndex},
    },
    jscalendar::{
        JSCalendarDateTime, JSCalendarId, JSCalendarProperty, JSCalendarValue,
        ext::{JSCalendarKeyExt, JSCalendarObjectExt},
    },
};
use ahash::AHashMap;
use jmap_tools::{Key, Map, Value};
use smallvec::SmallVec;
use std::mem::{self, Discriminant};

pub struct OverrideDiff<'a, I: JSCalendarId, B: JSCalendarId> {
    base: &'a JSCalendarMap<'static, I, B>,
    base_ical: Option<JSCalendarMap<'static, I, B>>,
    dates: SeriesDates,
    conversions: SmallVec<DateConversion, 4>,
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
            .and_then(JSCalendarMap::instance_ical);
        let conversions = base_ical
            .as_ref()
            .and_then(JSCalendarMap::converted_properties)
            .into_iter()
            .flat_map(|converted| converted.iter().enumerate())
            .filter(|(_, (key, _))| Inherited::StartAndEnd.covers_key(key))
            .map(|(position, (key, value))| DateConversion {
                position,
                size: key.null_size(0) + value.written_size(NULL_COST),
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
                .filter(|(_, key)| key.is_named())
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
            ical.remove_series_ical();
        }
        let is_base_ical = inherited != Inherited::Nothing
            && self.inherit_date_conversions(&mut instance, inherited);
        let has_ical = !is_base_ical
            && match instance.lookup_mut(&ical_key) {
                Some(Value::Object(obj)) => obj.retain_ical_contents(),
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
                        .is_some_and(|base| base.same_members(ical)) =>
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
                (key, _) => self.base.indexed_lookup(&mut self.base_index, key),
            };

            match (base_value, key, value) {
                (
                    Some(Value::Object(base_members)),
                    Key::Property(property),
                    Value::Object(members),
                ) if property.is_member_map() => {
                    self.diff_members(&mut patch, property, base_members, members);
                }
                (Some(base_value), _, value) if base_value.same_value(&value) => {}
                (_, key, value) => {
                    patch.insert_unchecked(key.into_patch_key(), value);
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
                .filter(|key| inherited.is_missing(instance, &mut index, key))
                .collect::<Vec<_>>();
            let cost = missing
                .iter()
                .filter(|key| !key.is_named())
                .map(|key| key.null_size(0))
                .sum();
            let has_budget = self.budget.take_or_charge(cost, min_cost);
            for key in missing {
                if has_budget || key.is_named() {
                    patch.insert_unchecked(key.to_owned().into_patch_key(), Value::Null);
                }
            }
        } else {
            for (key, _) in self.named.iter().filter_map(|position| base.get(*position)) {
                if inherited.is_missing(instance, &mut index, key) {
                    patch.insert_unchecked(key.to_owned().into_patch_key(), Value::Null);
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
        let Some(base_converted) = base_ical.converted_properties() else {
            return false;
        };
        let ical_key = Key::Property(JSCalendarProperty::ICalendar);
        let ical = match instance.lookup(&ical_key) {
            Some(Value::Object(ical)) => Some(ical),
            Some(_) => return false,
            None => None,
        };
        let converted = ical.and_then(JSCalendarMap::converted_properties);
        let mut size = 0;
        let mut missing = SmallVec::<_, 4>::new();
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
            && base_ical.same_ical_contents(ical)
            && converted.is_none_or(|converted| {
                converted.iter().all(|(key, value)| {
                    base_converted
                        .indexed_lookup(&mut self.conversion_index, key)
                        .is_some_and(|base| base.same_value(value))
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
        let mut positions = SmallVec::<Option<usize>, 16>::with_capacity(members.len());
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
            .map(|(id, _)| id.null_size(0))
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
                (Some(base_member), member) if base_member.same_value(&member) => {}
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
        if base_members.len() <= MEMBER_SCAN_LIMIT {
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
            let id_len = id.text_len();
            let removed = base_member.missing_keys(&member);
            self.budget
                .take_or_charge(
                    removed
                        .iter()
                        .map(|key| key.null_size(id_len))
                        .sum::<usize>()
                        .saturating_add(member.len() * id_len),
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
            match (base_member.indexed_lookup(&mut index, &sub_property), value) {
                (Some(base_value), value) if base_value.same_value(&value) => {}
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
        let removed = if !self.budget.allows(min_cost) || !set.is_boolean_set() {
            None
        } else if base_set.is_boolean_set() {
            let prefix_len = id.text_len() + sub_property.text_len();
            let removed = base_set.missing_keys(&set);
            self.budget
                .take_or_charge(
                    removed
                        .iter()
                        .map(|key| key.null_size(prefix_len))
                        .sum::<usize>()
                        .saturating_add(set.len() * prefix_len),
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
            if !base_set
                .indexed_lookup(&mut index, &key)
                .is_some_and(|base| base.same_value(&value))
            {
                patch.insert_unchecked(
                    property.member_pointer([id.clone(), sub_property.clone(), key]),
                    value,
                );
            }
        }
    }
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
