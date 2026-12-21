/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        Data, IanaString, IanaType, LinkRelation,
        blob::GeneratedBlobId,
        budget::CopyBudget,
        jsprop::{
            MAX_ID_LENGTH, MAX_UNCHARGED_ID_LENGTH,
            ordered::{PositionIndexes, SCAN_LIMIT},
            text::{IntoAsciiLowercase, PointerString},
        },
        timezone::{Tz, ZonedDateTime},
    },
    icalendar::{
        ICalendar, ICalendarComponentType, ICalendarDuration, ICalendarEntry,
        ICalendarParameterName, ICalendarParameterValue, ICalendarProperty, ICalendarValue,
        ICalendarValueType, Uri,
    },
    jscalendar::{
        JSCALENDAR_VERSION, JSCalendarDateTime, JSCalendarId, JSCalendarPrivacy,
        JSCalendarProperty, JSCalendarType, JSCalendarValue,
        ext::{JSCalendarKeyExt, JSCalendarObjectExt, JSCalendarValueExt},
        import::{
            AddressIndex, ConvertedTo, EntryState, ICalendarConvertedProperty, ICalendarParams,
            LinkId, LinkIds, State, params::ExtractParams,
        },
        overrides::{Inherited, OverrideDiff},
        uuid5,
    },
};
use ahash::AHashMap;
use jmap_tools::{JsonPointerItem, Key, Map, Property, Value};
use std::{borrow::Cow, collections::hash_map::Entry, hash::Hash, mem};

impl<I: JSCalendarId, B: JSCalendarId> State<I, B> {
    pub(super) fn map_named_entry(
        &mut self,
        entry: &mut EntryState,
        extract: &[ICalendarParameterName],
        top_property_name: JSCalendarProperty<I>,
        values: impl IntoIterator<
            Item = (
                Key<'static, JSCalendarProperty<I>>,
                Value<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
            ),
        >,
    ) {
        self.map_named_entry_with_id(entry, extract, top_property_name, values, None)
    }

    pub(super) fn map_named_entry_with_id(
        &mut self,
        entry: &mut EntryState,
        extract: &[ICalendarParameterName],
        top_property_name: JSCalendarProperty<I>,
        values: impl IntoIterator<
            Item = (
                Key<'static, JSCalendarProperty<I>>,
                Value<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
            ),
        >,
        default_id: Option<String>,
    ) {
        // Obtain main property and value
        let mut values = values.into_iter().peekable();
        let (property, value) = match values.peek() {
            Some((property, Value::Str(s))) => (property, s.as_ref()),
            Some((property, _)) => (property, "unknown"),
            _ => {
                panic!("Cannot generate jsid without a value");
            }
        };

        let mut parameters = mem::take(&mut self.parameters);
        let is_link = top_property_name == JSCalendarProperty::Links;
        let js_id = match parameters
            .extract_params(&mut entry.entry, extract)
            .filter(|js_id| js_id.len() <= self.max_id_length)
        {
            Some(js_id) => js_id,
            None => {
                let js_id = default_id.unwrap_or_else(|| uuid5(value));
                if is_link {
                    self.link_ids.unique(js_id)
                } else {
                    js_id
                }
            }
        };

        entry.set_converted_to(|| {
            String::from_pointer([
                top_property_name.to_cow().as_ref(),
                js_id.as_str(),
                property.to_string().as_ref(),
            ])
        });

        let capacity = values.size_hint().1.unwrap_or_default() + parameters.len();
        let new_object = || Value::Object(Map::from(Vec::with_capacity(capacity)));
        let tag = mem::discriminant(&top_property_name);
        let is_participant = matches!(top_property_name, JSCalendarProperty::Participants);
        if let Some(objects) = self
            .entries
            .entry(Key::Property(top_property_name))
            .or_insert_with(Value::new_object)
            .as_object_mut()
        {
            let position = if is_link {
                self.link_ids.position(objects, js_id, new_object)
            } else {
                let key = Key::Owned(js_id);
                member_position(&mut self.key_indexes, (tag, None), objects, &key).unwrap_or_else(
                    || {
                        objects.insert_unchecked(key, new_object());
                        objects.len() - 1
                    },
                )
            };
            if let Some(obj) = objects
                .as_mut_vec()
                .get_mut(position)
                .and_then(|(_, object)| object.as_object_mut())
            {
                let addresses = self
                    .participants_by_address
                    .as_mut()
                    .filter(|addresses| is_participant && position < addresses.indexed);
                let old_address = addresses
                    .as_ref()
                    .and_then(|addresses| addresses.entry(obj, position));

                for (key, value) in values.chain(parameters.as_mut_vec().drain(..)) {
                    if let Some(current_value) = obj.lookup_mut(&key) {
                        match (value, current_value) {
                            (Value::Object(new_obj), Value::Object(existing_obj)) => {
                                let set_tag = match &key {
                                    Key::Property(property) => mem::discriminant(property),
                                    Key::Borrowed(_) | Key::Owned(_) => tag,
                                };
                                for (key, value) in new_obj.into_vec() {
                                    upsert_member(
                                        &mut self.key_indexes,
                                        (tag, Some((position, set_tag))),
                                        existing_obj,
                                        key,
                                        value,
                                    );
                                }
                            }
                            (value, current_value) => {
                                *current_value = value;
                            }
                        }
                    } else {
                        obj.insert_unchecked(key, value);
                    }
                }

                if let Some(addresses) = addresses {
                    addresses.replace(old_address, addresses.entry(obj, position));
                }
            }
        }
        parameters.as_mut_vec().clear();
        self.parameters = parameters;
    }

    pub(super) fn map_blob_link(
        &mut self,
        entry: &mut EntryState,
        generated: GeneratedBlobId<B>,
        content_type: Option<String>,
        default_id: Option<String>,
        value_type: ICalendarValueType,
    ) {
        let (rel, extract): (_, &[ICalendarParameterName]) = match (&entry.entry.name, value_type) {
            (ICalendarProperty::Image, ICalendarValueType::Binary) => (
                LinkRelation::Icon,
                &[
                    ICalendarParameterName::Display,
                    ICalendarParameterName::Fmttype,
                    ICalendarParameterName::Filename,
                    ICalendarParameterName::Linkrel,
                    ICalendarParameterName::Jsid,
                ],
            ),
            (ICalendarProperty::Image, _) => (
                LinkRelation::Icon,
                &[
                    ICalendarParameterName::Display,
                    ICalendarParameterName::Fmttype,
                    ICalendarParameterName::Filename,
                    ICalendarParameterName::Jsid,
                ],
            ),
            (_, ICalendarValueType::Binary) => (
                LinkRelation::Enclosure,
                &[
                    ICalendarParameterName::Fmttype,
                    ICalendarParameterName::Filename,
                    ICalendarParameterName::Linkrel,
                    ICalendarParameterName::Jsid,
                ],
            ),
            _ => (
                LinkRelation::Enclosure,
                &[
                    ICalendarParameterName::Fmttype,
                    ICalendarParameterName::Filename,
                    ICalendarParameterName::Jsid,
                ],
            ),
        };
        entry.entry.params.retain(|param| {
            !matches!(
                param.name,
                ICalendarParameterName::Value | ICalendarParameterName::Size
            )
        });
        entry.set_map_name();

        self.map_named_entry_with_id(
            entry,
            extract,
            JSCalendarProperty::Links,
            [
                Some((
                    Key::Property(JSCalendarProperty::BlobId),
                    Value::Element(JSCalendarValue::BlobId(generated.blob_id)),
                )),
                Some((
                    Key::Property(JSCalendarProperty::Type),
                    Value::Element(JSCalendarValue::Type(JSCalendarType::Link)),
                )),
                Some((
                    Key::Property(JSCalendarProperty::Rel),
                    Value::Element(JSCalendarValue::LinkRelation(rel)),
                )),
                Some((
                    Key::Property(JSCalendarProperty::Size),
                    Value::Number((generated.size as u64).into()),
                )),
                content_type.map(|content_type| {
                    (
                        Key::Property(JSCalendarProperty::ContentType),
                        Value::Str(content_type.into()),
                    )
                }),
            ]
            .into_iter()
            .flatten(),
            default_id,
        );
    }

    pub(super) fn upsert_member(
        &mut self,
        property: JSCalendarProperty<I>,
        key: Key<'static, JSCalendarProperty<I>>,
        value: Value<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
    ) {
        self.upsert_members(property, [(key, value)]);
    }

    pub(super) fn upsert_flags(
        &mut self,
        property: JSCalendarProperty<I>,
        flags: impl IntoIterator<Item = Key<'static, JSCalendarProperty<I>>>,
    ) {
        self.upsert_members(
            property,
            flags.into_iter().map(|flag| (flag, Value::Bool(true))),
        );
    }

    #[allow(clippy::type_complexity)]
    fn upsert_members(
        &mut self,
        property: JSCalendarProperty<I>,
        members: impl IntoIterator<
            Item = (
                Key<'static, JSCalendarProperty<I>>,
                Value<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
            ),
        >,
    ) {
        let path = (mem::discriminant(&property), None);
        if let Some(current) = self
            .entries
            .entry(Key::Property(property))
            .or_insert_with(Value::new_object)
            .as_object_mut()
        {
            members.into_iter().for_each(|(key, value)| {
                upsert_member(&mut self.key_indexes, path, current, key, value);
            });
        }
    }

    pub(super) fn insert_component(
        &mut self,
        property: JSCalendarProperty<I>,
        jsid: Option<String>,
        component: Value<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
    ) {
        let path = (mem::discriminant(&property), None);
        if let Some(components) = self
            .entries
            .entry(Key::Property(property))
            .or_insert_with(Value::new_object)
            .as_object_mut()
        {
            let number = components.len() + 1;
            let mut key = Key::Owned(jsid.unwrap_or_else(|| format!("k{number}")));
            if member_position(&mut self.key_indexes, path, components, &key).is_some() {
                key = Key::Owned(format!("{}-{number}", key.to_string()));
            }
            components.insert_unchecked(key, component);
        }
    }

    pub(super) fn add_period_conversion_prop(&mut self, converted_to: String) {
        if self.include_ical_components {
            let mut params = ICalendarParams::default();
            params.push(
                ICalendarParameterName::Value,
                Value::Str(ICalendarValueType::Period.as_str().into()),
            );
            self.ical_converted_properties.insert_if_absent(
                converted_to,
                ICalendarConvertedProperty {
                    name: Some(ICalendarProperty::Rdate),
                    params,
                },
            );
        }
    }

    pub(super) fn add_conversion_props(&mut self, mut entry: EntryState) {
        if self.include_ical_components {
            if let Some(converted_to) = entry.converted_to.take() {
                if entry.map_name || !entry.entry.params.is_empty() {
                    let mut value_type = None;

                    let converted_to = converted_to.into_string();
                    match self.ical_converted_properties.get_mut(&converted_to) {
                        Some(conv_prop) => {
                            entry.jcal_parameters(&mut conv_prop.params, &mut value_type);
                        }
                        None => {
                            let mut params = ICalendarParams::default();
                            entry.jcal_parameters(&mut params, &mut value_type);
                            if let Some(value_type) = value_type {
                                params.push(
                                    ICalendarParameterName::Value,
                                    Value::Str(value_type.into_string()),
                                );
                            }
                            if !params.is_empty() || entry.map_name {
                                self.ical_converted_properties.push(
                                    converted_to,
                                    ICalendarConvertedProperty {
                                        name: if entry.map_name {
                                            Some(entry.entry.name)
                                        } else {
                                            None
                                        },
                                        params,
                                    },
                                );
                            }
                        }
                    }
                }
            } else {
                self.ical_properties.push(entry.into_jcal());
            }
        }
    }

    pub(super) fn into_object(
        mut self,
        copy_budget: &mut CopyBudget,
    ) -> Value<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>> {
        let mut ical_obj = Map::from(Vec::new());
        if !self.ical_converted_properties.is_empty() {
            let mut converted_properties =
                Map::from(Vec::with_capacity(self.ical_converted_properties.len()));

            for (converted_to, props) in self.ical_converted_properties {
                let mut obj = Map::from(Vec::with_capacity(2));
                if let Some(params) = props.params.into_jscalendar_value() {
                    obj.upsert(
                        Key::Property(JSCalendarProperty::Parameters),
                        Value::Object(params),
                    );
                }
                if let Some(name) = props.name {
                    obj.upsert(
                        Key::Property(JSCalendarProperty::Name),
                        Value::Str(name.into_string().into_ascii_lowercase().into()),
                    );
                }

                converted_properties.insert_unchecked(Key::Owned(converted_to), Value::Object(obj));
            }

            ical_obj.insert_unchecked(
                Key::Property(JSCalendarProperty::ConvertedProperties),
                Value::Object(converted_properties),
            );
        }

        if !self.ical_properties.is_empty() {
            ical_obj.insert_unchecked(
                Key::Property(JSCalendarProperty::Properties),
                Value::Array(self.ical_properties),
            );
        }

        if let Some(components) = self.ical_components {
            ical_obj.insert_unchecked(Key::Property(JSCalendarProperty::Components), components);
        }

        if !ical_obj.is_empty() || self.map_component {
            ical_obj.insert_unchecked(
                Key::Property(JSCalendarProperty::Name),
                Value::Str(self.component_type.as_str().to_ascii_lowercase().into()),
            );
            self.entries.insert(
                Key::Property(JSCalendarProperty::ICalendar),
                Value::Object(ical_obj),
            );
        }

        if self.has_dates {
            /*
             If a date-time value does not have a timezone, then the timezone is not set
             in JSCalendar.
            */

            if let Some(tz) = self.tz_start.and_then(|tz| tz.name()) {
                self.entries
                    .insert(Key::Property(JSCalendarProperty::TimeZone), Value::Str(tz));
            }

            if self.tz_end.is_some()
                && self.tz_start.is_some()
                && self.tz_end != self.tz_start
                && let Some(tz) = self.tz_end.and_then(|tz| tz.name())
            {
                self.entries.insert(
                    Key::Property(JSCalendarProperty::EndTimeZone),
                    Value::Str(tz),
                );
            }

            if let Some(recurrence_id) = self.recurrence_id {
                self.entries.insert(
                    Key::Property(JSCalendarProperty::RecurrenceId),
                    Value::Element(JSCalendarValue::DateTime(JSCalendarDateTime::new(
                        recurrence_id.naive_timestamp(),
                        true,
                    ))),
                );
                if !self.is_recurrence_instance
                    && let Some(tz) = recurrence_id
                        .timezone()
                        .to_resolved()
                        .and_then(|tz| tz.name())
                {
                    self.entries.insert(
                        Key::Property(JSCalendarProperty::RecurrenceIdTimeZone),
                        Value::Str(tz),
                    );
                }
            }
        }

        if let Some(uid) = self.uid {
            self.entries.insert(
                Key::Property(JSCalendarProperty::Uid),
                Value::Str(uid.into()),
            );
        }

        if !self.is_recurrence_instance
            && let Some(component_type) = self.component_type.to_jscalendar_type()
        {
            self.entries.insert(
                Key::Property(JSCalendarProperty::Type),
                Value::Element(JSCalendarValue::Type(component_type)),
            );
        }

        let mut obj = Value::Object(self.entries.into_map());
        let (override_patches, patches): (Vec<_>, Vec<_>) =
            self.patch_objects.into_iter().partition(|(pointer, _)| {
                !self.recurrence_overrides.is_empty()
                    && matches!(
                        pointer.first(),
                        Some(JsonPointerItem::Key(Key::Property(
                            JSCalendarProperty::RecurrenceOverrides
                        )))
                    )
            });
        obj.apply_jsprops(patches);

        if !self.recurrence_overrides.is_empty()
            && let Value::Object(base) = &mut obj
        {
            let overrides_key = Key::Property(JSCalendarProperty::RecurrenceOverrides);
            let mut overrides = match base.key_position(&overrides_key) {
                Some(pos) => base.as_mut_vec().remove(pos).1,
                None => Value::new_object(),
            };
            if let Value::Object(overrides) = &mut overrides {
                let mut diff = OverrideDiff::with_budget(base, mem::take(copy_budget));
                let duration_key = Key::Property(JSCalendarProperty::Duration);
                let mut slots = overrides
                    .as_vec()
                    .iter()
                    .enumerate()
                    .filter_map(|(position, (key, value))| match key {
                        Key::Property(JSCalendarProperty::DateTime(recurrence_id)) => Some((
                            *recurrence_id,
                            (
                                position,
                                value
                                    .as_object()
                                    .and_then(|period| period.lookup(&duration_key))
                                    .cloned(),
                            ),
                        )),
                        _ => None,
                    })
                    .collect::<AHashMap<_, _>>();
                for (recurrence_id, recurrence) in self.recurrence_overrides {
                    let inherited = recurrence.inherited();
                    let instance = recurrence
                        .into_object(copy_budget)
                        .into_object()
                        .unwrap_or_default();
                    let mut patch = diff.diff(recurrence_id, instance, inherited);
                    match slots.entry(recurrence_id) {
                        Entry::Occupied(slot) => {
                            let (position, period_duration) = slot.get();
                            if inherited == Inherited::StartAndEnd
                                && let Some(duration) = period_duration
                            {
                                patch.upsert(duration_key.clone(), duration.clone());
                            }
                            if let Some((_, value)) = overrides.as_mut_vec().get_mut(*position) {
                                *value = Value::Object(patch);
                            }
                        }
                        Entry::Vacant(slot) => {
                            slot.insert((overrides.as_vec().len(), None));
                            overrides.insert_unchecked(
                                Key::Property(JSCalendarProperty::DateTime(recurrence_id)),
                                Value::Object(patch),
                            );
                        }
                    }
                }
                *copy_budget = diff.into_budget();
            }
            base.insert_unchecked(overrides_key, overrides);
        }

        obj.apply_jsprops(override_patches);

        obj
    }

    pub(super) fn into_root_object(
        self,
        copy_budget: &mut CopyBudget,
    ) -> Value<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>> {
        let has_version = matches!(
            self.component_type,
            ICalendarComponentType::VCalendar
                | ICalendarComponentType::VEvent
                | ICalendarComponentType::VTodo
        );
        let mut obj = self.into_object(copy_budget);
        if has_version && let Value::Object(map) = &mut obj {
            map.upsert(
                Key::Property(JSCalendarProperty::Version),
                Value::Str(JSCALENDAR_VERSION.into()),
            );
        }
        obj
    }

    pub(super) fn set_map_component(&mut self) {
        self.map_component = true;
    }

    pub(super) fn set_is_recurrence_instance(&mut self) {
        self.is_recurrence_instance = true;
    }

    fn inherited(&self) -> Inherited {
        if self
            .entries
            .contains_key(&Key::Property(JSCalendarProperty::Start))
        {
            Inherited::Nothing
        } else if self.has_end {
            Inherited::Start
        } else {
            Inherited::StartAndEnd
        }
    }

    pub(super) fn has_start_or_due(&self) -> bool {
        self.entries
            .contains_key(&Key::Property(JSCalendarProperty::Start))
            || self
                .entries
                .contains_key(&Key::Property(JSCalendarProperty::Due))
    }

    pub(super) fn inherit_time_zone(&mut self, tz: Option<Tz>) {
        if self
            .entries
            .contains_key(&Key::Property(JSCalendarProperty::Start))
            || (tz.is_none() && self.due.is_some())
        {
            return;
        }
        if let Some(due) = self.due {
            self.entries.insert(
                Key::Property(JSCalendarProperty::Due),
                Value::Element(JSCalendarValue::DateTime(JSCalendarDateTime::local_in(
                    due, tz,
                ))),
            );
        }
        self.tz_start = tz;
    }

    pub(super) fn start_at_recurrence_id(&mut self) {
        if let Some(recurrence_id) = self.recurrence_id
            && !self.has_start_or_due()
        {
            self.entries.insert(
                Key::Property(JSCalendarProperty::Start),
                Value::Element(JSCalendarValue::DateTime(JSCalendarDateTime::new(
                    recurrence_id.naive_timestamp(),
                    true,
                ))),
            );
            if self.recurrence_id_is_date {
                self.default_to_one_day();
            }
        }
    }

    pub(super) fn default_to_one_day(&mut self) {
        if self.has_end || self.component_type != ICalendarComponentType::VEvent {
            return;
        }
        self.entries.insert(
            Key::Property(JSCalendarProperty::Duration),
            Value::Element(JSCalendarValue::Duration(ICalendarDuration::from_days(1))),
        );
        if self.include_ical_components {
            self.ical_converted_properties.insert(
                JSCalendarProperty::Duration::<I>.to_string().into_owned(),
                ICalendarConvertedProperty {
                    name: Some(ICalendarProperty::Dtstart),
                    ..Default::default()
                },
            );
        }
    }

    pub(super) fn recurrence_sequence(&self) -> Option<i64> {
        self.recurrence_id.map(|_| {
            self.entries
                .get(&Key::Property(JSCalendarProperty::Sequence))
                .and_then(Value::as_i64)
                .unwrap_or_default()
        })
    }

    pub(super) fn privacy(&self) -> Option<JSCalendarPrivacy> {
        match self
            .entries
            .get(&Key::Property(JSCalendarProperty::Privacy))?
        {
            Value::Element(JSCalendarValue::Privacy(privacy)) => Some(*privacy),
            _ => Some(JSCalendarPrivacy::Private),
        }
    }

    pub(super) fn raise_privacy(&mut self, privacy: JSCalendarPrivacy) {
        if self.privacy().unwrap_or(JSCalendarPrivacy::Public) < privacy {
            self.entries.insert(
                Key::Property(JSCalendarProperty::Privacy),
                Value::Element(JSCalendarValue::Privacy(privacy)),
            );
            self.patch_objects.retain(|(pointer, _)| {
                !matches!(
                    pointer.first(),
                    Some(JsonPointerItem::Key(Key::Property(
                        JSCalendarProperty::Privacy
                    )))
                )
            });
        }
    }

    pub(super) fn merge_privacy(&mut self, privacy: JSCalendarPrivacy) {
        let privacy = self
            .privacy()
            .map_or(privacy, |current| current.max(privacy));
        self.entries.insert(
            Key::Property(JSCalendarProperty::Privacy),
            Value::Element(JSCalendarValue::Privacy(privacy)),
        );
    }

    pub(super) fn remove_forbidden_override_patches(&mut self) {
        self.entries.retain(|key, _| {
            !matches!(key, Key::Property(property) if property.is_forbidden_override_patch())
        });
        self.patch_objects
            .retain(|(pointer, _)| !JSCalendarProperty::is_forbidden_override_pointer(pointer));
        self.ical_converted_properties.retain(|converted_to, _| {
            !Key::<JSCalendarProperty<I>>::Borrowed(converted_to).is_series_converted_property()
        });
    }

    pub(super) fn find_participant_by_address(
        &mut self,
        address: &str,
        copy_budget: &mut CopyBudget,
    ) -> Option<String> {
        let participants = self
            .entries
            .get(&Key::Property(JSCalendarProperty::Participants))?
            .as_object()?;
        let position = if participants.len() <= SCAN_LIMIT
            || !mem::replace(&mut self.has_address_lookup, true)
        {
            participants
                .iter()
                .position(|(_, participant)| has_address(participant, address))
        } else {
            self.participants_by_address
                .get_or_insert_default()
                .find(participants, address)
        }?;
        participants
            .as_vec()
            .get(position)
            .map(|(key, _)| key.to_string())
            .filter(|id| id.len() <= MAX_UNCHARGED_ID_LENGTH || copy_budget.take(id.len()))
            .map(Cow::into_owned)
    }

    #[inline]
    pub(super) fn get_mut_object_or_insert(
        &mut self,
        key: JSCalendarProperty<I>,
    ) -> &mut Map<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>> {
        self.entries
            .entry(Key::Property(key))
            .or_insert_with(|| Value::Object(Map::from(Vec::new())))
            .as_object_mut()
            .unwrap()
    }
}

#[inline]
fn member_position<P: Hash + Eq, I: JSCalendarId, B: JSCalendarId>(
    indexes: &mut PositionIndexes<P>,
    path: P,
    members: &Map<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
    key: &Key<'static, JSCalendarProperty<I>>,
) -> Option<usize> {
    if members.len() <= SCAN_LIMIT {
        members.key_position(key)
    } else {
        indexes.position(path, members.as_vec(), key)
    }
}

#[inline]
pub(super) fn upsert_member<P: Hash + Eq, I: JSCalendarId, B: JSCalendarId>(
    indexes: &mut PositionIndexes<P>,
    path: P,
    members: &mut Map<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
    key: Key<'static, JSCalendarProperty<I>>,
    value: Value<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
) {
    if members.len() <= SCAN_LIMIT {
        members.upsert(key, value);
    } else {
        indexes.upsert(path, members.as_mut_vec(), key, value);
    }
}

fn calendar_address<'x, I: JSCalendarId, B: JSCalendarId>(
    participant: &'x Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
) -> Option<&'x str> {
    match participant.lookup(&Key::Property(JSCalendarProperty::CalendarAddress))? {
        Value::Str(address) => Some(address.as_ref()),
        _ => None,
    }
}

fn has_address<I: JSCalendarId, B: JSCalendarId>(
    participant: &Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
    address: &str,
) -> bool {
    participant
        .as_object()
        .and_then(calendar_address)
        .is_some_and(|value| value == address)
}

impl AddressIndex {
    fn entry<I: JSCalendarId, B: JSCalendarId>(
        &self,
        participant: &Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        position: usize,
    ) -> Option<(u64, usize)> {
        calendar_address(participant).map(|address| (self.state.hash_one(address), position))
    }

    fn replace(&mut self, old: Option<(u64, usize)>, new: Option<(u64, usize)>) {
        if old != new {
            if let Some(old) = old {
                self.positions.remove(&old);
            }
            self.positions.extend(new);
        }
    }

    fn find<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        participants: &Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        address: &str,
    ) -> Option<usize> {
        let participants = participants.as_vec();
        for (position, (_, participant)) in participants.iter().enumerate().skip(self.indexed) {
            let entry = participant
                .as_object()
                .and_then(|participant| self.entry(participant, position));
            self.positions.extend(entry);
        }
        self.indexed = participants.len();

        let hash = self.state.hash_one(address);
        self.positions
            .range((hash, 0)..=(hash, usize::MAX))
            .map(|(_, position)| *position)
            .find(|position| {
                participants
                    .get(*position)
                    .is_some_and(|(_, participant)| has_address(participant, address))
            })
    }
}

impl JSCalendarDateTime {
    pub(super) fn local_in(dt: ZonedDateTime, tz: Option<Tz>) -> Self {
        JSCalendarDateTime::new(
            if dt.timezone().is_floating() || tz == Some(dt.timezone()) {
                dt.naive_timestamp()
            } else {
                dt.with_timezone(tz.unwrap_or_default()).naive_timestamp()
            },
            true,
        )
    }
}

impl EntryState {
    pub(super) fn new(entry: ICalendarEntry, keep_converted_path: bool) -> Self {
        Self {
            entry,
            converted_to: None,
            map_name: false,
            keep_converted_path,
        }
    }

    pub(super) fn set_converted_to(&mut self, converted_to: impl FnOnce() -> String) {
        self.converted_to = Some(ConvertedTo::Pointer(
            if self.keep_converted_path && (self.map_name || !self.entry.params.is_empty()) {
                converted_to()
            } else {
                String::new()
            },
        ));
    }

    pub(super) fn set_converted_to_property<I: JSCalendarId>(
        &mut self,
        property: &JSCalendarProperty<I>,
    ) {
        self.converted_to = Some(match property.static_name() {
            Some(name) => ConvertedTo::Name(name),
            None => ConvertedTo::Pointer(String::from_pointer([property.to_string().as_ref()])),
        });
    }

    pub(super) fn set_map_name(&mut self) {
        self.map_name = true;
    }

    pub(super) fn into_jcal<I: JSCalendarId, B: JSCalendarId>(
        mut self,
    ) -> Value<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>> {
        let mut value_type = None;
        let mut params = ICalendarParams::default();

        self.jcal_parameters(&mut params, &mut value_type);

        let values = if self.entry.values.len() == 1 {
            self.entry
                .values
                .into_iter()
                .next()
                .unwrap()
                .into_jscalendar_value(value_type.as_ref())
        } else {
            let mut values = Vec::with_capacity(self.entry.values.len());
            for value in self.entry.values {
                values.push(value.into_jscalendar_value(value_type.as_ref()));
            }
            Value::Array(values)
        };
        Value::Array(vec![
            Value::Str(self.entry.name.into_string().into_ascii_lowercase().into()),
            Value::Object(
                params
                    .into_jscalendar_value()
                    .unwrap_or(Map::from(Vec::new())),
            ),
            Value::Str(
                value_type
                    .map(|v| v.into_string())
                    .unwrap_or(Cow::Borrowed("unknown")),
            ),
            values,
        ])
    }

    pub(super) fn jcal_parameters<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        params: &mut ICalendarParams<I, B>,
        value_type: &mut Option<IanaType<ICalendarValueType, String>>,
    ) {
        if self.entry.params.is_empty() {
            return;
        }
        let (default_type, _) = self.entry.name.default_types();
        let default_type = default_type.unwrap_ical();

        for param in std::mem::take(&mut self.entry.params) {
            if matches!(param.name, ICalendarParameterName::Value) {
                if let Some(v) = param
                    .value
                    .into_value_type()
                    .filter(|v| !v.is_iana_and(|v| v == &default_type))
                {
                    *value_type = Some(v);
                }
            } else if let (ICalendarParameterName::Range, ICalendarParameterValue::Bool(true)) =
                (&param.name, &param.value)
            {
                params.push(param.name, Value::Str("THISANDFUTURE".into()));
            } else if let Some(value) = param.value.into_text() {
                params.push(param.name, Value::Str(value));
            }
        }
    }
}

impl ConvertedTo {
    fn into_string(self) -> String {
        match self {
            ConvertedTo::Name(name) => String::from_pointer([name]),
            ConvertedTo::Pointer(pointer) => pointer,
        }
    }
}

impl LinkIds {
    fn unique(&mut self, base: String) -> String {
        let Some(mut suffix) = self.0.get_mut(&base).map(|link| link.next_suffix) else {
            return base;
        };
        let unique = loop {
            let candidate = format!("{base}-{suffix}");
            suffix = suffix.saturating_add(1);
            if !self.0.contains_key(&candidate) {
                break candidate;
            }
        };
        if let Some(link) = self.0.get_mut(&base) {
            link.next_suffix = suffix;
        }
        unique
    }

    fn position<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        links: &mut Map<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        key: String,
        value: impl FnOnce() -> Value<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
    ) -> usize {
        if let Some(link) = self.0.get_mut(&key) {
            return link.position;
        }
        let position = links.len();
        links.insert_unchecked(Key::Owned(key.clone()), value());
        self.0.push(
            key,
            LinkId {
                position,
                next_suffix: 2,
            },
        );
        position
    }
}

impl ICalendar {
    pub(super) fn binary_link_sizes(&self) -> impl Iterator<Item = usize> + '_ {
        self.blob_binaries().map(<[u8]>::len)
    }
}

impl ICalendarEntry {
    pub(super) fn member_id(&self, max_length: usize) -> Option<&str> {
        self.jsid().filter(|jsid| jsid.len() <= max_length)
    }

    pub fn participant_id(&self) -> Option<Cow<'_, str>> {
        if let Some(jsid) = self.member_id(MAX_ID_LENGTH) {
            return Some(Cow::Borrowed(jsid));
        }
        match self.values.first()? {
            ICalendarValue::Text(address) => Some(Cow::Owned(uuid5(address))),
            ICalendarValue::Uri(Uri::Location(address)) => Some(Cow::Owned(uuid5(address))),
            ICalendarValue::Uri(uri) => Some(Cow::Owned(uuid5(uri.to_unwrapped_string()))),
            _ => None,
        }
    }
}

pub(super) struct ICalendarBinary {
    pub(super) data: Vec<u8>,
    pub(super) content_type: Option<String>,
    pub(super) is_data_uri: bool,
}

impl ICalendarBinary {
    pub(super) fn into_value(self) -> ICalendarValue {
        if self.is_data_uri {
            ICalendarValue::Uri(Uri::Data(Box::new(Data {
                content_type: self.content_type,
                data: self.data,
            })))
        } else {
            ICalendarValue::Binary(self.data)
        }
    }
}

impl ICalendarValue {
    pub(super) fn is_binary(&self) -> bool {
        self.binary_bytes().is_some()
    }

    pub(super) fn into_binary(self) -> Option<ICalendarBinary> {
        match self {
            ICalendarValue::Binary(data) => Some(ICalendarBinary {
                data,
                content_type: None,
                is_data_uri: false,
            }),
            ICalendarValue::Uri(Uri::Data(data)) => Some(ICalendarBinary {
                data: data.data,
                content_type: data.content_type,
                is_data_uri: true,
            }),
            _ => None,
        }
    }

    pub(super) fn uri_to_string(self, media_type: Option<String>) -> Self {
        match self {
            ICalendarValue::Uri(uri) => ICalendarValue::Text(uri.into_unwrapped_string()),
            ICalendarValue::Binary(data) => ICalendarValue::Text(
                Uri::Data(Box::new(Data {
                    content_type: media_type,
                    data,
                }))
                .into_unwrapped_string(),
            ),
            other => other,
        }
    }
}
