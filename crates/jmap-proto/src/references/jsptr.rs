/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    method::{
        PropertyWrapper,
        availability::{BusyPeriod, GetAvailabilityResponse},
        changes::ChangesResponse,
        copy::{CopyBlobResponse, CopyResponse},
        get::GetResponse,
        import::ImportEmailResponse,
        parse::ParseResponse,
        query::QueryResponse,
        query_changes::{AddedItem, QueryChangesResponse},
        set::SetResponse,
    },
    object::{
        AnyId, JmapObject, JmapObjectId,
        calendar_event_notification::{
            CalendarEventNotificationGetResponse, CalendarEventNotificationObject, ResponseProperty,
        },
    },
    request::{
        MaybeInvalid,
        reference::{MaybeIdReference, ResultReference},
    },
};
use compact_str::format_compact;
use jmap_tools::{Element, JsonPointerItem, JsonPointerIter, Key, Null, Property, Value};
use std::{borrow::Cow, str::FromStr};
use types::{blob::BlobId, id::Id};

pub(crate) trait ResponsePtr {
    fn eval_jptr<R: ReferenceResults>(&self, _: JsonPointerIter<'_, Null>, _: &mut R) -> bool {
        false
    }
}

pub(crate) trait ReferenceResults: Default {
    fn reserve(&mut self, additional: usize);

    fn push_id(&mut self, id: AnyId);

    fn push_property<T: Property>(&mut self, property: &T);

    fn set_null(&mut self) {}
}

trait EvalPointer {
    fn eval_leaf(self, push: impl FnOnce()) -> bool;

    fn eval_map<'a, V: ResponsePtr + 'a, R: ReferenceResults>(
        self,
        results: &mut R,
        get: impl FnOnce(&str) -> Option<&'a V>,
        values: impl Iterator<Item = &'a V>,
    ) -> bool;
}

pub(crate) trait FromAnyId: Sized {
    fn from_any_id(id: AnyId) -> Option<Self>;
}

pub(crate) struct ResolvedIds<V> {
    ids: Vec<V>,
    has_invalid: bool,
}

#[derive(Default)]
pub(crate) struct ResolvedProperties {
    properties: Vec<Cow<'static, str>>,
    has_invalid: bool,
    is_null: bool,
}

impl<T> ResponsePtr for Vec<T>
where
    T: ResponsePtr,
{
    fn eval_jptr<R: ReferenceResults>(
        &self,
        mut pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        match pointer.next() {
            Some(JsonPointerItem::Number(n)) => self
                .get(*n as usize)
                .is_some_and(|v| v.eval_jptr(pointer, results)),
            Some(JsonPointerItem::Wildcard | JsonPointerItem::Root) | None => {
                results.reserve(self.len());
                for v in self {
                    v.eval_jptr(pointer.clone(), results);
                }
                true
            }
            _ => false,
        }
    }
}

impl<'ctx, P, E> ResponsePtr for Value<'ctx, P, E>
where
    P: Property,
    E: Element<Property = P> + JmapObjectId,
{
    fn eval_jptr<R: ReferenceResults>(
        &self,
        mut pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        match pointer.next() {
            Some(JsonPointerItem::Key(key)) => key
                .as_string_key()
                .and_then(|key| self.as_object()?.get(&Key::Borrowed(key)))
                .is_some_and(|v| v.eval_jptr(pointer, results)),
            Some(JsonPointerItem::Number(n)) => match self {
                Value::Array(values) => values.get(*n as usize),
                Value::Object(map) => map.get(&Key::Owned(n.to_string())),
                _ => None,
            }
            .is_some_and(|v| v.eval_jptr(pointer, results)),
            Some(JsonPointerItem::Wildcard) => match self {
                Value::Array(values) => {
                    for v in values {
                        v.eval_jptr(pointer.clone(), results);
                    }
                    true
                }
                Value::Object(map) => {
                    for v in map.values() {
                        v.eval_jptr(pointer.clone(), results);
                    }
                    true
                }
                _ => false,
            },
            Some(JsonPointerItem::Invalid(_)) => false,
            Some(JsonPointerItem::Root) | None => {
                match self {
                    Value::Element(e) => {
                        if let Some(id) = e.as_any_id() {
                            results.push_id(id);
                        }
                    }
                    Value::Array(list) => {
                        results.reserve(list.len());
                        for item in list {
                            if let Value::Element(e) = item
                                && let Some(id) = e.as_any_id()
                            {
                                results.push_id(id);
                            }
                        }
                    }
                    _ => (),
                }
                true
            }
        }
    }
}

impl<T: ResponsePtr> ResponsePtr for Option<T> {
    fn eval_jptr<R: ReferenceResults>(
        &self,
        mut pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        match self {
            Some(value) => value.eval_jptr(pointer, results),
            None => pointer.next().is_none(),
        }
    }
}

impl EvalPointer for JsonPointerIter<'_, Null> {
    fn eval_leaf(mut self, push: impl FnOnce()) -> bool {
        let is_leaf = self.next().is_none();
        if is_leaf {
            push();
        }
        is_leaf
    }

    fn eval_map<'a, V: ResponsePtr + 'a, R: ReferenceResults>(
        mut self,
        results: &mut R,
        get: impl FnOnce(&str) -> Option<&'a V>,
        values: impl Iterator<Item = &'a V>,
    ) -> bool {
        match self.next() {
            Some(JsonPointerItem::Key(key)) => key
                .as_string_key()
                .and_then(get)
                .is_some_and(|value| value.eval_jptr(self, results)),
            Some(JsonPointerItem::Number(n)) => {
                get(&n.to_string()).is_some_and(|value| value.eval_jptr(self, results))
            }
            Some(JsonPointerItem::Wildcard) => {
                for value in values {
                    value.eval_jptr(self.clone(), results);
                }
                true
            }
            Some(JsonPointerItem::Root) | None => true,
            Some(JsonPointerItem::Invalid(_)) => false,
        }
    }
}

impl ResponsePtr for Id {
    fn eval_jptr<R: ReferenceResults>(
        &self,
        pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        pointer.eval_leaf(|| results.push_id(AnyId::Id(*self)))
    }
}

impl ResponsePtr for BlobId {
    fn eval_jptr<R: ReferenceResults>(
        &self,
        pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        pointer.eval_leaf(|| results.push_id(self.clone().into()))
    }
}

impl<T: Property> ResponsePtr for PropertyWrapper<T> {
    fn eval_jptr<R: ReferenceResults>(
        &self,
        pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        pointer.eval_leaf(|| results.push_property(&self.0))
    }
}

impl<T: JmapObject> ResponsePtr for GetResponse<T> {
    fn eval_jptr<R: ReferenceResults>(
        &self,
        mut pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        match pointer.next().and_then(|item| item.as_string_key()) {
            Some("list") => self.list.eval_jptr(pointer, results),
            _ => false,
        }
    }
}

impl<T: JmapObject> ResponsePtr for ChangesResponse<T> {
    fn eval_jptr<R: ReferenceResults>(
        &self,
        mut pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        if let Some(property) = pointer.next().and_then(|item| item.as_string_key()) {
            hashify::fnc_map!(property.as_bytes(),
                "created" => {
                    self.created.eval_jptr(pointer, results)
                },
                "updated" => {
                    self.updated.eval_jptr(pointer, results)
                },
                "updatedProperties" => {
                    if let Some(properties) = &self.updated_properties {
                        properties.eval_jptr(pointer, results)
                    } else {
                        pointer.eval_leaf(|| results.set_null())
                    }
                },
                _ => { false }
            )
        } else {
            false
        }
    }
}

impl<T: JmapObject> ResponsePtr for SetResponse<T> {
    fn eval_jptr<R: ReferenceResults>(
        &self,
        mut pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        match pointer.next().and_then(|item| item.as_string_key()) {
            Some("created") => {
                pointer.eval_map(results, |key| self.created.get(key), self.created.values())
            }
            Some("updated") => pointer.eval_map(
                results,
                |key| Id::from_str(key).ok().and_then(|id| self.updated.get(&id)),
                self.updated.values(),
            ),
            Some("destroyed") => self.destroyed.eval_jptr(pointer, results),
            _ => false,
        }
    }
}

impl<T: JmapObject> ResponsePtr for CopyResponse<T> {
    fn eval_jptr<R: ReferenceResults>(
        &self,
        mut pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        match pointer.next().and_then(|item| item.as_string_key()) {
            Some("created") => {
                pointer.eval_map(results, |key| self.created.get(key), self.created.values())
            }
            _ => false,
        }
    }
}

impl ResponsePtr for CopyBlobResponse {}

impl<T: JmapObject> ResponsePtr for ParseResponse<T> {}

impl ResponsePtr for ImportEmailResponse {
    fn eval_jptr<R: ReferenceResults>(
        &self,
        mut pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        match pointer.next().and_then(|item| item.as_string_key()) {
            Some("created") => {
                pointer.eval_map(results, |key| self.created.get(key), self.created.values())
            }
            _ => false,
        }
    }
}

impl ResponsePtr for QueryResponse {
    fn eval_jptr<R: ReferenceResults>(
        &self,
        mut pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        match pointer.next().and_then(|item| item.as_string_key()) {
            Some("ids") => self.ids.eval_jptr(pointer, results),
            _ => false,
        }
    }
}

impl ResponsePtr for QueryChangesResponse {
    fn eval_jptr<R: ReferenceResults>(
        &self,
        mut pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        match pointer.next().and_then(|item| item.as_string_key()) {
            Some("added") => self.added.eval_jptr(pointer, results),
            _ => false,
        }
    }
}

impl ResponsePtr for AddedItem {
    fn eval_jptr<R: ReferenceResults>(
        &self,
        mut pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        match pointer.next().and_then(|item| item.as_string_key()) {
            Some("id") => pointer.eval_leaf(|| results.push_id(AnyId::Id(self.id))),
            _ => false,
        }
    }
}

impl ResponsePtr for CalendarEventNotificationGetResponse {
    fn eval_jptr<R: ReferenceResults>(
        &self,
        mut pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        match pointer.next().and_then(|item| item.as_string_key()) {
            Some("list") => self.list.eval_jptr(pointer, results),
            _ => false,
        }
    }
}

impl ResponsePtr for CalendarEventNotificationObject {
    fn eval_jptr<R: ReferenceResults>(
        &self,
        mut pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        match pointer.next().and_then(|item| item.as_string_key()) {
            Some("id") => pointer.eval_leaf(|| results.push_id(AnyId::Id(self.id))),
            Some("calendarEventId") => match &self.calendar_event_id {
                ResponseProperty::Requested(id) => id.eval_jptr(pointer, results),
                ResponseProperty::NotRequested => false,
            },
            Some("event") => match &self.event {
                ResponseProperty::Requested(Some(event)) => event.0.eval_jptr(pointer, results),
                ResponseProperty::Requested(None) => pointer.next().is_none(),
                ResponseProperty::NotRequested => false,
            },
            _ => false,
        }
    }
}

impl ResponsePtr for GetAvailabilityResponse {
    fn eval_jptr<R: ReferenceResults>(
        &self,
        mut pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        match pointer.next().and_then(|item| item.as_string_key()) {
            Some("list") => self.list.eval_jptr(pointer, results),
            _ => false,
        }
    }
}

impl ResponsePtr for BusyPeriod {
    fn eval_jptr<R: ReferenceResults>(
        &self,
        mut pointer: JsonPointerIter<'_, Null>,
        results: &mut R,
    ) -> bool {
        match pointer.next().and_then(|item| item.as_string_key()) {
            Some("event") => match &self.event {
                Some(event) => event.0.eval_jptr(pointer, results),
                None => pointer.next().is_none(),
            },
            _ => false,
        }
    }
}

impl<V> Default for ResolvedIds<V> {
    fn default() -> Self {
        ResolvedIds {
            ids: Vec::new(),
            has_invalid: false,
        }
    }
}

impl<V: FromAnyId> ReferenceResults for ResolvedIds<V> {
    fn reserve(&mut self, additional: usize) {
        self.ids.reserve(additional);
    }

    fn push_id(&mut self, id: AnyId) {
        match V::from_any_id(id) {
            Some(id) => self.ids.push(id),
            None => self.has_invalid = true,
        }
    }

    fn push_property<T: Property>(&mut self, _: &T) {
        self.has_invalid = true;
    }
}

impl ReferenceResults for ResolvedProperties {
    fn reserve(&mut self, additional: usize) {
        self.properties.reserve(additional);
    }

    fn push_id(&mut self, _: AnyId) {
        self.has_invalid = true;
    }

    fn push_property<T: Property>(&mut self, property: &T) {
        self.properties.push(property.to_cow());
    }

    fn set_null(&mut self) {
        self.is_null = true;
    }
}

impl<T: FromStr + TryFrom<AnyId>> FromAnyId for MaybeIdReference<T> {
    fn from_any_id(id: AnyId) -> Option<Self> {
        T::try_from(id).ok().map(MaybeIdReference::Id)
    }
}

impl<T: FromStr + TryFrom<AnyId>> FromAnyId for MaybeInvalid<T> {
    fn from_any_id(id: AnyId) -> Option<Self> {
        T::try_from(id).ok().map(MaybeInvalid::Value)
    }
}

impl<V> ResolvedIds<V> {
    pub fn into_ids(self, rr: &ResultReference) -> trc::Result<Vec<V>> {
        if self.has_invalid {
            Err(trc::JmapEvent::InvalidResultReference
                .into_err()
                .details(format_compact!(
                    "Failed to evaluate {rr} result reference: Invalid Id type."
                )))
        } else {
            Ok(self.ids)
        }
    }
}

impl ResolvedProperties {
    pub fn into_properties<T: Property + FromStr>(
        self,
        rr: &ResultReference,
    ) -> trc::Result<Option<Vec<MaybeInvalid<T>>>> {
        if self.is_null {
            return Ok(None);
        }
        match self
            .properties
            .iter()
            .map(|property| T::from_str(property).map(MaybeInvalid::Value))
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(properties) if !self.has_invalid => Ok(Some(properties)),
            _ => Err(trc::JmapEvent::InvalidResultReference
                .into_err()
                .details(format_compact!(
                    "Failed to evaluate {rr} result reference: Invalid property."
                ))),
        }
    }
}
