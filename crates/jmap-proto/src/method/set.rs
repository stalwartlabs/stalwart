/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{JmapObjects, ahash_is_empty};
use crate::{
    error::set::SetError,
    object::{JmapObject, JmapObjectId},
    request::{
        MaybeInvalid,
        deserialize::{DeserializeArguments, deserialize_request},
        reference::{MaybeResultReference, ResultReference},
    },
    response::Response,
    types::state::{ExpectedState, State},
};
use ahash::{AHashMap, AHashSet};
use jmap_tools::{Key, Map, Value};
use serde::{Deserialize, Deserializer};
use types::id::Id;
use utils::map::vec_map::VecMap;

const MAX_SCANNED_IDS: usize = 16;

#[derive(Debug, Clone)]
#[allow(clippy::type_complexity)]
pub struct SetRequest<'x, T: JmapObject> {
    pub account_id: Id,
    pub if_in_state: Option<State>,
    pub create: Option<VecMap<String, Value<'x, T::Property, T::Element>>>,
    pub update: Option<VecMap<MaybeInvalid<Id>, Value<'x, T::Property, T::Element>>>,
    pub destroy: Option<MaybeResultReference<Vec<MaybeInvalid<Id>>>>,
    pub arguments: T::SetArguments<'x>,
    pub not_created: VecMap<String, SetError<T::Property>>,
    pub not_updated: VecMap<MaybeInvalid<Id>, SetError<T::Property>>,
    pub refused_creates: Vec<Value<'x, T::Property, T::Element>>,
    pub refused_updates: Vec<(MaybeInvalid<Id>, Value<'x, T::Property, T::Element>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetOperations {
    pub create: bool,
    pub update: bool,
    pub destroy: bool,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
#[allow(clippy::type_complexity)]
pub struct SetResponse<T: JmapObject> {
    #[serde(rename = "accountId")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<Id>,

    #[serde(rename = "oldState")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_state: Option<State>,

    #[serde(rename = "newState")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_state: Option<State>,

    #[serde(rename = "created")]
    #[serde(skip_serializing_if = "ahash_is_empty")]
    pub created: AHashMap<String, Value<'static, T::Property, T::Element>>,

    #[serde(rename = "updated")]
    #[serde(skip_serializing_if = "VecMap::is_empty")]
    pub updated: VecMap<Id, Option<Value<'static, T::Property, T::Element>>>,

    #[serde(rename = "destroyed")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub destroyed: Vec<Id>,

    #[serde(rename = "notCreated")]
    #[serde(skip_serializing_if = "VecMap::is_empty")]
    pub not_created: VecMap<String, SetError<T::Property>>,

    #[serde(rename = "notUpdated")]
    #[serde(skip_serializing_if = "VecMap::is_empty")]
    pub not_updated: VecMap<MaybeInvalid<Id>, SetError<T::Property>>,

    #[serde(rename = "notDestroyed")]
    #[serde(skip_serializing_if = "VecMap::is_empty")]
    pub not_destroyed: VecMap<MaybeInvalid<Id>, SetError<T::Property>>,
}

impl<'de, T: JmapObject> DeserializeArguments<'de> for SetRequest<'de, T> {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"accountId" => {
                self.account_id = crate::request::deserialize_account_id(map)?;
            },
            b"ifInState" => {
                self.if_in_state = map.next_value::<ExpectedState>()?.0;
            },
            b"create" => {
                self.create = map.next_value::<Option<JmapObjects<_, _, _>>>()?.map(|objects| objects.0);
            },
            b"update" => {
                self.update = map.next_value::<Option<JmapObjects<_, _, _>>>()?.map(|objects| objects.0);
            },
            b"destroy" => {
                self.destroy = map.next_value::<Option<Vec<MaybeInvalid<Id>>>>()?.map(MaybeResultReference::Value);
            },
            b"#destroy" => {
                self.destroy = Some(MaybeResultReference::Reference(map.next_value::<ResultReference>()?));
            }
            _ => {
                self.arguments.deserialize_argument(key, map)?;
            }
        );

        Ok(())
    }
}

impl<'de, T: JmapObject> Deserialize<'de> for SetRequest<'de, T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_request(deserializer)
    }
}

impl<'x, T: JmapObject> Default for SetRequest<'x, T> {
    fn default() -> Self {
        Self {
            account_id: Id::default(),
            if_in_state: None,
            create: None,
            update: None,
            destroy: None,
            arguments: T::SetArguments::default(),
            not_created: VecMap::new(),
            not_updated: VecMap::new(),
            refused_creates: Vec::new(),
            refused_updates: Vec::new(),
        }
    }
}

impl<'x, T: JmapObject> SetRequest<'x, T> {
    pub fn operations(&self) -> SetOperations {
        SetOperations {
            create: self.create.as_ref().is_some_and(|objs| !objs.is_empty()),
            update: self.update.as_ref().is_some_and(|objs| !objs.is_empty()),
            destroy: self.destroy.as_ref().is_some_and(|objs| match objs {
                MaybeResultReference::Value(ids) => !ids.is_empty(),
                MaybeResultReference::Reference(_) => true,
            }),
        }
    }

    pub fn validate(&self, max_objects_in_set: usize) -> trc::Result<()> {
        if self.create.as_ref().map_or(0, |objs| objs.len())
            + self.update.as_ref().map_or(0, |objs| objs.len())
            + self.destroy.as_ref().map_or(0, |objs| {
                if let MaybeResultReference::Value(ids) = objs {
                    ids.len()
                } else {
                    0
                }
            })
            > max_objects_in_set
        {
            Err(trc::JmapEvent::RequestTooLarge.into_err())
        } else {
            Ok(())
        }
    }

    pub fn has_updates(&self) -> bool {
        self.update.as_ref().is_some_and(|objs| !objs.is_empty())
    }

    pub fn has_creates(&self) -> bool {
        self.create.as_ref().is_some_and(|objs| !objs.is_empty())
    }

    pub fn unwrap_create(&mut self) -> VecMap<String, Value<'x, T::Property, T::Element>> {
        self.create.take().unwrap_or_default()
    }

    pub fn unwrap_update(
        &mut self,
    ) -> VecMap<MaybeInvalid<Id>, Value<'x, T::Property, T::Element>> {
        self.update.take().unwrap_or_default()
    }

    pub fn unwrap_destroy(&mut self) -> Vec<MaybeInvalid<Id>> {
        self.destroy
            .take()
            .map(|ids| ids.unwrap())
            .unwrap_or_default()
    }
}

impl<T: JmapObject> SetResponse<T> {
    pub fn from_request(request: &SetRequest<T>, max_objects: usize) -> trc::Result<Self> {
        let n_create = request.create.as_ref().map_or(0, |objs| objs.len());
        let n_update = request.update.as_ref().map_or(0, |objs| objs.len());
        let n_destroy = request.destroy.as_ref().map_or(0, |objs| {
            if let MaybeResultReference::Value(ids) = objs {
                ids.len()
            } else {
                0
            }
        });
        if n_create + n_update + n_destroy <= max_objects {
            Ok(SetResponse {
                account_id: if request.account_id.is_valid() {
                    request.account_id.into()
                } else {
                    None
                },
                new_state: None,
                old_state: None,
                created: AHashMap::with_capacity(n_create),
                updated: VecMap::with_capacity(n_update),
                destroyed: Vec::with_capacity(n_destroy),
                not_created: request.not_created.clone(),
                not_updated: request.not_updated.clone(),
                not_destroyed: VecMap::new(),
            })
        } else {
            Err(trc::JmapEvent::RequestTooLarge.into_err())
        }
    }

    pub fn with_state(mut self, state: State) -> Self {
        self.old_state = Some(state.clone());
        self.new_state = Some(state);
        self
    }

    pub fn collect_will_destroy(&mut self, ids: Vec<MaybeInvalid<Id>>) -> Vec<Id> {
        let mut will_destroy = Vec::with_capacity(ids.len());
        let mut seen = (ids.len() > MAX_SCANNED_IDS).then(|| AHashSet::with_capacity(ids.len()));
        for id in ids {
            match id {
                MaybeInvalid::Value(id) => {
                    let is_new = match &mut seen {
                        Some(seen) => seen.insert(id),
                        None => !will_destroy.contains(&id),
                    };
                    if is_new {
                        will_destroy.push(id);
                    }
                }
                invalid => self.not_destroyed.append(invalid, SetError::not_found()),
            }
        }
        will_destroy
    }

    pub fn created(&mut self, id: String, document_id: impl Into<T::Id>) {
        self.created_with_properties(id, document_id, []);
    }

    pub fn created_with_properties(
        &mut self,
        id: String,
        document_id: impl Into<T::Id>,
        properties: impl IntoIterator<Item = (T::Property, Value<'static, T::Property, T::Element>)>,
    ) {
        let properties = properties.into_iter();
        let (lower, upper) = properties.size_hint();
        let mut object = Map::with_capacity(upper.unwrap_or(lower) + 1);
        object.insert_unchecked(
            Key::Property(T::ID_PROPERTY),
            Value::Element(document_id.into().into()),
        );
        for (property, value) in properties {
            object.insert(property, value);
        }
        self.created.insert(id, Value::Object(object));
    }

    pub fn update_created_ids(&self, response: &mut Response) {
        response.created_ids.reserve(self.created.len());
        for (user_id, obj) in &self.created {
            if let Value::Object(obj) = obj
                && let Some(Value::Element(id)) = obj.get(&Key::Property(T::ID_PROPERTY))
                && let Some(id) = id.as_any_id()
            {
                response.created_ids.insert(user_id.clone(), id);
            }
        }
    }

    pub fn get_object_by_id(
        &mut self,
        id: Id,
    ) -> Option<&mut Value<'static, T::Property, T::Element>> {
        if let Some(entry) = self.updated.inner.iter_mut().rev().find(|kv| kv.key == id) {
            return Some(
                entry
                    .value
                    .get_or_insert_with(|| Value::Object(Map::with_capacity(1))),
            );
        }

        (&mut self.created)
            .into_iter()
            .map(|(_, obj)| obj)
            .find(|obj| {
                obj.as_object_and_get(&Key::Property(T::ID_PROPERTY))
                    .and_then(|v| v.as_element())
                    .and_then(|v| v.as_id())
                    .is_some_and(|oid| oid == id)
            })
    }

    pub fn has_changes(&self) -> bool {
        !self.created.is_empty() || !self.updated.is_empty() || !self.destroyed.is_empty()
    }

    pub fn has_failures(&self) -> bool {
        !self.not_created.is_empty()
            || !self.not_updated.is_empty()
            || !self.not_destroyed.is_empty()
    }

    pub fn add_server_set_property(
        &mut self,
        id: Id,
        property: T::Property,
        value: impl Into<Value<'static, T::Property, T::Element>>,
    ) {
        self.add_server_set_properties(id, [(property, value.into())]);
    }

    pub fn add_server_set_properties(
        &mut self,
        id: Id,
        properties: impl IntoIterator<Item = (T::Property, Value<'static, T::Property, T::Element>)>,
    ) {
        let mut properties = properties.into_iter().peekable();
        if properties.peek().is_none() {
            return;
        }
        if let Some(Value::Object(object)) = self.get_object_by_id(id) {
            for (property, value) in properties {
                object.insert(property, value);
            }
        } else {
            let mut object = Map::with_capacity(properties.size_hint().0);
            for (property, value) in properties {
                object.insert(property, value);
            }
            self.updated.append(id, Some(Value::Object(object)));
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap-proto/src/method/set/tests.rs"]
mod tests;
