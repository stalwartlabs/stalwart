/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    error::set::SetError,
    method::{
        availability::GetAvailabilityRequest,
        copy::{CopyBlobRequest, CopyRequest},
        get::GetRequest,
        import::ImportEmailRequest,
        mdn::{MdnParseRequest, MdnSendRequest},
        parse::ParseRequest,
        query::QueryRequest,
        query_changes::QueryChangesRequest,
        search_snippet::GetSearchSnippetRequest,
        set::{SetRequest, SetResponse},
        upload::{BlobUploadRequest, DataSourceObject},
    },
    object::{AnyId, JmapObject, JmapObjectId},
    references::{
        Graph, InvalidReference, ReferenceLinks, SortByReferences, eval::EvalObjectReferences,
    },
    request::{
        RequestMethod,
        reference::{MaybeIdReference, MaybeResultReference},
    },
    response::Response,
};
use ahash::AHashSet;
use compact_str::format_compact;
use jmap_tools::{Element, Key, Property, Value};
use std::mem;
use utils::map::vec_map::VecMap;

impl Response<'_> {
    pub fn resolve_references(&self, request: &mut RequestMethod) -> trc::Result<()> {
        match request {
            RequestMethod::Get(request) => request.resolve_references(self),
            RequestMethod::Set(request) => request.resolve_references(self),
            RequestMethod::Copy(request) => request.resolve_references(self),
            RequestMethod::Parse(request) => request.resolve_references(self),
            RequestMethod::Query(request) => request.resolve_references(self),
            RequestMethod::QueryChanges(request) => request.resolve_references(self),
            RequestMethod::ImportEmail(request) => request.resolve_references(self),
            RequestMethod::MdnSend(request) => request.resolve_references(self),
            RequestMethod::MdnParse(request) => request.resolve_references(self),
            RequestMethod::SearchSnippet(request) => request.resolve_references(self),
            RequestMethod::UploadBlob(request) => request.resolve_references(self),
            RequestMethod::Changes(_)
            | RequestMethod::ValidateScript(_)
            | RequestMethod::PasskeyRegistrationOptions(_)
            | RequestMethod::LookupBlob(_)
            | RequestMethod::Echo(_)
            | RequestMethod::Error(_) => Ok(()),
        }
    }

    fn validate_object_count(&self, count: usize) -> trc::Result<()> {
        if count > self.max_objects_in_set {
            Err(trc::JmapEvent::RequestTooLarge.into_err())
        } else {
            Ok(())
        }
    }
}

pub trait ResolveCreatedReference<P, E>
where
    P: Property,
    E: Element<Property = P> + JmapObjectId,
{
    fn get_created_id(&self, id_ref: &str) -> Option<AnyId>;

    fn resolve_self_references(
        &self,
        value: &mut Value<'_, P, E>,
        depth: usize,
        eval_strings: bool,
    ) -> Result<(), SetError<P>> {
        match value {
            Value::Object(obj) if eval_strings && depth < 5 => {
                for (key, value) in obj.as_mut_vec() {
                    if let Some(id) = key
                        .as_string_key()
                        .and_then(|k| k.strip_prefix('#'))
                        .and_then(|id_ref| self.get_created_id(id_ref))
                    {
                        *key = Key::Owned(match id {
                            AnyId::Id(id) => id.to_string(),
                            AnyId::BlobId(id) => id.to_string(),
                        });
                    }

                    if matches!(value, Value::Object(_) | Value::Array(_)) {
                        self.resolve_self_references(value, depth + 1, eval_strings)?;
                    }
                }
            }
            Value::Element(element) => {
                if let Some(id_ref) = element.as_id_ref() {
                    if let Some(id) = self.get_created_id(id_ref) {
                        if !element.try_set_id(id) {
                            return Err(InvalidReference::WrongType.into());
                        }
                    } else {
                        return Err(InvalidReference::NotFound(id_ref.to_string()).into());
                    }
                }
            }
            Value::Array(items) if depth < 5 => {
                for item in items {
                    self.resolve_self_references(item, depth + 1, eval_strings)?;
                }
            }
            _ => {}
        }

        Ok(())
    }
}

pub(crate) trait ResolveReference {
    fn resolve_references(&mut self, _: &Response<'_>) -> trc::Result<()> {
        Ok(())
    }
}

impl<T: JmapObject> ResolveReference for QueryRequest<T> {}

impl<T: JmapObject> ResolveReference for QueryChangesRequest<T> {}

impl ResolveReference for GetAvailabilityRequest {}

impl ResolveReference for CopyBlobRequest {
    fn resolve_references(&mut self, response: &Response<'_>) -> trc::Result<()> {
        response.validate_object_count(self.blob_ids.len())
    }
}

impl<T: JmapObject> ResolveReference for GetRequest<T> {
    fn resolve_references(&mut self, response: &Response<'_>) -> trc::Result<()> {
        // Resolve id references
        match &mut self.ids {
            Some(MaybeResultReference::Reference(reference)) => {
                self.ids = Some(MaybeResultReference::Value(response.eval_ids(reference)?));
            }
            Some(MaybeResultReference::Value(ids)) => {
                for id in ids {
                    if let MaybeIdReference::Reference(reference) = id {
                        if let Some(resolved_id) = response
                            .created_ids
                            .get(reference)
                            .cloned()
                            .and_then(|v| T::Id::try_from(v).ok())
                        {
                            *id = MaybeIdReference::Id(resolved_id);
                        } else {
                            return Err(trc::JmapEvent::InvalidResultReference.into_err().details(
                                format_compact!(
                                    "Id reference {reference:?} does not exist or is invalid."
                                ),
                            ));
                        }
                    }
                }
            }
            _ => (),
        }

        // Resolve properties references
        if let Some(MaybeResultReference::Reference(reference)) = &self.properties {
            self.properties = response
                .eval_properties(reference)?
                .map(MaybeResultReference::Value);
        }

        Ok(())
    }
}

trait ResolveCreates<'x, T: JmapObject> {
    fn resolve_creates(
        &mut self,
        response: &Response<'_>,
        max_depth: usize,
        refused: RefusedCreates<'_, 'x, T>,
    ) -> trc::Result<AHashSet<String>>;
}

struct RefusedCreates<'y, 'x, T: JmapObject> {
    errors: &'y mut VecMap<String, SetError<T::Property>>,
    objects: &'y mut Vec<Value<'x, T::Property, T::Element>>,
}

impl<'x, T: JmapObject> RefusedCreates<'_, 'x, T> {
    fn push(
        &mut self,
        create_id: &str,
        object: &mut Value<'x, T::Property, T::Element>,
        err: InvalidReference,
    ) {
        self.errors.append(create_id.to_string(), err.into());
        if T::HAS_PARENT {
            self.objects.push(mem::replace(object, Value::Null));
        }
    }
}

impl<'x, T: JmapObject> ResolveCreates<'x, T>
    for VecMap<String, Value<'x, T::Property, T::Element>>
{
    fn resolve_creates(
        &mut self,
        response: &Response<'_>,
        max_depth: usize,
        mut refused: RefusedCreates<'_, 'x, T>,
    ) -> trc::Result<AHashSet<String>> {
        let redefined = if T::HAS_PARENT && !response.created_ids.is_empty() {
            self.keys()
                .filter(|create_id| response.created_ids.contains_key(*create_id))
                .cloned()
                .collect()
        } else {
            AHashSet::new()
        };
        let mut links = ReferenceLinks::default();
        let mut child = 0;
        self.inner.retain_mut(|entry| {
            let Err(err) = entry.value.eval_object_references(
                response,
                &mut Graph::Some {
                    child,
                    child_id: &entry.key,
                    links: &mut links,
                    redefined: &redefined,
                },
                0,
                max_depth,
                T::REFERENCES_IN_STRINGS,
            ) else {
                child += 1;
                return true;
            };
            links.forget(child);
            refused.push(&entry.key, &mut entry.value, err);
            false
        });
        if links.is_empty() {
            return Ok(redefined);
        }

        let mut resolved = links.resolve(self);
        if resolved.iter().any(|(_, target)| target.is_none()) {
            let mut found = ReferenceLinks::default();
            let mut pending = links.0.into_iter().zip(&resolved).peekable();
            let (mut position, mut child) = (0, 0);
            self.inner.retain_mut(|entry| {
                let mut missing = None;
                while let Some((link, (_, target))) =
                    pending.next_if(|(link, _)| link.child == position)
                {
                    if target.is_some() {
                        found.push(child, &link.id_ref);
                    } else if missing.is_none() {
                        missing = Some(link.id_ref);
                    }
                }
                position += 1;
                let Some(id_ref) = missing else {
                    child += 1;
                    return true;
                };
                found.forget(child);
                let err = InvalidReference::NotFound(id_ref.into_string());
                refused.push(&entry.key, &mut entry.value, err);
                false
            });
            resolved = found.resolve(self);
        }
        self.sort_by_references(&resolved)?;
        Ok(redefined)
    }
}

impl<'x, T: JmapObject> ResolveReference for SetRequest<'x, T> {
    fn resolve_references(&mut self, response: &Response<'_>) -> trc::Result<()> {
        self.validate(response.max_objects_in_set)?;

        if let Some(success_id) = T::success_reference(&mut self.arguments)
            && let MaybeIdReference::Reference(id_ref) = success_id
            && !self
                .create
                .as_ref()
                .is_some_and(|create| create.contains_key(id_ref))
            && let Some(AnyId::Id(id)) = response.created_ids.get(id_ref)
        {
            *success_id = MaybeIdReference::Id(*id);
        }

        // Resolve create references
        let redefined = match &mut self.create {
            Some(create) => create.resolve_creates(
                response,
                T::SET_REFERENCE_DEPTH,
                RefusedCreates::<T> {
                    errors: &mut self.not_created,
                    objects: &mut self.refused_creates,
                },
            )?,
            None => AHashSet::new(),
        };

        // Resolve update references
        if let Some(update) = &mut self.update {
            let created = self
                .create
                .iter()
                .flat_map(|create| create.keys())
                .map(String::as_str)
                .collect::<AHashSet<_>>();
            update.inner.retain_mut(|entry| {
                let Err(err) = entry.value.eval_object_references(
                    response,
                    &mut Graph::Created {
                        ids: &created,
                        redefined: &redefined,
                    },
                    0,
                    T::SET_REFERENCE_DEPTH,
                    T::REFERENCES_IN_STRINGS,
                ) else {
                    return true;
                };
                self.not_updated.append(entry.key.clone(), err.into());
                if T::HAS_PARENT {
                    self.refused_updates.push((
                        entry.key.clone(),
                        mem::replace(&mut entry.value, Value::Null),
                    ));
                }
                false
            });
        }

        // Resolve destroy references
        if let Some(MaybeResultReference::Reference(reference)) = &self.destroy {
            self.destroy = Some(MaybeResultReference::Value(response.eval_ids(reference)?));
        }

        Ok(())
    }
}

impl<'x, T: JmapObject> ResolveReference for CopyRequest<'x, T> {
    fn resolve_references(&mut self, response: &Response<'_>) -> trc::Result<()> {
        response.validate_object_count(self.create.len())?;

        // Resolve create references
        if T::HAS_PARENT {
            self.create.resolve_creates(
                response,
                T::COPY_REFERENCE_DEPTH,
                RefusedCreates::<T> {
                    errors: &mut self.not_created,
                    objects: &mut self.refused_creates,
                },
            )?;
            return Ok(());
        }
        for obj in self.create.values_mut() {
            obj.eval_object_references(
                response,
                &mut Graph::None,
                0,
                T::COPY_REFERENCE_DEPTH,
                T::REFERENCES_IN_STRINGS,
            )?;
        }

        Ok(())
    }
}

impl<T: JmapObject> ResolveReference for ParseRequest<T> {
    fn resolve_references(&mut self, response: &Response<'_>) -> trc::Result<()> {
        // Resolve blobId references
        for id in self.blob_ids.iter_mut() {
            if let MaybeIdReference::Reference(ir) = id {
                *id = MaybeIdReference::Id(response.eval_blob_id_reference(ir)?);
            }
        }

        Ok(())
    }
}

impl ResolveReference for MdnSendRequest<'_> {
    fn resolve_references(&mut self, response: &Response<'_>) -> trc::Result<()> {
        for mdn in self.send.values_mut() {
            if let Some(id) = &mut mdn.for_email_id
                && let MaybeIdReference::Reference(ir) = id
            {
                *id = MaybeIdReference::Id(response.eval_id_reference(ir)?);
            }
        }

        Ok(())
    }
}

impl ResolveReference for MdnParseRequest {
    fn resolve_references(&mut self, response: &Response<'_>) -> trc::Result<()> {
        for id in self.blob_ids.iter_mut() {
            if let MaybeIdReference::Reference(ir) = id {
                *id = MaybeIdReference::Id(response.eval_blob_id_reference(ir)?);
            }
        }

        Ok(())
    }
}

impl ResolveReference for ImportEmailRequest {
    fn resolve_references(&mut self, response: &Response<'_>) -> trc::Result<()> {
        response.validate_object_count(self.emails.len())?;

        // Resolve email mailbox references
        for email in self.emails.values_mut() {
            if let MaybeIdReference::Reference(ir) = &email.blob_id {
                email.blob_id = MaybeIdReference::Id(response.eval_blob_id_reference(ir)?);
            }

            match &mut email.mailbox_ids {
                MaybeResultReference::Reference(reference) => {
                    email.mailbox_ids = MaybeResultReference::Value(response.eval_ids(reference)?);
                }
                MaybeResultReference::Value(values) => {
                    for value in values {
                        if let MaybeIdReference::Reference(ir) = value {
                            *value = MaybeIdReference::Id(response.eval_id_reference(ir)?);
                        }
                    }
                }
            }
        }

        Ok(())
    }
}

impl ResolveReference for GetSearchSnippetRequest {
    fn resolve_references(&mut self, response: &Response<'_>) -> trc::Result<()> {
        // Resolve emailIds references
        if let MaybeResultReference::Reference(reference) = &self.email_ids {
            self.email_ids = MaybeResultReference::Value(response.eval_ids(reference)?);
        }

        Ok(())
    }
}

impl ResolveReference for BlobUploadRequest {
    fn resolve_references(&mut self, response: &Response<'_>) -> trc::Result<()> {
        response.validate_object_count(self.create.len())?;
        let mut links = ReferenceLinks::default();
        for (object, child) in self.create.values_mut().zip(0..) {
            for data in &mut object.data {
                if let DataSourceObject::Id { id, .. } = data
                    && let MaybeIdReference::Reference(parent_id) = id
                {
                    match response.created_ids.get(parent_id) {
                        Some(AnyId::BlobId(blob_id)) => {
                            *id = MaybeIdReference::Id(blob_id.clone());
                        }
                        Some(_) => {
                            return Err(trc::JmapEvent::InvalidResultReference.into_err().details(
                                format_compact!(
                                    "Id reference {parent_id:?} points to invalid type."
                                ),
                            ));
                        }
                        None => {
                            links.push(child, parent_id);
                        }
                    }
                }
            }
        }

        // Perform topological sort
        if !links.is_empty() {
            let resolved = links.resolve(&self.create);
            if let Some(id_ref) = links.first_missing(&resolved) {
                return Err(InvalidReference::NotFound(id_ref.to_string()).into());
            }
            self.create.sort_by_references(&resolved)?;
        }

        Ok(())
    }
}

impl<T> ResolveCreatedReference<T::Property, T::Element> for SetResponse<T>
where
    T: JmapObject,
{
    fn get_created_id(&self, id_ref: &str) -> Option<AnyId> {
        self.created
            .get(id_ref)
            .and_then(|v| v.as_object())
            .and_then(|v| v.get(&Key::Property(T::ID_PROPERTY)))
            .and_then(|v| v.as_element())
            .and_then(|v| v.as_any_id())
    }
}
