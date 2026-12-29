/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    object::{AnyId, JmapObjectId},
    references::{
        Graph, InvalidReference,
        jsptr::{FromAnyId, ReferenceResults, ResolvedIds, ResolvedProperties, ResponsePtr},
    },
    request::{MaybeInvalid, reference::ResultReference},
    response::{Response, ResponseMethod},
};
use compact_str::format_compact;
use jmap_tools::{Element, Key, Property, Value};
use std::str::FromStr;
use types::{blob::BlobId, id::Id};

impl Response<'_> {
    pub(crate) fn eval_ids<V: FromAnyId>(&self, rr: &ResultReference) -> trc::Result<Vec<V>> {
        self.eval_result_references::<ResolvedIds<V>>(rr)?
            .into_ids(rr)
    }

    pub(crate) fn eval_properties<T: Property + FromStr>(
        &self,
        rr: &ResultReference,
    ) -> trc::Result<Option<Vec<MaybeInvalid<T>>>> {
        self.eval_result_references::<ResolvedProperties>(rr)?
            .into_properties(rr)
    }

    fn eval_result_references<R: ReferenceResults>(&self, rr: &ResultReference) -> trc::Result<R> {
        let mut results = R::default();

        for response in &self.method_responses {
            if response.id == rr.result_of && response.name == rr.name {
                let path = rr.path.iter();
                let success = match &response.method {
                    ResponseMethod::Get(response) => response.eval_jptr(path, &mut results),
                    ResponseMethod::Set(response) => response.eval_jptr(path, &mut results),
                    ResponseMethod::Changes(response) => response.eval_jptr(path, &mut results),
                    ResponseMethod::Copy(response) => response.eval_jptr(path, &mut results),
                    ResponseMethod::Query(response) => response.eval_jptr(path, &mut results),
                    ResponseMethod::QueryChanges(response) => {
                        response.eval_jptr(path, &mut results)
                    }
                    ResponseMethod::ImportEmail(response) => response.eval_jptr(path, &mut results),
                    _ => false,
                };

                if success {
                    return Ok(results);
                }
                break;
            }
        }

        Err(trc::JmapEvent::InvalidResultReference
            .into_err()
            .details(format_compact!(
                "Result reference to {}#{} not found.",
                rr.result_of,
                rr.name
            )))
    }

    pub(crate) fn eval_id_reference(&self, ir: &str) -> trc::Result<Id> {
        if let Some(AnyId::Id(id)) = self.created_ids.get(ir) {
            Ok(*id)
        } else {
            Err(trc::JmapEvent::InvalidResultReference
                .into_err()
                .details(format_compact!("Id reference {ir:?} not found.")))
        }
    }

    pub(crate) fn eval_blob_id_reference(&self, ir: &str) -> trc::Result<BlobId> {
        if let Some(AnyId::BlobId(id)) = self.created_ids.get(ir) {
            Ok(id.clone())
        } else {
            Err(trc::JmapEvent::InvalidResultReference
                .into_err()
                .details(format_compact!("blobId reference {ir:?} not found.")))
        }
    }
}

pub(crate) trait EvalObjectReferences {
    fn eval_object_references(
        &mut self,
        response: &Response<'_>,
        graph: &mut Graph<'_>,
        depth: usize,
        max_depth: usize,
        eval_strings: bool,
    ) -> Result<(), InvalidReference>;
}

impl<'x, P, E> EvalObjectReferences for Value<'x, P, E>
where
    P: Property + JmapObjectId,
    E: Element<Property = P> + JmapObjectId,
{
    fn eval_object_references(
        &mut self,
        response: &Response<'_>,
        graph: &mut Graph<'_>,
        depth: usize,
        max_depth: usize,
        eval_strings: bool,
    ) -> Result<(), InvalidReference> {
        match self {
            Value::Element(element) => {
                if let Some(id_ref) = element.as_id_ref() {
                    let is_resolvable = depth <= 1 || eval_strings;
                    let is_redefined = is_resolvable && graph.redefines(id_ref);
                    let created = response
                        .created_ids
                        .get(id_ref)
                        .filter(|id| !is_redefined || matches!(id, AnyId::BlobId(_)));
                    if let Some(id) = created {
                        if !element.try_set_id(id.clone()) {
                            return Err(InvalidReference::WrongType);
                        }
                    } else {
                        match graph {
                            Graph::Some { child, links, .. } if is_resolvable => {
                                links.push(*child, id_ref);
                            }
                            Graph::Created { ids, .. } if is_resolvable && ids.contains(id_ref) => {
                            }
                            _ => return Err(InvalidReference::NotFound(id_ref.to_string())),
                        }
                    }
                }
            }
            Value::Array(items) if depth < max_depth => {
                // Resolve references in arrays (e.g. emailIds: [#idRef1, #idRef2])
                for item in items {
                    item.eval_object_references(
                        response,
                        graph,
                        depth + 1,
                        max_depth,
                        eval_strings,
                    )?;
                }
            }
            Value::Object(items) if depth < max_depth => {
                // Resolve references in JMAP sets (e.g. mailboxIds: { "#idRef1": true, "#idRef2": true })
                let mut result = Ok(());
                for (key, value) in items.as_mut_vec() {
                    if let Key::Property(property) = key
                        && let Some(id_ref) = property.as_id_ref()
                    {
                        if let Some(id) = response.created_ids.get(id_ref) {
                            if !property.try_set_id(id.clone()) {
                                result = result.and(Err(InvalidReference::WrongType));
                            }
                        } else {
                            let err = InvalidReference::NotFound(id_ref.to_string());
                            result = result.and(Err(err));
                        }
                    } else if eval_strings
                        && let Some(id) = key
                            .as_string_key()
                            .and_then(|k| k.strip_prefix('#'))
                            .and_then(|id_ref| response.created_ids.get(id_ref))
                    {
                        *key = Key::Owned(match id {
                            AnyId::Id(id) => id.to_string(),
                            AnyId::BlobId(id) => id.to_string(),
                        });
                    }

                    if matches!(
                        value,
                        Value::Element(_) | Value::Array(_) | Value::Object(_)
                    ) {
                        result = result.and(value.eval_object_references(
                            response,
                            graph,
                            depth + 1,
                            max_depth,
                            eval_strings,
                        ));
                    }
                }
                return result;
            }
            _ => {}
        }

        Ok(())
    }
}
