/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use ahash::AHashMap;
use compact_str::format_compact;
use utils::map::vec_map::VecMap;

pub mod eval;
pub mod jsptr;
pub mod resolve;

pub(crate) enum Graph<'x> {
    Some {
        child_id: &'x str,
        graph: &'x mut AHashMap<String, Vec<String>>,
    },
    None,
}

const MAX_REFERENCE_DEPTH: usize = 1000;

#[derive(Clone, Copy)]
enum VisitState {
    New,
    Open,
    Placed,
}

fn cyclical_reference() -> trc::Error {
    trc::JmapEvent::InvalidArguments
        .into_err()
        .details("Cyclical references are not allowed.")
}

fn topological_sort<T>(
    create: &mut VecMap<String, T>,
    graph: AHashMap<String, Vec<String>>,
) -> trc::Result<VecMap<String, T>> {
    let positions: AHashMap<&str, usize> = create
        .iter()
        .enumerate()
        .map(|(position, (id, _))| (id.as_str(), position))
        .collect();
    for (from_id, to_ids) in graph.iter() {
        for to_id in to_ids {
            if !positions.contains_key(to_id.as_str()) {
                return Err(trc::JmapEvent::InvalidResultReference.into_err().details(
                    format_compact!(
                        "Invalid reference to non-existing object {to_id:?} from {from_id:?}"
                    ),
                ));
            }
        }
    }

    let mut states = vec![VisitState::New; create.len()];
    let mut order = Vec::with_capacity(create.len());
    let mut it_stack = Vec::new();

    for root in graph.keys() {
        let mut it = std::slice::from_ref(root).iter();
        loop {
            while let Some(from_id) = it.next() {
                let Some(&position) = positions.get(from_id.as_str()) else {
                    continue;
                };
                let Some(state) = states.get_mut(position) else {
                    continue;
                };
                match state {
                    VisitState::Placed => continue,
                    VisitState::Open => return Err(cyclical_reference()),
                    VisitState::New => {}
                }
                if let Some(to_ids) = graph.get(from_id) {
                    *state = VisitState::Open;
                    it_stack.push((it, position));
                    if it_stack.len() > MAX_REFERENCE_DEPTH {
                        return Err(cyclical_reference());
                    }
                    it = to_ids.iter();
                } else {
                    *state = VisitState::Placed;
                    order.push(position);
                }
            }

            if let Some((prev_it, position)) = it_stack.pop() {
                it = prev_it;
                if let Some(state) = states.get_mut(position) {
                    *state = VisitState::Placed;
                }
                order.push(position);
            } else {
                break;
            }
        }
    }
    drop(positions);

    let mut slots: Vec<Option<(String, T)>> =
        std::mem::take(create).into_iter().map(Some).collect();
    let mut sorted_create = VecMap::with_capacity(slots.len());
    for position in order {
        if let Some((id, value)) = slots.get_mut(position).and_then(Option::take) {
            sorted_create.append(id, value);
        }
    }
    for (id, value) in slots.into_iter().flatten() {
        sorted_create.append(id, value);
    }
    Ok(sorted_create)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap-proto/src/references/tests.rs"]
mod tests;
