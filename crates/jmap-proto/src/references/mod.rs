/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::error::set::SetError;
use ahash::{AHashMap, AHashSet};
use compact_str::{CompactString, format_compact};
use jmap_tools::Property;
use std::{
    fmt::{self, Display},
    mem,
};
use utils::map::vec_map::VecMap;

pub mod eval;
pub mod jsptr;
pub mod resolve;

pub(crate) enum Graph<'x> {
    Some {
        child: u32,
        child_id: &'x str,
        links: &'x mut ReferenceLinks,
        redefined: &'x AHashSet<String>,
    },
    Created {
        ids: &'x AHashSet<&'x str>,
        redefined: &'x AHashSet<String>,
    },
    None,
}

impl Graph<'_> {
    fn redefines(&self, id_ref: &str) -> bool {
        match self {
            Graph::Some {
                child_id,
                redefined,
                ..
            } => *child_id != id_ref && redefined.contains(id_ref),
            Graph::Created { redefined, .. } => redefined.contains(id_ref),
            Graph::None => false,
        }
    }
}

#[derive(Debug)]
pub(crate) enum InvalidReference {
    NotFound(String),
    WrongType,
}

impl Display for InvalidReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InvalidReference::NotFound(id_ref) => write!(f, "Id reference {id_ref:?} not found."),
            InvalidReference::WrongType => f.write_str("Id reference points to invalid type."),
        }
    }
}

impl From<InvalidReference> for trc::Error {
    fn from(err: InvalidReference) -> Self {
        trc::JmapEvent::InvalidResultReference
            .into_err()
            .details(format_compact!("{err}"))
    }
}

impl<P: Property> From<InvalidReference> for SetError<P> {
    fn from(err: InvalidReference) -> Self {
        SetError::invalid_properties().with_description(err.to_string())
    }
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

struct ReferenceLink {
    child: u32,
    id_ref: CompactString,
}

#[derive(Default)]
pub(crate) struct ReferenceLinks(Vec<ReferenceLink>);

type ResolvedLink = (u32, Option<u32>);

impl ReferenceLinks {
    fn push(&mut self, child: u32, id_ref: &str) {
        self.0.push(ReferenceLink {
            child,
            id_ref: CompactString::new(id_ref),
        });
    }

    fn forget(&mut self, child: u32) {
        while self.0.pop_if(|link| link.child == child).is_some() {}
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn resolve<T>(&self, create: &VecMap<String, T>) -> Vec<ResolvedLink> {
        let positions = create
            .keys()
            .map(String::as_str)
            .zip(0u32..)
            .collect::<AHashMap<_, _>>();
        self.0
            .iter()
            .map(|link| (link.child, positions.get(link.id_ref.as_str()).copied()))
            .collect()
    }

    fn first_missing(&self, resolved: &[ResolvedLink]) -> Option<&str> {
        self.0
            .iter()
            .zip(resolved)
            .find(|(_, (_, target))| target.is_none())
            .map(|(link, _)| link.id_ref.as_str())
    }
}

trait SortByReferences {
    fn sort_by_references(&mut self, links: &[ResolvedLink]) -> trc::Result<()>;
}

impl<T> SortByReferences for VecMap<String, T> {
    fn sort_by_references(&mut self, links: &[ResolvedLink]) -> trc::Result<()> {
        if links
            .iter()
            .all(|(child, target)| target.is_none_or(|target| target < *child))
        {
            return Ok(());
        }

        let mut targets = vec![&[][..]; self.len()];
        for links in links.chunk_by(|(child, _), (next, _)| child == next) {
            if let [(child, _), ..] = links
                && let Some(targets) = targets.get_mut(*child as usize)
            {
                *targets = links;
            }
        }

        let mut nodes = targets
            .into_iter()
            .map(|targets| (VisitState::New, targets.iter()))
            .collect::<Vec<_>>();
        let mut order = Vec::with_capacity(nodes.len());
        let mut open = Vec::new();
        for root in 0..nodes.len() {
            let mut next = Some(root);
            while let Some(position) = next.or_else(|| open.last().copied()) {
                let Some((state, targets)) = nodes.get_mut(position) else {
                    break;
                };
                if next.is_some() {
                    match state {
                        VisitState::Placed => {
                            next = None;
                            continue;
                        }
                        VisitState::Open => return Err(cyclical_reference()),
                        VisitState::New => {
                            *state = VisitState::Open;
                            open.push(position);
                            if open.len() > MAX_REFERENCE_DEPTH {
                                return Err(cyclical_reference());
                            }
                        }
                    }
                }
                next = targets
                    .find_map(|(_, target)| *target)
                    .map(|target| target as usize);
                if next.is_none() {
                    *state = VisitState::Placed;
                    order.push(position);
                    open.pop();
                }
            }
        }

        let mut slots = mem::take(self).into_iter().map(Some).collect::<Vec<_>>();
        let mut sorted_create = VecMap::with_capacity(slots.len());
        for position in order {
            if let Some((id, value)) = slots.get_mut(position).and_then(Option::take) {
                sorted_create.append(id, value);
            }
        }
        *self = sorted_create;
        Ok(())
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap-proto/src/references/tests.rs"]
mod tests;
