/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    create::{ClaimedName, CreatedNode, PreparedCreate},
    update::PreparedUpdate,
};
use crate::file::writer::{FileRejection, NodeWriter};
use groupware::file::{
    FileNodeRole,
    write::{Claim, FileReject, FileTree, NodeRef, Placement},
};
use jmap_proto::{
    error::set::SetError,
    method::set::SetResponse,
    object::file_node::{FileNode, FileNodeProperty},
};
use store::{
    ahash::{AHashMap, AHashSet},
    write::Slot,
};
use types::id::Id;

#[derive(Default)]
pub(super) struct WriteQueue(Vec<Planned>);

#[derive(Default)]
pub(super) struct Placements {
    steps: Vec<Step>,
    rejected: Vec<(usize, FileReject)>,
}

#[derive(Default)]
pub(super) struct WrittenNodes {
    pub(super) created: Vec<(String, CreatedNode)>,
    pub(super) conflicts: Vec<(NodeKey, Slot)>,
}

pub(super) enum NodeKey {
    Create(String),
    Update(Id),
}

enum Planned {
    Create(String, PreparedCreate),
    Update(PreparedUpdate),
}

enum Step {
    ReleaseName(usize),
    Write(usize, ClaimedName),
}

#[derive(Default)]
struct CycleClaims {
    members: Vec<usize>,
    growth: u64,
    roles: Vec<FileNodeRole>,
}

#[derive(Clone, Copy)]
enum Visit {
    New,
    Open,
    Done,
}

impl NodeKey {
    pub(super) fn reject(
        self,
        err: SetError<FileNodeProperty>,
        response: &mut SetResponse<FileNode>,
    ) {
        match self {
            NodeKey::Create(create_id) => response.not_created.append(create_id, err),
            NodeKey::Update(id) => response.not_updated.append(id, err),
        }
    }
}

impl Planned {
    fn node_ref(&self) -> NodeRef {
        match self {
            Planned::Create(_, create) => NodeRef::Pending(create.slot),
            Planned::Update(update) => update.node_ref(),
        }
    }

    fn as_update(&self) -> Option<&PreparedUpdate> {
        match self {
            Planned::Update(update) => Some(update),
            Planned::Create(..) => None,
        }
    }

    fn into_key(self) -> NodeKey {
        match self {
            Planned::Create(create_id, _) => NodeKey::Create(create_id),
            Planned::Update(update) => NodeKey::Update(update.id),
        }
    }

    fn validate_rights(&self, tree: &FileTree<'_>) -> Result<(), FileReject> {
        self.as_update()
            .map_or(Ok(()), |update| update.validate_rights(tree))
    }

    fn place(
        &self,
        writer: &mut NodeWriter<'_>,
        unprocessed: Option<&AHashSet<NodeRef>>,
    ) -> Result<Claim, FileReject> {
        match self {
            Planned::Create(_, create) => writer.place_create(create, unprocessed),
            Planned::Update(update) => writer.place_update(update, unprocessed),
        }
    }

    fn register(&self, writer: &mut NodeWriter<'_>, renamed: Option<String>) -> ClaimedName {
        match self {
            Planned::Create(_, create) => writer.register_create(create, renamed),
            Planned::Update(update) => writer.register_update(update, renamed),
        }
    }

    fn discard(&self, writer: &mut NodeWriter<'_>) {
        if let Planned::Create(_, create) = self {
            writer.tree.discard_create(create.slot);
        }
    }
}

impl WriteQueue {
    pub(super) fn push_create(&mut self, create_id: String, create: PreparedCreate) {
        self.0.push(Planned::Create(create_id, create));
    }

    pub(super) fn push_update(&mut self, update: PreparedUpdate) {
        self.0.push(Planned::Update(update));
    }

    pub(super) fn restart(&self, writer: &mut NodeWriter<'_>) {
        writer.tree.restart();
        writer.viewer_reserved = 0;
        for item in &self.0 {
            if let Planned::Create(_, create) = item {
                writer.tree.stage_create(create.slot, create.parent);
            }
        }
    }

    pub(super) fn place(&self, writer: &mut NodeWriter<'_>) -> Placements {
        let mut placed = Placements {
            steps: Vec::with_capacity(self.0.len()),
            rejected: Vec::new(),
        };
        let mut planned = Vec::with_capacity(self.0.len());
        for (index, item) in self.0.iter().enumerate() {
            match item.validate_rights(&writer.tree) {
                Ok(()) => planned.push((index, item)),
                Err(reject) => placed.rejected.push((index, reject)),
            }
        }
        let mut unprocessed = planned
            .iter()
            .map(|(_, item)| item.node_ref())
            .collect::<AHashSet<_>>();
        let mut allow_defer = true;
        while !planned.is_empty() {
            let pending = planned.len();
            let mut deferred = Vec::new();
            for (index, item) in planned {
                match item.place(writer, allow_defer.then_some(&unprocessed)) {
                    Ok(Claim::Deferred) => deferred.push((index, item)),
                    Ok(Claim::Accepted { renamed }) => {
                        unprocessed.remove(&item.node_ref());
                        let claimed = item.register(writer, renamed);
                        placed.steps.push(Step::Write(index, claimed));
                    }
                    Err(reject) => {
                        unprocessed.remove(&item.node_ref());
                        item.discard(writer);
                        placed.rejected.push((index, reject));
                    }
                }
            }
            if deferred.len() == pending {
                placed.place_cycles(writer, &mut deferred, &mut unprocessed);
            }
            allow_defer = deferred.len() < pending;
            planned = deferred;
        }
        placed
    }

    pub(super) fn write(
        self,
        placed: Placements,
        writer: &mut NodeWriter<'_>,
        response: &mut SetResponse<FileNode>,
    ) -> trc::Result<WrittenNodes> {
        let mut written = WrittenNodes::default();
        let mut items = self.0.into_iter().map(Some).collect::<Vec<_>>();
        for step in placed.steps {
            match step {
                Step::ReleaseName(index) => {
                    if let Some(Some(Planned::Update(update))) = items.get(index) {
                        let rename = update.rename();
                        let (parent, name) = rename.from;
                        writer.tree.release_name(
                            rename.document_id,
                            parent,
                            name,
                            &mut writer.batch,
                        );
                    }
                }
                Step::Write(index, claimed) => match items.get_mut(index).and_then(Option::take) {
                    Some(Planned::Create(create_id, create)) => {
                        let created = writer.write_create(create, claimed)?;
                        writer.batch.commit_point();
                        written.created.push((create_id, created));
                    }
                    Some(Planned::Update(update)) => {
                        let id = update.id;
                        let values = writer.write_update(update, claimed)?;
                        response.updated.append(id, values);
                    }
                    None => {}
                },
            }
        }
        for (index, reject) in placed.rejected {
            let Some(item) = items.get_mut(index).and_then(Option::take) else {
                continue;
            };
            match reject {
                FileReject::Exists(NodeRef::Pending(slot)) => {
                    written.conflicts.push((item.into_key(), slot));
                }
                reject => item.into_key().reject(reject.into_set_error(), response),
            }
        }
        Ok(written)
    }
}

impl Placements {
    fn place_cycles(
        &mut self,
        writer: &mut NodeWriter<'_>,
        deferred: &mut Vec<(usize, &Planned)>,
        unprocessed: &mut AHashSet<NodeRef>,
    ) {
        let claimed = Cycles::new(deferred).claim(writer);
        if claimed.is_empty() {
            return;
        }
        let mut position = 0;
        let mut cycles = Vec::with_capacity(claimed.len());
        deferred.retain(|&(index, item)| {
            let is_claimed = claimed.binary_search(&position).is_ok();
            position += 1;
            if is_claimed && let Some(update) = item.as_update() {
                cycles.push((index, update));
            }
            !is_claimed
        });
        self.steps.extend(
            cycles
                .iter()
                .filter(|(_, update)| update.is_placed())
                .map(|(index, _)| Step::ReleaseName(*index)),
        );
        for (index, update) in cycles {
            unprocessed.remove(&update.node_ref());
            let claimed = writer.register_update(update, None);
            self.steps.push(Step::Write(index, claimed));
        }
    }
}

struct Cycles<'x>(Vec<Option<&'x PreparedUpdate>>);

impl<'x> Cycles<'x> {
    fn new(deferred: &[(usize, &'x Planned)]) -> Self {
        Cycles(deferred.iter().map(|(_, item)| item.as_update()).collect())
    }

    fn claim(&self, writer: &mut NodeWriter<'_>) -> Vec<usize> {
        let updates = self
            .0
            .iter()
            .enumerate()
            .filter_map(|(index, item)| {
                let update = item.as_ref()?;
                Some((update.id.document_id(), index))
            })
            .collect::<AHashMap<_, _>>();
        let waits_on = self
            .0
            .iter()
            .map(|item| {
                let update = item.as_ref()?;
                let claimant = update.node_ref();
                let name_holder = update
                    .is_placed()
                    .then(|| {
                        writer
                            .tree
                            .holders_of(update.parent, &update.node.name)
                            .find(|holder| *holder != claimant)
                    })
                    .flatten();
                let holder = match (name_holder, update.new_role()) {
                    (None, Some(role)) => writer.tree.role_holder(claimant, role),
                    (holder, _) => holder,
                };
                match holder {
                    Some(NodeRef::Node(holder_id)) => updates.get(&holder_id).copied(),
                    _ => None,
                }
            })
            .collect::<Vec<_>>();

        let mut visits = vec![Visit::New; self.0.len()];
        let mut path = Vec::new();
        let mut claims = CycleClaims::default();
        for start in 0..self.0.len() {
            path.clear();
            let mut current = Some(start);
            while let Some(index) = current
                && let Some(visit) = visits.get_mut(index)
            {
                current = match visit {
                    Visit::New => {
                        *visit = Visit::Open;
                        path.push(index);
                        waits_on.get(index).copied().flatten()
                    }
                    Visit::Open => {
                        let cycle = path
                            .iter()
                            .copied()
                            .skip_while(|member| *member != index)
                            .collect::<Vec<_>>();
                        self.claim_cycle(writer, cycle, &mut claims);
                        None
                    }
                    Visit::Done => None,
                };
            }
            for &index in &path {
                if let Some(visit) = visits.get_mut(index) {
                    *visit = Visit::Done;
                }
            }
        }
        claims.members.sort_unstable();
        claims.members
    }

    fn claim_cycle(
        &self,
        writer: &mut NodeWriter<'_>,
        cycle: Vec<usize>,
        claims: &mut CycleClaims,
    ) {
        let members = cycle
            .iter()
            .filter_map(|&index| self.0.get(index).copied().flatten())
            .collect::<Vec<_>>();
        let growth = claims.growth + members.iter().map(|update| update.growth).sum::<u64>();
        let claimed_roles = claims.roles.len();
        let mut staged = Vec::with_capacity(members.len());
        let vacating = members
            .iter()
            .filter(|update| update.effects.role)
            .map(|update| update.node_ref())
            .collect::<AHashSet<_>>();
        let is_valid = writer.tree.validate_disk_quota(growth).is_ok()
            && members.iter().all(|update| {
                let is_valid = update.joins_cycle(writer, &mut claims.roles, &vacating);
                if is_valid && update.effects.moved {
                    let document_id = update.id.document_id();
                    writer.tree.stage_move(document_id, update.parent);
                    staged.push(document_id);
                }
                is_valid
            });
        let is_claimed = is_valid
            && writer.tree.claim_cycle(
                members
                    .iter()
                    .filter(|update| update.is_placed())
                    .map(|update| update.rename()),
            );
        if is_claimed {
            claims.growth = growth;
            claims.members.extend(cycle);
        } else {
            claims.roles.truncate(claimed_roles);
            for document_id in staged {
                writer.tree.unstage_move(document_id);
            }
        }
    }
}

impl PreparedUpdate {
    pub(super) fn new_role(&self) -> Option<FileNodeRole> {
        self.node.role().filter(|_| self.effects.role)
    }

    fn joins_cycle(
        &self,
        writer: &mut NodeWriter<'_>,
        roles: &mut Vec<FileNodeRole>,
        vacating: &AHashSet<NodeRef>,
    ) -> bool {
        let document_id = self.id.document_id();
        let tree = &mut writer.tree;
        if tree.is_destroyed(document_id)
            || tree.validate_placement(Some(document_id), self.parent, self.effects.moved, None)
                != Ok(Placement::Ready)
        {
            return false;
        }
        let Some(role) = self.new_role() else {
            return true;
        };
        if roles.contains(&role)
            || tree
                .validate_role(self.node_ref(), role, Some(vacating))
                .is_err()
        {
            return false;
        }
        roles.push(role);
        true
    }
}
