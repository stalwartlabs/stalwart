/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jmap_proto::{
    error::set::SetError,
    method::{copy::CopyResponse, set::SetResponse},
    object::JmapObject,
};
use jmap_tools::Property;
use std::mem;

pub trait RejectUncommitted {
    fn reject_uncommitted(
        &mut self,
        creates: impl IntoIterator<Item = String>,
        conflict: &'static str,
    );
}

impl<T: JmapObject> RejectUncommitted for SetResponse<T> {
    fn reject_uncommitted(
        &mut self,
        creates: impl IntoIterator<Item = String>,
        conflict: &'static str,
    ) {
        for create_id in creates {
            self.not_created.append(create_id, uncommitted(conflict));
        }
        for (id, _) in mem::take(&mut self.updated) {
            self.not_updated.append(id, uncommitted(conflict));
        }
        for id in mem::take(&mut self.destroyed) {
            self.not_destroyed.append(id, uncommitted(conflict));
        }
    }
}

impl<T: JmapObject> RejectUncommitted for CopyResponse<T> {
    fn reject_uncommitted(
        &mut self,
        creates: impl IntoIterator<Item = String>,
        conflict: &'static str,
    ) {
        for create_id in creates {
            self.not_created.append(create_id, uncommitted(conflict));
        }
    }
}

fn uncommitted<P: Property>(conflict: &'static str) -> SetError<P> {
    SetError::forbidden().with_description(conflict)
}
