/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{FolderNode, access::ItemWrite, rights::FolderRights};
use crate::store::{FolderKind, FolderRef};
use common::{GroupwareResources, auth::AccessToken};
use groupware::calendar::{identity::EventOwnership, privacy::EventPrivacy, rights::EventAcl};
use types::acl::Acl;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventScope {
    None,
    Own,
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ShareeEventRights {
    edit: EventScope,
    delete: EventScope,
}

impl EventScope {
    fn of(any: bool, own: bool) -> Self {
        if any {
            EventScope::Any
        } else if own {
            EventScope::Own
        } else {
            EventScope::None
        }
    }

    fn only_if(self, permitted: bool) -> Self {
        if permitted { self } else { EventScope::None }
    }

    fn covers(self, ownership: EventOwnership) -> bool {
        match self {
            EventScope::None => false,
            EventScope::Own => ownership.may_write_own(),
            EventScope::Any => true,
        }
    }
}

impl ShareeEventRights {
    const NONE: ShareeEventRights = ShareeEventRights {
        edit: EventScope::None,
        delete: EventScope::None,
    };

    pub fn of(
        resources: &GroupwareResources,
        access_token: &AccessToken,
        calendar_id: u32,
        document_id: u32,
    ) -> Self {
        let Some(event) = resources.item_by_id(document_id).filter(|event| {
            EventPrivacy::from_flags(event.event_flags().unwrap_or_default()).is_public()
        }) else {
            return ShareeEventRights::NONE;
        };
        let node = FolderNode::Stored(FolderRef {
            kind: FolderKind::Calendar,
            id: calendar_id,
        });
        let all = EventAcl::for_calendars(
            resources,
            access_token,
            event.child_names().iter().map(|name| name.parent_id),
        );
        let this = EventAcl::for_calendar(resources, access_token, calendar_id);
        ShareeEventRights {
            edit: EventScope::of(
                all.may_write(EventOwnership::NotOwner),
                all.may_write(EventOwnership::Owner),
            )
            .only_if(ItemWrite::Edit.permitted(access_token, node)),
            delete: EventScope::of(
                resources.has_access_to_container(access_token, calendar_id, Acl::RemoveItems),
                this.may_manage_own_items(),
            )
            .only_if(ItemWrite::Delete.permitted(access_token, node)),
        }
    }

    pub fn for_part(self) -> Self {
        ShareeEventRights {
            delete: self.edit,
            ..self
        }
    }

    pub fn needs_ownership(self) -> bool {
        self.edit == EventScope::Own || self.delete == EventScope::Own
    }

    pub fn edits(self, ownership: EventOwnership) -> bool {
        self.edit.covers(ownership)
    }

    pub fn deletes(self, ownership: EventOwnership) -> bool {
        self.delete.covers(ownership)
    }

    pub fn message_access(self, folder_access: i32, ownership: EventOwnership) -> i32 {
        [
            (self.edits(ownership), FolderRights::ACCESS_MODIFY),
            (self.deletes(ownership), FolderRights::ACCESS_DELETE),
        ]
        .into_iter()
        .fold(folder_access, |access, (granted, bit)| {
            if granted { access | bit } else { access & !bit }
        })
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/exchange/src/folders/event_rights/tests.rs"]
mod tests;
