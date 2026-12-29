/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{auth::AccessToken, sharing::EffectiveAcl};
use dav_proto::schema::{property::Privilege, response::BaseCondition};
use rkyv::vec::ArchivedVec;
use types::acl::{Acl, ArchivedAclGrant};
use utils::map::bitmap::Bitmap;

pub(crate) trait Privileges {
    fn current_privilege_set(
        &self,
        account_id: u32,
        grants: &ArchivedVec<ArchivedAclGrant>,
        is_calendar: bool,
    ) -> Vec<Privilege>;
}

impl Privileges for AccessToken {
    fn current_privilege_set(
        &self,
        account_id: u32,
        grants: &ArchivedVec<ArchivedAclGrant>,
        is_calendar: bool,
    ) -> Vec<Privilege> {
        if self.is_member(account_id) {
            Privilege::all(is_calendar)
        } else {
            let acl = grants.effective_acl(self);
            let mut privileges = acl.privileges();
            if acl.contains(Acl::Read) && !acl.contains(Acl::Modify) {
                privileges.push(Privilege::WriteProperties);
            }
            privileges
        }
    }
}

pub(crate) trait AclPrivileges {
    fn privileges(&self) -> Vec<Privilege>;
}

impl AclPrivileges for Bitmap<Acl> {
    fn privileges(&self) -> Vec<Privilege> {
        let mut privileges = Vec::with_capacity(13);
        if self.contains(Acl::Read) || self.contains(Acl::ReadItems) {
            privileges.push(Privilege::Read);
            privileges.push(Privilege::ReadCurrentUserPrivilegeSet);
        }
        let mut write = true;
        for (acl, privilege) in [
            (Acl::Modify, Privilege::WriteProperties),
            (Acl::ModifyItems, Privilege::WriteContent),
            (Acl::AddItems, Privilege::Bind),
            (Acl::RemoveItems, Privilege::Unbind),
        ] {
            if self.contains(acl) {
                privileges.push(privilege);
            } else {
                write = false;
            }
        }
        if write {
            privileges.push(Privilege::Write);
        }
        if self.contains(Acl::Share) {
            privileges.push(Privilege::ReadAcl);
            privileges.push(Privilege::WriteAcl);
        }
        let free_busy = self.contains(Acl::SchedulingReadFreeBusy);
        let invite = self.contains(Acl::SchedulingInvite);
        let reply = self.contains(Acl::SchedulingReply);
        if free_busy {
            privileges.push(Privilege::ReadFreeBusy);
        }
        if invite {
            privileges.push(Privilege::ScheduleDeliverInvite);
        }
        if reply {
            privileges.push(Privilege::ScheduleDeliverReply);
        }
        if free_busy && invite && reply {
            privileges.push(Privilege::ScheduleDeliver);
        }
        privileges
    }
}

pub(super) trait PrivilegeAcls {
    fn acls(&self, is_calendar: bool) -> Result<&'static [Acl], BaseCondition>;

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    fn is_ignored_for_other_tenant(&self) -> bool;
    // SPDX-SnippetEnd
}

impl PrivilegeAcls for Privilege {
    fn acls(&self, is_calendar: bool) -> Result<&'static [Acl], BaseCondition> {
        let scheduling: &'static [Acl] = match self {
            Privilege::Read => return Ok(&[Acl::Read, Acl::ReadItems]),
            Privilege::Write => {
                return Ok(&[
                    Acl::Modify,
                    Acl::AddItems,
                    Acl::ModifyItems,
                    Acl::RemoveItems,
                ]);
            }
            Privilege::WriteContent => return Ok(&[Acl::ModifyItems]),
            Privilege::WriteProperties => return Ok(&[Acl::Modify]),
            Privilege::Bind => return Ok(&[Acl::AddItems]),
            Privilege::Unbind => return Ok(&[Acl::RemoveItems]),
            Privilege::WriteAcl => return Ok(&[Acl::Share]),
            Privilege::ReadAcl | Privilege::ReadCurrentUserPrivilegeSet | Privilege::Unlock => {
                return Ok(&[]);
            }
            Privilege::All => return Err(BaseCondition::NoAbstract),
            Privilege::ReadFreeBusy
            | Privilege::ScheduleQueryFreeBusy
            | Privilege::ScheduleSendFreeBusy => &[Acl::SchedulingReadFreeBusy],
            Privilege::ScheduleDeliver | Privilege::ScheduleSend => &[
                Acl::SchedulingReadFreeBusy,
                Acl::SchedulingInvite,
                Acl::SchedulingReply,
            ],
            Privilege::ScheduleDeliverInvite | Privilege::ScheduleSendInvite => {
                &[Acl::SchedulingInvite]
            }
            Privilege::ScheduleDeliverReply | Privilege::ScheduleSendReply => {
                &[Acl::SchedulingReply]
            }
        };
        if is_calendar {
            Ok(scheduling)
        } else {
            Err(BaseCondition::NotSupportedPrivilege)
        }
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    fn is_ignored_for_other_tenant(&self) -> bool {
        matches!(
            self,
            Privilege::ScheduleDeliver
                | Privilege::ScheduleSend
                | Privilege::ScheduleDeliverInvite
                | Privilege::ScheduleSendInvite
                | Privilege::ScheduleDeliverReply
                | Privilege::ScheduleSendReply
                | Privilege::ScheduleQueryFreeBusy
                | Privilege::ScheduleSendFreeBusy
                | Privilege::ReadCurrentUserPrivilegeSet
                | Privilege::ReadAcl
                | Privilege::Unlock
        )
    }
    // SPDX-SnippetEnd
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/dav/src/common/acl/privileges/tests.rs"]
mod tests;
