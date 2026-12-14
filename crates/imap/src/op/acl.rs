/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    core::{MailboxId, Session, SessionData, State},
    op::ImapContext,
    spawn_op,
};
use common::{
    auth::AccessToken,
    network::SessionStream,
    sharing::{
        EffectiveAcl,
        grants::{ShareUpdate, ShareViolation},
    },
    storage::index::ObjectIndexBuilder,
};
use compact_str::ToCompactString;
use imap_proto::{
    Command, ResponseCode, StatusResponse,
    protocol::acl::{
        Arguments, GetAclResponse, ListRightsResponse, ModRightsOp, MyRightsResponse, Rights,
    },
    receiver::Request,
};
use registry::schema::enums::Permission;
use std::time::Instant;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder},
};
use tokio::sync::OwnedSemaphorePermit;
use trc::AddContext;
use types::{
    acl::{Acl, AclGrant},
    collection::Collection,
};
use utils::map::bitmap::Bitmap;

impl<T: SessionStream> Session<T> {
    pub async fn handle_get_acl(
        &mut self,
        request: Request<Command>,
        permit: Option<OwnedSemaphorePermit>,
    ) -> trc::Result<()> {
        // Validate access
        self.assert_has_permission(Permission::ImapAclGet)?;

        let op_start = Instant::now();
        let arguments = request.parse_acl(self.is_utf8)?;
        let is_utf8 = self.version.is_rev2() || self.is_utf8;
        let data = self.state.session_data();

        spawn_op!(permit, data, {
            let (mailbox_id, mailbox_, _) = data
                .get_acl_mailbox(&arguments, true)
                .await
                .imap_ctx(&arguments.tag, trc::location!())?;
            let mut permissions = Vec::new();
            let mailbox = mailbox_
                .to_unarchived::<email::mailbox::Mailbox>()
                .imap_ctx(&arguments.tag, trc::location!())?;

            // Add the current user if they are the owner or a group member
            if data.access_token.is_member(mailbox_id.account_id) {
                let account_name = data
                    .server
                    .account(mailbox_id.account_id)
                    .await
                    .imap_ctx(&arguments.tag, trc::location!())?
                    .name()
                    .to_string();

                permissions.push((account_name, Rights::from_acl(Bitmap::all()).collect()));
            }

            for item in mailbox.inner.acls.iter() {
                if item.account_id == mailbox_id.account_id {
                    // Skip the current user, as they are already added above
                    continue;
                }

                let Some(account) = data
                    .server
                    .try_account(item.account_id.into())
                    .await
                    .imap_ctx(&arguments.tag, trc::location!())?
                else {
                    continue;
                };

                permissions.push((
                    account.name().to_string(),
                    Rights::from_acl(Bitmap::from(&item.grants)).collect(),
                ));
            }

            trc::event!(
                Imap(trc::ImapEvent::GetAcl),
                SpanId = data.session_id,
                MailboxName = arguments.mailbox_name.clone(),
                AccountId = mailbox_id.account_id,
                MailboxId = mailbox_id.mailbox_id,
                Total = permissions.len(),
                Elapsed = op_start.elapsed()
            );

            data.write_bytes(
                StatusResponse::completed(Command::GetAcl)
                    .with_tag(arguments.tag)
                    .serialize(
                        GetAclResponse {
                            mailbox_name: arguments.mailbox_name.clone(),
                            permissions,
                        }
                        .into_bytes(is_utf8),
                    ),
            )
            .await
        })
    }

    pub async fn handle_my_rights(
        &mut self,
        request: Request<Command>,
        permit: Option<OwnedSemaphorePermit>,
    ) -> trc::Result<()> {
        // Validate access
        self.assert_has_permission(Permission::ImapMyRights)?;

        let op_start = Instant::now();
        let arguments = request.parse_acl(self.is_utf8)?;
        let is_utf8 = self.version.is_rev2() || self.is_utf8;
        let data = self.state.session_data();

        spawn_op!(permit, data, {
            let (mailbox_id, mailbox_, access_token) = data
                .get_acl_mailbox(&arguments, false)
                .await
                .imap_ctx(&arguments.tag, trc::location!())?;
            let mailbox = mailbox_
                .to_unarchived::<email::mailbox::Mailbox>()
                .imap_ctx(&arguments.tag, trc::location!())?;
            let acl = if access_token.is_shared(mailbox_id.account_id) {
                mailbox.inner.acls.effective_acl(&access_token)
            } else {
                Bitmap::all()
            };
            let rights = Rights::from_acl(acl).collect::<Vec<_>>();

            trc::event!(
                Imap(trc::ImapEvent::MyRights),
                SpanId = data.session_id,
                MailboxName = arguments.mailbox_name.clone(),
                AccountId = mailbox_id.account_id,
                MailboxId = mailbox_id.mailbox_id,
                Details = rights
                    .iter()
                    .map(|r| trc::Value::String(r.to_compact_string()))
                    .collect::<Vec<_>>(),
                Elapsed = op_start.elapsed()
            );

            data.write_bytes(
                StatusResponse::completed(Command::MyRights)
                    .with_tag(arguments.tag)
                    .serialize(
                        MyRightsResponse {
                            mailbox_name: arguments.mailbox_name.clone(),
                            rights,
                        }
                        .into_bytes(is_utf8),
                    ),
            )
            .await
        })
    }

    pub async fn handle_set_acl(
        &mut self,
        request: Request<Command>,
        _permit: Option<OwnedSemaphorePermit>,
    ) -> trc::Result<()> {
        // Validate access
        self.assert_has_permission(Permission::ImapAclSet)?;

        let op_start = Instant::now();
        let command = request.command;
        let arguments = request.parse_acl(self.is_utf8)?;
        let data = self.state.session_data();

        // Validate mailbox
        #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
        let (mailbox_id, current_mailbox, access_token) = data
            .get_acl_mailbox(&arguments, true)
            .await
            .imap_ctx(&arguments.tag, trc::location!())?;
        let current_mailbox = current_mailbox
            .into_deserialized::<email::mailbox::Mailbox>()
            .imap_ctx(&arguments.tag, trc::location!())?;

        // Obtain principal id
        let acl_account_id = data
            .server
            .account_id_from_email(arguments.identifier.as_ref().unwrap(), false)
            .await
            .imap_ctx(&arguments.tag, trc::location!())?
            .ok_or_else(|| {
                trc::ImapEvent::Error
                    .into_err()
                    .details("Account does not exist")
                    .id(arguments.tag.clone())
                    .caused_by(trc::location!())
            })?;

        // Prepare changes
        let mut mailbox = current_mailbox.inner.clone();
        let (op, rights) = arguments
            .mod_rights
            .map(|mr| {
                (
                    mr.op,
                    Bitmap::from_iter(
                        mr.rights
                            .iter()
                            .flat_map(|right| right.to_acl().iter().copied()),
                    ),
                )
            })
            .unwrap_or_else(|| (ModRightsOp::Replace, Bitmap::new()));

        if let Some(item) = mailbox
            .acls
            .iter_mut()
            .find(|item| item.account_id == acl_account_id)
        {
            match op {
                ModRightsOp::Replace => {
                    if !rights.is_empty() {
                        item.grants = rights;
                    } else {
                        mailbox
                            .acls
                            .retain(|item| item.account_id != acl_account_id);
                    }
                }
                ModRightsOp::Add => {
                    item.grants.union(&rights);
                }
                ModRightsOp::Remove => {
                    item.grants.difference(&rights);
                    if item.grants.is_empty() {
                        mailbox
                            .acls
                            .retain(|item| item.account_id != acl_account_id);
                    }
                }
            }
        } else if !rights.is_empty() && matches!(op, ModRightsOp::Add | ModRightsOp::Replace) {
            #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
            let grantee = data
                .server
                .account(acl_account_id)
                .await
                .imap_ctx(&arguments.tag, trc::location!())?;
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            {
                let grantee_tenant_id = grantee.tenant_id();
                let owner_tenant_id = if access_token.is_account_id(mailbox_id.account_id) {
                    access_token.tenant_id()
                } else {
                    data.server
                        .account(mailbox_id.account_id)
                        .await
                        .imap_ctx(&arguments.tag, trc::location!())?
                        .tenant_id()
                };
                if grantee_tenant_id != owner_tenant_id {
                    return Err(trc::ImapEvent::Error
                        .into_err()
                        .details("Account does not exist")
                        .id(arguments.tag)
                        .caused_by(trc::location!()));
                }
            }
            // SPDX-SnippetEnd
            mailbox.acls.push(AclGrant {
                account_id: acl_account_id,
                grants: rights,
            });
        }

        let share_update = ShareUpdate {
            collection: Collection::Mailbox,
            owner_id: mailbox_id.account_id,
            actor: (!access_token.is_member(mailbox_id.account_id))
                .then(|| current_mailbox.inner.acls.effective_acl(&access_token)),
            current: current_mailbox.inner.acls.as_slice(),
            max_shares: data.server.core.groupware.max_shares_per_item,
        };
        if let Err(violation) = share_update.validate(&mailbox.acls) {
            let err = trc::ImapEvent::Error.into_err().id(arguments.tag);
            return Err(match violation {
                ShareViolation::TooManyShares(_) => err
                    .details("Maximum shares per item exceeded")
                    .code(ResponseCode::Limit),
                ShareViolation::OwnerShared => err
                    .details("A mailbox cannot be shared with its owner.")
                    .code(ResponseCode::Cannot),
                ShareViolation::RightNotHeld => err
                    .details("You cannot grant rights that you do not have yourself.")
                    .code(ResponseCode::NoPerm),
            });
        }

        let grants = mailbox
            .acls
            .iter()
            .map(|r| trc::Value::from(r.account_id))
            .collect::<Vec<_>>();

        // Write changes
        let mut batch = BatchBuilder::new();
        batch
            .with_account_id(mailbox_id.account_id)
            .with_collection(Collection::Mailbox)
            .with_document(mailbox_id.mailbox_id)
            .custom(
                ObjectIndexBuilder::new()
                    .with_changes(mailbox)
                    .with_current(current_mailbox),
            )
            .imap_ctx(&arguments.tag, trc::location!())?;

        if !batch.is_empty() {
            data.server
                .commit_batch(batch)
                .await
                .imap_ctx(&arguments.tag, trc::location!())?;
            data.expire_folders(mailbox_id.account_id);
        }

        trc::event!(
            Imap(trc::ImapEvent::SetAcl),
            SpanId = data.session_id,
            MailboxName = arguments.mailbox_name.clone(),
            AccountId = mailbox_id.account_id,
            MailboxId = mailbox_id.mailbox_id,
            Details = grants,
            Elapsed = op_start.elapsed()
        );

        data.write_bytes(
            StatusResponse::completed(command)
                .with_tag(arguments.tag)
                .into_bytes(),
        )
        .await
    }

    pub async fn handle_list_rights(&mut self, request: Request<Command>) -> trc::Result<()> {
        // Validate access
        self.assert_has_permission(Permission::ImapListRights)?;

        let op_start = Instant::now();
        let arguments = request.parse_acl(self.is_utf8)?;

        trc::event!(
            Imap(trc::ImapEvent::ListRights),
            SpanId = self.session_id,
            MailboxName = arguments.mailbox_name.clone(),
            Elapsed = op_start.elapsed()
        );

        self.write_bytes(
            StatusResponse::completed(Command::ListRights)
                .with_tag(arguments.tag)
                .serialize(
                    ListRightsResponse {
                        mailbox_name: arguments.mailbox_name,
                        identifier: arguments.identifier.unwrap(),
                        permissions: vec![
                            vec![Rights::Read],
                            vec![Rights::Lookup],
                            vec![Rights::Write, Rights::Seen],
                            vec![Rights::Insert],
                            vec![Rights::Expunge, Rights::DeleteMessages],
                            vec![Rights::CreateMailbox],
                            vec![Rights::DeleteMailbox],
                            vec![Rights::Post],
                            vec![Rights::Annotate],
                            vec![Rights::Administer],
                        ],
                    }
                    .into_bytes(self.version.is_rev2() || self.is_utf8),
                ),
        )
        .await
    }

    pub fn assert_has_permission(&self, permission: Permission) -> trc::Result<bool> {
        match &self.state {
            State::Authenticated { data } | State::Selected { data, .. } => data
                .access_token
                .enforce_permission(permission)
                .map(|_| true),
            State::NotAuthenticated { .. } => Ok(false),
        }
    }
}

impl<T: SessionStream> SessionData<T> {
    async fn get_acl_mailbox(
        &self,
        arguments: &Arguments,
        validate: bool,
    ) -> trc::Result<(MailboxId, Archive<ArchiveBytes>, AccessToken)> {
        self.expire_folders_of(&arguments.mailbox_name);
        self.synchronize_mailboxes(false)
            .await
            .caused_by(trc::location!())?;
        if let Some(mailbox) = self.get_mailbox_by_name(&arguments.mailbox_name) {
            if let Some(values) = self
                .server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                    mailbox.account_id,
                    Collection::Mailbox,
                    mailbox.mailbox_id,
                ))
                .await
                .caused_by(trc::location!())?
            {
                let access_token = self
                    .refresh_access_token()
                    .await
                    .caused_by(trc::location!())?;
                if !validate
                    || access_token.is_member(mailbox.account_id)
                    || values
                        .unarchive::<email::mailbox::Mailbox>()
                        .caused_by(trc::location!())?
                        .acls
                        .effective_acl(&access_token)
                        .contains(Acl::Share)
                {
                    Ok((mailbox, values, access_token))
                } else {
                    Err(trc::ImapEvent::Error
                        .into_err()
                        .details("You do not have enough permissions to perform this operation.")
                        .code(ResponseCode::NoPerm))
                }
            } else {
                Err(trc::ImapEvent::Error
                    .caused_by(trc::location!())
                    .details("Mailbox does not exist."))
            }
        } else {
            Err(trc::ImapEvent::Error
                .into_err()
                .details("Mailbox does not exist."))
        }
    }
}
