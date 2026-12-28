/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{
    Server,
    auth::{AccessToken, oauth::scope::OAuthScopes},
};
use jmap_proto::request::capability::{
    Account, BaseCapabilities, Capabilities, Capability, CapabilityIds, EmptyCapabilities,
    PrincipalOwnerCapabilities, Session,
};
use registry::schema::enums::Permission;
use std::future::Future;
use trc::AddContext;
use types::id::Id;
use utils::map::vec_map::VecMap;

pub trait SessionHandler: Sync + Send {
    fn handle_session_resource(
        &self,
        base_url: String,
        access_token: &AccessToken,
    ) -> impl Future<Output = trc::Result<Session>> + Send;
}

pub trait JmapAccount {
    fn jmap_account(&self, access_token: &AccessToken, account_id: u32, name: String) -> Account;

    fn jmap_account_capabilities(
        &self,
        access_token: &AccessToken,
        account_id: u32,
    ) -> impl Iterator<Item = (Capability, Capabilities)>;
}

impl JmapAccount for Server {
    fn jmap_account(&self, access_token: &AccessToken, account_id: u32, name: String) -> Account {
        let mut account_capabilities =
            VecMap::with_capacity(self.core.jmap.capabilities.account.len() + 1);
        account_capabilities.extend(self.jmap_account_capabilities(access_token, account_id));
        account_capabilities.append(
            Capability::PrincipalsOwner,
            Capabilities::PrincipalsOwner(PrincipalOwnerCapabilities {
                account_id_for_principal: Id::from(access_token.account_id()),
                principal_id: Id::from(account_id),
            }),
        );
        Account {
            name,
            is_personal: account_id == access_token.account_id(),
            is_read_only: access_token.is_read_only(account_id),
            account_capabilities,
        }
    }

    fn jmap_account_capabilities(
        &self,
        access_token: &AccessToken,
        account_id: u32,
    ) -> impl Iterator<Item = (Capability, Capabilities)> {
        let base_capabilities = &self.core.jmap.capabilities;
        let is_owner = access_token.is_member(account_id);
        let current_user_principal_id = Some(Id::from(access_token.account_id()));
        let supports_private = access_token.has_permission(Permission::JmapMetadataPrivate);
        let capability_ids = access_token
            .account_capabilities(base_capabilities)
            .filter(|capability| {
                is_owner
                    || !matches!(
                        capability,
                        Capability::Submission
                            | Capability::Mdn
                            | Capability::VacationResponse
                            | Capability::Sieve
                            | Capability::Quota
                            | Capability::EmailPush
                            | Capability::Stalwart
                    )
            })
            .collect::<CapabilityIds>();

        Capability::all_capabilities()
            .iter()
            .copied()
            .filter(move |capability| capability_ids.contains(*capability))
            .filter_map(move |capability| {
                let create_permission = match capability {
                    Capability::Mail => Some(Permission::JmapMailboxCreate),
                    Capability::Contacts => Some(Permission::JmapAddressBookCreate),
                    Capability::Calendars => Some(Permission::JmapCalendarCreate),
                    Capability::FileNode => Some(Permission::JmapFileNodeCreate),
                    _ => None,
                };
                let may_create = is_owner
                    && create_permission
                        .is_none_or(|permission| access_token.has_permission(permission));
                let capabilities = match base_capabilities.account.get(&capability) {
                    Some(Capabilities::Metadata(metadata)) => Capabilities::Metadata(
                        metadata.to_account_capabilities(capability_ids, supports_private)?,
                    ),
                    Some(capabilities) => {
                        capabilities.to_account_capabilities(current_user_principal_id, may_create)
                    }
                    None => Capabilities::Empty(EmptyCapabilities::default()),
                };
                Some((capability, capabilities))
            })
    }
}

impl SessionHandler for Server {
    async fn handle_session_resource(
        &self,
        base_url: String,
        access_token: &AccessToken,
    ) -> trc::Result<Session> {
        let mut session = Session::new(base_url, &self.core.jmap.capabilities);
        session.set_state(access_token.session_state());
        if access_token.oauth_scopes().is_some() {
            for capability in Capability::all_capabilities() {
                if !access_token.allows_oauth_scopes(capability.oauth_scopes()) {
                    session.capabilities.remove(capability);
                }
            }
        }

        let account = self
            .account(access_token.account_id())
            .await
            .caused_by(trc::location!())?;
        session.username = account.name().to_string();
        let account_id = Id::from(access_token.account_id());
        let primary_account = self.jmap_account(
            access_token,
            access_token.account_id(),
            account.name().to_string(),
        );
        for capability in access_token.account_capabilities(&self.core.jmap.capabilities) {
            if capability != Capability::Metadata
                || primary_account
                    .account_capabilities
                    .contains_key(&Capability::Metadata)
            {
                session.primary_accounts.append(capability, account_id);
            }
        }
        session.accounts.append(account_id, primary_account);

        for &account_id in access_token.secondary_ids() {
            let Some(account) = self
                .try_account(account_id)
                .await
                .caused_by(trc::location!())?
            else {
                trc::event!(
                    Auth(trc::AuthEvent::Warning),
                    AccountId = account_id,
                    Reason = "Skipping orphan secondary account id in session",
                );
                continue;
            };
            session.accounts.append(
                Id::from(account_id),
                self.jmap_account(access_token, account_id, account.name().to_string()),
            );
        }

        if !session.accounts.values().any(|account| {
            account
                .account_capabilities
                .contains_key(&Capability::Metadata)
        }) {
            session.capabilities.remove(&Capability::Metadata);
        }

        Ok(session)
    }
}

pub trait OAuthCapabilities {
    fn allowed_capabilities(&self, using: CapabilityIds) -> CapabilityIds;
}

trait CapabilityScopes {
    fn oauth_scopes(self) -> OAuthScopes;
}

trait AccountCapabilities {
    fn account_capabilities(
        &self,
        base_capabilities: &BaseCapabilities,
    ) -> impl Iterator<Item = Capability>;
}

impl AccountCapabilities for AccessToken {
    fn account_capabilities(
        &self,
        base_capabilities: &BaseCapabilities,
    ) -> impl Iterator<Item = Capability> {
        Capability::all_capabilities()
            .iter()
            .filter(move |capability| {
                let permission = match capability {
                    Capability::Mail | Capability::MailShare | Capability::EmailPush => {
                        Permission::JmapEmailGet
                    }
                    Capability::Submission | Capability::Mdn => {
                        Permission::JmapEmailSubmissionCreate
                    }
                    Capability::VacationResponse => Permission::JmapVacationResponseGet,
                    Capability::Contacts => Permission::JmapContactCardGet,
                    Capability::ContactsParse => Permission::JmapContactCardParse,
                    Capability::Calendars => Permission::JmapCalendarEventGet,
                    Capability::CalendarsParse => Permission::JmapCalendarEventParse,
                    Capability::Sieve => Permission::JmapSieveScriptGet,
                    Capability::Blob => Permission::JmapBlobGet,
                    Capability::Quota => Permission::JmapQuotaGet,
                    Capability::FileNode => Permission::JmapFileNodeGet,
                    Capability::Metadata
                        if base_capabilities
                            .account
                            .contains_key(&Capability::Metadata) =>
                    {
                        Permission::JmapMetadataGet
                    }
                    Capability::WebSocket
                    | Capability::Principals
                    | Capability::PrincipalsAvailability
                    | Capability::Stalwart => return true,
                    Capability::Core
                    | Capability::PrincipalsOwner
                    | Capability::WebPushVapid
                    | Capability::Metadata => {
                        return false;
                    }
                };
                self.has_permission(permission)
            })
            .filter(|capability| self.allows_oauth_scopes(capability.oauth_scopes()))
            .copied()
    }
}

impl CapabilityScopes for Capability {
    fn oauth_scopes(self) -> OAuthScopes {
        match self {
            Capability::Core => OAuthScopes::INTEROPERABLE | OAuthScopes::STALWART,
            Capability::Blob
            | Capability::Quota
            | Capability::Principals
            | Capability::PrincipalsOwner
            | Capability::WebSocket
            | Capability::WebPushVapid
            | Capability::Metadata => OAuthScopes::INTEROPERABLE,
            Capability::Mail
            | Capability::Submission
            | Capability::VacationResponse
            | Capability::Sieve
            | Capability::MailShare
            | Capability::EmailPush
            | Capability::Mdn => OAuthScopes::MAIL,
            Capability::Contacts | Capability::ContactsParse => OAuthScopes::CONTACTS,
            Capability::Calendars
            | Capability::CalendarsParse
            | Capability::PrincipalsAvailability => OAuthScopes::CALENDARS,
            Capability::FileNode => OAuthScopes::FILES,
            Capability::Stalwart => OAuthScopes::STALWART,
        }
    }
}

impl OAuthCapabilities for AccessToken {
    fn allowed_capabilities(&self, using: CapabilityIds) -> CapabilityIds {
        if self.oauth_scopes().is_none() {
            return using;
        }
        Capability::all_capabilities()
            .iter()
            .copied()
            .filter(|capability| {
                using.contains(*capability) && self.allows_oauth_scopes(capability.oauth_scopes())
            })
            .collect()
    }
}
