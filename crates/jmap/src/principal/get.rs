/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::session::JmapAccount,
    principal::{PrincipalRef, directory_query},
};
use common::{
    Server,
    auth::{AccessToken, AccountCache},
};
use jmap_proto::{
    method::get::{GetRequest, GetResponse, all_ids},
    object::principal::{Principal, PrincipalProperty, PrincipalType, PrincipalValue},
    request::capability::Capability,
    types::state::State,
};
use jmap_tools::{Key, Map, Value};
use registry::schema::{
    prelude::{ObjectType, Permission, ResourceKind},
    structs::MailingList,
};
use scheduling::registry::PrincipalReferences;
use std::{future::Future, sync::Arc};
use store::roaring::RoaringBitmap;
use trc::AddContext;
use types::id::Id;

type PrincipalObject = Value<'static, PrincipalProperty, PrincipalValue>;
type PrincipalMap = Map<'static, PrincipalProperty, PrincipalValue>;

pub trait PrincipalGet: Sync + Send {
    fn principal_get(
        &self,
        request: GetRequest<Principal>,
        access_token: &AccessToken,
    ) -> impl Future<Output = trc::Result<GetResponse<Principal>>> + Send;

    fn visible_principal(
        &self,
        access_token: &AccessToken,
        principal_id: u32,
    ) -> impl Future<Output = trc::Result<Option<Arc<AccountCache>>>> + Send;

    fn visible_mailing_list(
        &self,
        access_token: &AccessToken,
        list_id: u32,
    ) -> impl Future<Output = trc::Result<Option<VisibleMailingList>>> + Send;
}

impl PrincipalGet for Server {
    async fn principal_get(
        &self,
        mut request: GetRequest<Principal>,
        access_token: &AccessToken,
    ) -> trc::Result<GetResponse<Principal>> {
        let can_query_accounts = access_token.has_permission(Permission::SysAccountQuery);
        let allow_directory_query = self.core.groupware.allow_directory_query || can_query_accounts;
        let (ids, not_found_ids) = request.unwrap_ids(self.core.jmap.get_max_objects)?;
        let properties = request.unwrap_properties(&[
            PrincipalProperty::Id,
            PrincipalProperty::Type,
            PrincipalProperty::Name,
            PrincipalProperty::Description,
            PrincipalProperty::Email,
            PrincipalProperty::Timezone,
            PrincipalProperty::Capabilities,
            PrincipalProperty::Accounts,
        ]);

        let ids = match ids {
            Some(ids) => ids,
            None if allow_directory_query => {
                let limit = self.core.jmap.get_max_objects.saturating_add(1);
                let accounts = self
                    .registry()
                    .query::<RoaringBitmap>(
                        directory_query(ObjectType::Account, access_token).with_limit(limit),
                    )
                    .await
                    .caused_by(trc::location!())?;
                let lists =
                    if self.core.groupware.list_mailing_lists && accounts.len() < limit as u64 {
                        self.registry()
                            .query::<RoaringBitmap>(
                                directory_query(ObjectType::MailingList, access_token)
                                    .with_limit(limit),
                            )
                            .await
                            .caused_by(trc::location!())?
                    } else {
                        RoaringBitmap::new()
                    };
                all_ids(
                    accounts
                        .iter()
                        .map(PrincipalRef::Account)
                        .chain(lists.iter().map(PrincipalRef::MailingList))
                        .map(PrincipalRef::id),
                    self.core.jmap.get_max_objects,
                )?
            }
            None => all_ids(
                access_token.all_ids().map(Into::into),
                self.core.jmap.get_max_objects,
            )?,
        };
        let has_availability_permission =
            access_token.has_permission(Permission::JmapPrincipalGetAvailability);
        let mut accounts = AccountObjects::default();
        let mut references = PrincipalReferences::new(access_token);
        let mut response = GetResponse {
            account_id: request.account_id.into(),
            state: State::Initial.into(),
            list: Vec::with_capacity(ids.len()),
            not_found: not_found_ids,
        };

        for id in ids {
            let document_id = match PrincipalRef::parse(id) {
                Some(PrincipalRef::Account(account_id)) => account_id,
                Some(PrincipalRef::MailingList(list_id))
                    if self.core.groupware.list_mailing_lists =>
                {
                    match self.visible_mailing_list(access_token, list_id).await? {
                        Some(list) => response.list.push(list.into_principal(id, &properties)),
                        None => response.push_not_found(id),
                    }
                    continue;
                }
                _ => {
                    response.push_not_found(id);
                    continue;
                }
            };
            if !allow_directory_query
                && !access_token.has_account_access(document_id)
                && !references.contains(self, document_id).await?
            {
                response.push_not_found(id);
                continue;
            }
            let Some(principal) = self.visible_principal(access_token, document_id).await? else {
                response.push_not_found(id);
                continue;
            };

            let mut result = Map::with_capacity(properties.len());
            for property in &properties {
                let value = match property {
                    PrincipalProperty::Id => Value::Element(PrincipalValue::Id(id)),
                    PrincipalProperty::Type => {
                        Value::Element(PrincipalValue::Type(match principal.resource_kind() {
                            Some(ResourceKind::Room) => PrincipalType::Location,
                            Some(ResourceKind::Equipment) => PrincipalType::Resource,
                            None if principal.is_user_account() => PrincipalType::Individual,
                            None => PrincipalType::Group,
                        }))
                    }
                    PrincipalProperty::Name => Value::Str(principal.name().to_string().into()),
                    PrincipalProperty::Description => principal
                        .description()
                        .map(|v| Value::Str(v.to_string().into()))
                        .unwrap_or(Value::Null),
                    PrincipalProperty::Email => Value::Str(principal.name().to_string().into()),
                    PrincipalProperty::Accounts => {
                        if access_token.is_member(document_id)
                            || access_token.is_shared(document_id)
                        {
                            Value::Object(Map::from(vec![(
                                Key::Property(PrincipalProperty::IdValue(id)),
                                accounts.account(self, access_token, id, principal.name())?,
                            )]))
                        } else {
                            Value::Null
                        }
                    }
                    PrincipalProperty::Capabilities => Value::Object(Map::from_iter(
                        [
                            Capability::Mail,
                            Capability::Contacts,
                            Capability::FileNode,
                            Capability::Principals,
                        ]
                        .iter()
                        .map(|cap| {
                            (
                                Key::Property(PrincipalProperty::Capability(*cap)),
                                Value::Object(Map::new()),
                            )
                        })
                        .chain([(
                            Key::Property(PrincipalProperty::Capability(Capability::Calendars)),
                            Value::Object(Map::from(vec![
                                (
                                    Key::Borrowed("accountId"),
                                    if access_token.is_member(document_id)
                                        || access_token.is_shared(document_id)
                                    {
                                        Value::Element(PrincipalValue::Id(id))
                                    } else {
                                        Value::Null
                                    },
                                ),
                                (
                                    Key::Borrowed("mayGetAvailability"),
                                    Value::Bool(
                                        has_availability_permission
                                            && (can_query_accounts
                                                || principal.is_same_tenant(access_token)),
                                    ),
                                ),
                                (
                                    Key::Borrowed("mayShareWith"),
                                    Value::Bool(document_id != access_token.account_id()),
                                ),
                                (
                                    Key::Borrowed("calendarAddress"),
                                    if principal.addresses.is_empty() {
                                        Value::Null
                                    } else {
                                        Value::Str(format!("mailto:{}", principal.name()).into())
                                    },
                                ),
                            ])),
                        )]),
                    )),
                    _ => Value::Null,
                };

                result.insert_unchecked(property.clone(), value);
            }
            response.list.push(result.into());
        }

        Ok(response)
    }

    #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
    async fn visible_mailing_list(
        &self,
        access_token: &AccessToken,
        list_id: u32,
    ) -> trc::Result<Option<VisibleMailingList>> {
        let Some(list) = self
            .registry()
            .object::<MailingList>(list_id.into())
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(None);
        };
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if access_token.tenant_id().is_some_and(|tenant_id| {
            list.member_tenant_id.map(|id| id.document_id()) != Some(tenant_id)
        }) {
            return Ok(None);
        }
        // SPDX-SnippetEnd
        let Some(domain) = self
            .domain_by_id(list.domain_id.document_id())
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(None);
        };
        let Some(domain_name) = domain.names.first() else {
            return Ok(None);
        };
        Ok(Some(VisibleMailingList {
            email: format!("{}@{}", list.name, domain_name),
            description: list.description,
        }))
    }

    #[cfg_attr(
        not(feature = "enterprise"),
        allow(unused_variables, clippy::let_and_return)
    )]
    async fn visible_principal(
        &self,
        access_token: &AccessToken,
        principal_id: u32,
    ) -> trc::Result<Option<Arc<AccountCache>>> {
        let account = self
            .try_account(principal_id)
            .await
            .caused_by(trc::location!());
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let account = account.map(|account| {
            account.filter(|account| {
                access_token
                    .tenant_id()
                    .is_none_or(|tenant_id| account.tenant_id() == Some(tenant_id))
            })
        });
        // SPDX-SnippetEnd
        account
    }
}

#[derive(Default)]
struct AccountObjects {
    member_capabilities: Option<PrincipalMap>,
    shared_capabilities: Option<PrincipalMap>,
}

impl AccountObjects {
    fn account(
        &mut self,
        server: &Server,
        access_token: &AccessToken,
        id: Id,
        name: &str,
    ) -> trc::Result<PrincipalObject> {
        let account_id = id.document_id();
        let template = if access_token.is_member(account_id) {
            &mut self.member_capabilities
        } else {
            &mut self.shared_capabilities
        };
        let template = match template {
            Some(template) => template,
            None => template.insert(Self::capabilities(server, access_token, account_id)?),
        };
        let mut capabilities = PrincipalMap::with_capacity(template.len() + 1);
        capabilities.extend(
            template
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
        capabilities.insert_unchecked(
            Key::Property(PrincipalProperty::Capability(Capability::PrincipalsOwner)),
            Value::Object(Map::from(vec![
                (
                    Key::Borrowed("accountIdForPrincipal"),
                    Value::Element(PrincipalValue::Id(Id::from(access_token.account_id()))),
                ),
                (
                    Key::Borrowed("principalId"),
                    Value::Element(PrincipalValue::Id(id)),
                ),
            ])),
        );

        Ok(Value::Object(Map::from(vec![
            (Key::Borrowed("name"), Value::Str(name.to_string().into())),
            (
                Key::Borrowed("isPersonal"),
                Value::Bool(account_id == access_token.account_id()),
            ),
            (
                Key::Borrowed("isReadOnly"),
                Value::Bool(access_token.is_read_only(account_id)),
            ),
            (
                Key::Borrowed("accountCapabilities"),
                Value::Object(capabilities),
            ),
        ])))
    }

    fn capabilities(
        server: &Server,
        access_token: &AccessToken,
        account_id: u32,
    ) -> trc::Result<PrincipalMap> {
        server
            .jmap_account_capabilities(access_token, account_id)
            .map(|(capability, capabilities)| {
                serde_json::to_value(capabilities).map(|value| {
                    (
                        Key::Property(PrincipalProperty::Capability(capability)),
                        value.into_principal_value(),
                    )
                })
            })
            .collect::<Result<PrincipalMap, _>>()
            .map_err(|err| {
                trc::StoreEvent::UnexpectedError
                    .caused_by(trc::location!())
                    .reason(err)
            })
    }
}

trait IntoPrincipalValue {
    fn into_principal_value(self) -> PrincipalObject;
}

impl IntoPrincipalValue for serde_json::Value {
    fn into_principal_value(self) -> PrincipalObject {
        match self {
            serde_json::Value::Null => Value::Null,
            serde_json::Value::Bool(value) => Value::Bool(value),
            serde_json::Value::Number(number) => {
                if let Some(number) = number.as_u64() {
                    number.into()
                } else if let Some(number) = number.as_i64() {
                    number.into()
                } else if let Some(number) = number.as_f64() {
                    number.into()
                } else {
                    Value::Null
                }
            }
            serde_json::Value::String(value) => Value::Str(value.into()),
            serde_json::Value::Array(values) => Value::Array(
                values
                    .into_iter()
                    .map(IntoPrincipalValue::into_principal_value)
                    .collect(),
            ),
            serde_json::Value::Object(values) => Value::Object(
                values
                    .into_iter()
                    .map(|(key, value)| (Key::Owned(key), value.into_principal_value()))
                    .collect(),
            ),
        }
    }
}

pub struct VisibleMailingList {
    email: String,
    description: Option<String>,
}

impl VisibleMailingList {
    fn into_principal(self, id: Id, properties: &[PrincipalProperty]) -> PrincipalObject {
        let mut result = Map::with_capacity(properties.len());
        for property in properties {
            let value = match property {
                PrincipalProperty::Id => Value::Element(PrincipalValue::Id(id)),
                PrincipalProperty::Type => {
                    Value::Element(PrincipalValue::Type(PrincipalType::Group))
                }
                PrincipalProperty::Name | PrincipalProperty::Email => {
                    Value::Str(self.email.clone().into())
                }
                PrincipalProperty::Description => self
                    .description
                    .as_ref()
                    .map(|v| Value::Str(v.clone().into()))
                    .unwrap_or(Value::Null),
                PrincipalProperty::Capabilities => Value::Object(Map::new()),
                _ => Value::Null,
            };
            result.insert_unchecked(property.clone(), value);
        }
        Value::Object(result)
    }
}
