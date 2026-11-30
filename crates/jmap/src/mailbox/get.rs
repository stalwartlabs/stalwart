/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{Server, auth::AccessToken, sharing::EffectiveAcl};
use email::cache::{MessageCacheFetch, email::MessageCacheAccess, mailbox::MailboxCacheAccess};
use jmap_proto::{
    method::get::{GetRequest, GetResponse, all_ids},
    object::mailbox::{Mailbox, MailboxProperty, MailboxValue},
    request::capability::CapabilityIds,
};
use jmap_tools::{Map, Value};
use std::future::Future;
use store::ahash::AHashMap;
use types::{acl::Acl, collection::Collection, id::Id, special_use::SpecialUse};

use crate::{
    api::{
        acl::JmapRights,
        metadata::{MetadataDocuments, MetadataType, ObjectMetadata, select_properties},
    },
    changes::state::JmapCacheState,
};

pub trait MailboxGet: Sync + Send {
    fn mailbox_get(
        &self,
        request: GetRequest<Mailbox>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<GetResponse<Mailbox>>> + Send;
}

impl MailboxGet for Server {
    async fn mailbox_get(
        &self,
        mut request: GetRequest<Mailbox>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<GetResponse<Mailbox>> {
        let (ids, not_found_ids) = request.unwrap_ids(self.core.jmap.get_max_objects)?;
        let (properties, selection) = select_properties(
            &mut request,
            &[
                MailboxProperty::Id,
                MailboxProperty::Name,
                MailboxProperty::ParentId,
                MailboxProperty::Role,
                MailboxProperty::SortOrder,
                MailboxProperty::IsSubscribed,
                MailboxProperty::TotalEmails,
                MailboxProperty::UnreadEmails,
                MailboxProperty::TotalThreads,
                MailboxProperty::UnreadThreads,
                MailboxProperty::MyRights,
                MailboxProperty::ShareWith,
            ],
            using,
        )?;
        let object_metadata = ObjectMetadata::new(self, access_token, using, MetadataType::Mailbox);
        let metadata = object_metadata.get(selection);
        let metadata_slots = metadata.as_ref().map_or(0, |get| {
            usize::from(get.wants_shared()) + usize::from(get.wants_private())
        });
        let account_id = request.account_id.document_id();
        let personal_id = access_token.personal_id(account_id, Collection::Mailbox);
        let sampled = object_metadata.viewer_change_id(self, account_id).await?;
        let cache = self.get_cached_messages(account_id).await?;
        let shared_ids = if access_token.is_shared(account_id) {
            cache.shared_mailboxes(access_token, Acl::Read).into()
        } else {
            None
        };
        let ids = if let Some(ids) = ids {
            ids
        } else {
            all_ids(
                cache
                    .mailboxes
                    .index
                    .keys()
                    .filter(|id| shared_ids.as_ref().is_none_or(|ids| ids.contains(**id)))
                    .copied()
                    .map(Into::into),
                self.core.jmap.get_max_objects,
            )?
        };
        let mut response = GetResponse {
            account_id: request.account_id.into(),
            state: Some(sampled.state(cache.get_state(true))),
            list: Vec::with_capacity(ids.len()),
            not_found: not_found_ids,
        };
        let mut metadata_values = match &metadata {
            Some(metadata) => {
                let mut documents = MetadataDocuments::default();
                for document_id in ids.iter().map(Id::document_id) {
                    if let Some(mailbox) = cache.mailbox_by_id(&document_id).filter(|_| {
                        shared_ids
                            .as_ref()
                            .is_none_or(|ids| ids.contains(document_id))
                    }) {
                        documents.insert(document_id, mailbox.metadata_kinds);
                    }
                }
                Some(
                    object_metadata
                        .load::<MailboxProperty, MailboxValue>(
                            self, account_id, metadata, &documents,
                        )
                        .await?,
                )
            }
            None => None,
        };
        let count_threads = properties.iter().any(|property| {
            matches!(
                property,
                MailboxProperty::TotalThreads | MailboxProperty::UnreadThreads
            )
        });
        let counters = if count_threads
            || properties.iter().any(|property| {
                matches!(
                    property,
                    MailboxProperty::TotalEmails | MailboxProperty::UnreadEmails
                )
            }) {
            cache.mailbox_counters(
                ids.iter().map(Id::document_id).filter(|document_id| {
                    cache.mailbox_by_id(document_id).is_some()
                        && shared_ids
                            .as_ref()
                            .is_none_or(|ids| ids.contains(*document_id))
                }),
                count_threads,
            )
        } else {
            AHashMap::new()
        };

        for id in ids {
            // Obtain the mailbox object
            let document_id = id.document_id();
            let cached_mailbox = if let Some(mailbox) =
                cache.mailbox_by_id(&document_id).filter(|_| {
                    shared_ids
                        .as_ref()
                        .is_none_or(|ids| ids.contains(document_id))
                }) {
                mailbox
            } else {
                response.push_not_found(id);
                continue;
            };

            let mut mailbox = Map::with_capacity(properties.len() + metadata_slots);
            let counter = counters.get(&document_id);

            for property in &properties {
                let value = match property {
                    MailboxProperty::Id => Value::Element(MailboxValue::Id(id)),
                    MailboxProperty::Name => Value::Str(cached_mailbox.name.to_string().into()),
                    MailboxProperty::Role => match cached_mailbox.role {
                        SpecialUse::None => Value::Null,
                        role => Value::Element(MailboxValue::Role(role)),
                    },
                    MailboxProperty::SortOrder => {
                        Value::Number(cached_mailbox.sort_order().unwrap_or_default().into())
                    }
                    MailboxProperty::ParentId => {
                        if let Some(parent_id) = cached_mailbox.parent_id() {
                            Value::Element(MailboxValue::Id(parent_id.into()))
                        } else {
                            Value::Null
                        }
                    }
                    MailboxProperty::TotalEmails => {
                        Value::Number(counter.map_or(0, |c| c.total).into())
                    }
                    MailboxProperty::UnreadEmails => {
                        Value::Number(counter.map_or(0, |c| c.unread).into())
                    }
                    MailboxProperty::TotalThreads => {
                        Value::Number(counter.map_or(0, |c| c.threads.len()).into())
                    }
                    MailboxProperty::UnreadThreads => {
                        Value::Number(counter.map_or(0, |c| c.unread_threads.len()).into())
                    }
                    MailboxProperty::MyRights => {
                        if access_token.is_shared(account_id) {
                            JmapRights::rights::<Mailbox>(
                                cached_mailbox.acls.as_slice().effective_acl(access_token),
                            )
                        } else {
                            JmapRights::all_rights::<Mailbox>()
                        }
                    }
                    MailboxProperty::IsSubscribed => {
                        Value::Bool(cached_mailbox.subscribers.contains(&personal_id))
                    }
                    MailboxProperty::ShareWith => JmapRights::share_with::<Mailbox>(
                        account_id,
                        access_token,
                        &cached_mailbox.acls,
                    ),
                    _ => Value::Null,
                };

                mailbox.insert_unchecked(property.clone(), value);
            }

            if let Some(metadata_values) = &mut metadata_values {
                metadata_values.insert_into(document_id, &mut mailbox);
            }
            response.list.push(mailbox.into());
        }
        Ok(response)
    }
}
