/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::changes::state::StateManager;
use common::{
    Server,
    auth::{AccountCache, RECOVERY_ADMIN_ID},
    sharing::notification::ShareNotification,
};
use jmap_proto::{
    method::get::{GetRequest, GetResponse},
    object::{
        JmapRight,
        addressbook::AddressBookRight,
        calendar::CalendarRight,
        file_node::FileNodeRight,
        mailbox::MailboxRight,
        share_notification::{self, ShareNotificationProperty, ShareNotificationValue},
    },
    types::{date::UTCDate, state::State},
};
use jmap_tools::{Key, Map, Value};
use std::{collections::hash_map::Entry, sync::Arc, time::Duration};
use store::{
    Deserialize, IterateParams, LogKey, U64_LEN,
    ahash::{AHashMap, AHashSet},
    write::key::DeserializeBigEndian,
};
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
    id::Id,
    type_state::DataType,
};
use utils::{map::bitmap::Bitmap, snowflake::SnowflakeIdGenerator};

pub trait ShareNotificationGet: Sync + Send {
    fn share_notification_get(
        &self,
        request: GetRequest<share_notification::ShareNotification>,
    ) -> impl Future<Output = trc::Result<GetResponse<share_notification::ShareNotification>>> + Send;
}

impl ShareNotificationGet for Server {
    async fn share_notification_get(
        &self,
        mut request: GetRequest<share_notification::ShareNotification>,
    ) -> trc::Result<GetResponse<share_notification::ShareNotification>> {
        let properties = request.unwrap_properties(&[
            ShareNotificationProperty::Id,
            ShareNotificationProperty::Name,
            ShareNotificationProperty::ChangedBy,
            ShareNotificationProperty::Created,
            ShareNotificationProperty::ObjectAccountId,
            ShareNotificationProperty::ObjectId,
            ShareNotificationProperty::ObjectType,
            ShareNotificationProperty::OldRights,
            ShareNotificationProperty::NewRights,
        ]);

        let account_id = request.account_id.document_id();
        let mut min_id = u64::MAX;
        let mut max_id = 0u64;

        let mut account_cache: AHashMap<u32, Option<Arc<AccountCache>>> = AHashMap::new();

        let (ids, not_found) = request.unwrap_ids(self.core.jmap.get_max_objects)?;
        let has_ids = ids.is_some();
        let mut ids = ids
            .unwrap_or_default()
            .into_iter()
            .map(|id| {
                let id_num = *id.as_ref();
                min_id = min_id.min(id_num);
                max_id = max_id.max(id_num);
                id_num
            })
            .collect::<AHashSet<_>>();

        if min_id == u64::MAX {
            min_id = SnowflakeIdGenerator::from_duration(
                self.core
                    .email
                    .share_notification_max_history
                    .unwrap_or(Duration::from_secs(30 * 86400)),
            )
            .unwrap_or_default();
        }

        if max_id == 0 {
            max_id = u64::MAX;
        }

        let mut response = GetResponse {
            account_id: request.account_id.into(),
            state: if has_ids {
                self.get_state(account_id, SyncCollection::ShareNotification)
                    .await?
                    .into()
            } else {
                None
            },
            list: Vec::with_capacity(ids.len()),
            not_found,
        };
        let mut notifications = Vec::new();
        if !has_ids || !ids.is_empty() {
            let params = IterateParams::new(
                LogKey {
                    account_id,
                    collection: SyncCollection::ShareNotification.into(),
                    change_id: min_id,
                },
                LogKey {
                    account_id,
                    collection: SyncCollection::ShareNotification.into(),
                    change_id: max_id.saturating_add(1),
                },
            )
            .descending();

            self.store()
                .iterate(
                    if has_ids {
                        params
                    } else {
                        params.limit(self.core.jmap.get_max_objects.saturating_add(1))
                    },
                    |key, value| {
                        let change_id = key.deserialize_be_u64(key.len() - U64_LEN)?;
                        if response.state.is_none() {
                            response.state = Some(State::Exact(change_id));
                        }

                        if !has_ids || ids.remove(&change_id) {
                            notifications.push((
                                change_id,
                                ShareNotification::deserialize(value)
                                    .caused_by(trc::location!())?,
                            ));
                        }

                        Ok((!has_ids || !ids.is_empty())
                            && notifications.len() <= self.core.jmap.get_max_objects)
                    },
                )
                .await
                .caused_by(trc::location!())?;
        }
        if notifications.len() > self.core.jmap.get_max_objects {
            return Err(trc::JmapEvent::RequestTooLarge.into_err());
        }

        for (change_id, notification) in notifications {
            let changed_by = match account_cache.entry(notification.changed_by) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    let account = if notification.changed_by == RECOVERY_ADMIN_ID {
                        self.account(RECOVERY_ADMIN_ID).await.map(Some)
                    } else {
                        self.try_account(notification.changed_by).await
                    }
                    .caused_by(trc::location!())?;
                    entry.insert(account)
                }
            };

            response.list.push(notification.into_jmap(
                change_id,
                changed_by.as_deref(),
                &properties,
            ));
        }

        if response.state.is_none() {
            response.state = Some(State::Initial);
        }

        for id in ids {
            response.push_not_found(Id::from(id));
        }

        Ok(response)
    }
}

type NotificationValue = Value<'static, ShareNotificationProperty, ShareNotificationValue>;

trait ShareNotificationObject {
    fn into_jmap(
        self,
        id: u64,
        changed_by: Option<&AccountCache>,
        properties: &[ShareNotificationProperty],
    ) -> NotificationValue;
}

impl ShareNotificationObject for ShareNotification {
    fn into_jmap(
        mut self,
        id: u64,
        changed_by: Option<&AccountCache>,
        properties: &[ShareNotificationProperty],
    ) -> NotificationValue {
        let mut result = Map::with_capacity(properties.len());
        for property in properties {
            let value = match property {
                ShareNotificationProperty::Id => {
                    Value::Element(ShareNotificationValue::Id(id.into()))
                }
                ShareNotificationProperty::Created => Value::Element(ShareNotificationValue::Date(
                    UTCDate::from_timestamp(SnowflakeIdGenerator::to_timestamp(id) as i64),
                )),
                ShareNotificationProperty::ChangedBy => Value::Object(Map::from(vec![
                    (
                        Key::Property(ShareNotificationProperty::ChangedByPrincipalId),
                        changed_by.map_or(Value::Null, |_| {
                            Value::Element(ShareNotificationValue::Id(self.changed_by.into()))
                        }),
                    ),
                    (
                        Key::Property(ShareNotificationProperty::ChangedByName),
                        Value::Str(
                            changed_by
                                .map(|account| account.description().unwrap_or(account.name()))
                                .unwrap_or_default()
                                .to_string()
                                .into(),
                        ),
                    ),
                    (
                        Key::Property(ShareNotificationProperty::ChangedByEmail),
                        changed_by.map_or(Value::Null, |account| {
                            Value::Str(account.name().to_string().into())
                        }),
                    ),
                ])),
                ShareNotificationProperty::ObjectType => DataType::try_from(self.object_type)
                    .ok()
                    .map(|typ| Value::Element(ShareNotificationValue::ObjectType(typ)))
                    .unwrap_or(Value::Null),
                ShareNotificationProperty::ObjectAccountId => {
                    Value::Element(ShareNotificationValue::Id(self.object_account_id.into()))
                }
                ShareNotificationProperty::ObjectId => {
                    Value::Element(ShareNotificationValue::Id(self.object_id.into()))
                }
                ShareNotificationProperty::OldRights => {
                    self.object_type.rights_value(&self.old_rights)
                }
                ShareNotificationProperty::NewRights => {
                    self.object_type.rights_value(&self.new_rights)
                }
                ShareNotificationProperty::Name => {
                    Value::Str(std::mem::take(&mut self.name).into())
                }
                _ => Value::Null,
            };

            result.insert_unchecked(property.clone(), value);
        }

        Value::Object(result)
    }
}

trait CollectionRights {
    fn rights_value(self, rights: &Bitmap<Acl>) -> NotificationValue;
}

impl CollectionRights for Collection {
    fn rights_value(self, rights: &Bitmap<Acl>) -> NotificationValue {
        match self {
            Collection::Calendar | Collection::CalendarEvent => {
                rights.granted(CalendarRight::as_str)
            }
            Collection::AddressBook | Collection::ContactCard => {
                rights.granted(AddressBookRight::as_str)
            }
            Collection::FileNode => rights.granted(FileNodeRight::as_str),
            Collection::Mailbox | Collection::Email => rights.granted(MailboxRight::as_str),
            _ => Value::Object(Map::with_capacity(0)),
        }
    }
}

trait GrantedRights {
    fn granted<R: JmapRight>(&self, name: impl Fn(&R) -> &'static str) -> NotificationValue;
}

impl GrantedRights for Bitmap<Acl> {
    fn granted<R: JmapRight>(&self, name: impl Fn(&R) -> &'static str) -> NotificationValue {
        let rights = R::all_rights();
        let mut object = Map::with_capacity(rights.len());
        for right in rights {
            object.insert_unchecked(
                Key::Borrowed(name(right)),
                Value::Bool(right.is_granted(self)),
            );
        }
        Value::Object(object)
    }
}
