/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::changes::state::StateManager;
use common::{Server, auth::AccountCache, sharing::notification::ShareNotification};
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
use std::{sync::Arc, time::Duration};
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
            ShareNotificationProperty::Name,
        ]);

        let account_id = request.account_id.document_id();
        let mut min_id = u64::MAX;
        let mut max_id = 0u64;

        let mut account_cache: AHashMap<u32, Arc<AccountCache>> = AHashMap::new();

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
            let changed_by_account =
                if let Some(account) = account_cache.get(&notification.changed_by) {
                    account.clone()
                } else {
                    let account = if let Ok(account) = self.account(notification.changed_by).await {
                        account
                    } else {
                        continue;
                    };

                    account_cache.insert(notification.changed_by, account.clone());
                    account
                };

            response.list.push(build_share_notification(
                change_id,
                notification,
                &changed_by_account,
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

fn build_share_notification(
    id: u64,
    mut notification: ShareNotification,
    changed_by: &AccountCache,
    properties: &[ShareNotificationProperty],
) -> Value<'static, ShareNotificationProperty, ShareNotificationValue> {
    let mut result = Map::with_capacity(properties.len());
    for property in properties {
        let value = match property {
            ShareNotificationProperty::Id => Value::Element(ShareNotificationValue::Id(id.into())),
            ShareNotificationProperty::Created => Value::Element(ShareNotificationValue::Date(
                UTCDate::from_timestamp(SnowflakeIdGenerator::to_timestamp(id) as i64),
            )),
            ShareNotificationProperty::ChangedBy => Value::Object(Map::from(vec![
                (
                    Key::Property(ShareNotificationProperty::ChangedByPrincipalId),
                    Value::Element(ShareNotificationValue::Id(notification.changed_by.into())),
                ),
                (
                    Key::Property(ShareNotificationProperty::ChangedByName),
                    Value::Str(
                        changed_by
                            .description()
                            .unwrap_or(changed_by.name())
                            .to_string()
                            .into(),
                    ),
                ),
                (
                    Key::Property(ShareNotificationProperty::ChangedByEmail),
                    Value::Str(changed_by.name().to_string().into()),
                ),
            ])),
            ShareNotificationProperty::ObjectType => DataType::try_from(notification.object_type)
                .ok()
                .map(|typ| Value::Element(ShareNotificationValue::ObjectType(typ)))
                .unwrap_or(Value::Null),
            ShareNotificationProperty::ObjectAccountId => Value::Element(
                ShareNotificationValue::Id(notification.object_account_id.into()),
            ),
            ShareNotificationProperty::ObjectId => {
                Value::Element(ShareNotificationValue::Id(notification.object_id.into()))
            }
            ShareNotificationProperty::OldRights => {
                map_rights(notification.object_type, notification.old_rights)
            }
            ShareNotificationProperty::NewRights => {
                map_rights(notification.object_type, notification.new_rights)
            }
            ShareNotificationProperty::Name => {
                Value::Str(std::mem::take(&mut notification.name).into())
            }
            _ => Value::Null,
        };

        result.insert_unchecked(property.clone(), value);
    }

    Value::Object(result)
}

fn map_rights(
    object_type: Collection,
    rights: Bitmap<Acl>,
) -> Value<'static, ShareNotificationProperty, ShareNotificationValue> {
    let mut obj = Map::with_capacity(3);

    match object_type {
        Collection::Calendar | Collection::CalendarEvent => {
            for right in CalendarRight::all_rights() {
                obj.insert_unchecked(
                    Key::Borrowed(right.as_str()),
                    Value::Bool(right.is_granted(&rights)),
                );
            }
        }
        Collection::AddressBook | Collection::ContactCard => {
            for right in AddressBookRight::all_rights() {
                obj.insert_unchecked(
                    Key::Borrowed(right.as_str()),
                    Value::Bool(right.is_granted(&rights)),
                );
            }
        }
        Collection::FileNode => {
            for right in FileNodeRight::all_rights() {
                obj.insert_unchecked(
                    Key::Borrowed(right.as_str()),
                    Value::Bool(right.is_granted(&rights)),
                );
            }
        }
        Collection::Mailbox | Collection::Email => {
            for right in MailboxRight::all_rights() {
                obj.insert_unchecked(
                    Key::Borrowed(right.as_str()),
                    Value::Bool(right.is_granted(&rights)),
                );
            }
        }
        _ => {}
    }

    Value::Object(obj)
}
