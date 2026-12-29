/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::{
        acl::JmapRights,
        default_container::DefaultContainer,
        metadata::{MetadataDocuments, MetadataType, ObjectMetadata},
    },
    calendar::{Availability, alert::DefaultAlertView},
    changes::state::JmapCacheState,
};
use common::{Server, auth::AccessToken, sharing::EffectiveAcl};
use groupware::{
    cache::GroupwareCache,
    calendar::{CALENDAR_INVISIBLE, CALENDAR_SUBSCRIBED, Calendar},
};
use jmap_proto::{
    method::get::{GetRequest, GetResponse, all_ids},
    object::calendar::{self, CalendarProperty, CalendarValue, IncludeInAvailability},
    request::capability::CapabilityIds,
};
use jmap_tools::{Map, Value};
use store::{
    ValueKey,
    roaring::RoaringBitmap,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{
    acl::{Acl, AclGrant},
    collection::{Collection, SyncCollection},
};

pub trait CalendarGet: Sync + Send {
    fn calendar_get(
        &self,
        request: GetRequest<calendar::Calendar>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<GetResponse<calendar::Calendar>>> + Send;
}

impl CalendarGet for Server {
    async fn calendar_get(
        &self,
        mut request: GetRequest<calendar::Calendar>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<GetResponse<calendar::Calendar>> {
        let (ids, not_found_ids) = request.unwrap_ids(self.core.jmap.get_max_objects)?;
        let (properties, selection) = request.select_properties(
            &[
                CalendarProperty::Id,
                CalendarProperty::Name,
                CalendarProperty::Description,
                CalendarProperty::Color,
                CalendarProperty::SortOrder,
                CalendarProperty::IsSubscribed,
                CalendarProperty::IsVisible,
                CalendarProperty::IsDefault,
                CalendarProperty::IncludeInAvailability,
                CalendarProperty::DefaultAlertsWithTime,
                CalendarProperty::DefaultAlertsWithoutTime,
                CalendarProperty::TimeZone,
                CalendarProperty::ShareWith,
                CalendarProperty::MyRights,
            ],
            using,
        )?;
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::Calendar);
        let metadata_get = metadata.get(selection);
        let metadata_slots = metadata_get.as_ref().map_or(0, |get| {
            usize::from(get.wants_shared()) + usize::from(get.wants_private())
        });
        let account_id = request.account_id.document_id();
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let personal_id = access_token.personal_id(account_id, Collection::Calendar);
        let cache = self
            .fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::Calendar,
            )
            .await?;
        let is_owner = access_token.is_member(account_id);
        let calendar_ids = if is_owner {
            cache.document_ids(true).collect::<RoaringBitmap>()
        } else {
            cache.shared_containers(access_token, [Acl::Read, Acl::ReadItems], true)
        };
        let default_calendar_id = if properties.contains(&CalendarProperty::IsDefault) {
            DefaultContainer::calendar(account_id)
                .stored(self)
                .await?
                .or_else(|| cache.document_ids(true).min())
        } else {
            None
        };

        let ids = if let Some(ids) = ids {
            ids
        } else {
            all_ids(
                calendar_ids.iter().map(Into::into),
                self.core.jmap.get_max_objects,
            )?
        };
        let mut metadata_values = match &metadata_get {
            Some(get) => {
                let mut documents = MetadataDocuments::default();
                for document_id in ids
                    .iter()
                    .map(|id| id.document_id())
                    .filter(|document_id| calendar_ids.contains(*document_id))
                {
                    documents.insert(
                        document_id,
                        cache
                            .container_resource_by_id(document_id)
                            .map_or_else(Default::default, |resource| resource.metadata_kinds()),
                    );
                }
                Some(metadata.load(self, account_id, get, &documents).await?)
            }
            None => None,
        };
        let mut response = GetResponse {
            account_id: request.account_id.into(),
            state: sampled.state(cache.get_state(true)).into(),
            list: Vec::with_capacity(ids.len()),
            not_found: not_found_ids,
        };

        for id in ids {
            let document_id = id.document_id();
            if !calendar_ids.contains(document_id) {
                response.push_not_found(id);
                continue;
            }
            let _calendar = if let Some(calendar) = self
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                    account_id,
                    Collection::Calendar,
                    document_id,
                ))
                .await?
            {
                calendar
            } else {
                response.push_not_found(id);
                continue;
            };
            let calendar = _calendar
                .unarchive::<Calendar>()
                .caused_by(trc::location!())?;
            let personal_preferences = calendar.personal_preferences(personal_id);
            let personal_flags = calendar.personal_flags(personal_id, is_owner);
            let mut result = Map::with_capacity(properties.len() + metadata_slots);
            for property in &properties {
                match property {
                    CalendarProperty::Id => {
                        result.insert_unchecked(CalendarProperty::Id, CalendarValue::Id(id));
                    }
                    CalendarProperty::Name => {
                        result.insert_unchecked(
                            CalendarProperty::Name,
                            calendar
                                .preferences(personal_id)
                                .map_or_else(String::new, |preferences| {
                                    preferences.name.to_string()
                                }),
                        );
                    }
                    CalendarProperty::Description => {
                        result.insert_unchecked(
                            CalendarProperty::Description,
                            calendar
                                .preferences(personal_id)
                                .and_then(|preferences| preferences.description.as_ref())
                                .map(|description| description.to_string()),
                        );
                    }
                    CalendarProperty::SortOrder => {
                        result.insert_unchecked(
                            CalendarProperty::SortOrder,
                            personal_preferences.map_or(0, |p| p.sort_order.to_native()),
                        );
                    }
                    CalendarProperty::IsDefault => {
                        result.insert_unchecked(
                            CalendarProperty::IsDefault,
                            default_calendar_id == Some(document_id),
                        );
                    }
                    CalendarProperty::IsSubscribed => {
                        result.insert_unchecked(
                            CalendarProperty::IsSubscribed,
                            Value::Bool(personal_flags & CALENDAR_SUBSCRIBED != 0),
                        );
                    }
                    CalendarProperty::Color => {
                        result.insert_unchecked(
                            CalendarProperty::Color,
                            calendar
                                .preferences(personal_id)
                                .and_then(|preferences| preferences.color.as_ref())
                                .map(|color| color.to_string()),
                        );
                    }
                    CalendarProperty::IsVisible => {
                        result.insert_unchecked(
                            CalendarProperty::IsVisible,
                            Value::Bool(personal_flags & CALENDAR_INVISIBLE == 0),
                        );
                    }
                    CalendarProperty::IncludeInAvailability => {
                        result.insert_unchecked(
                            CalendarProperty::IncludeInAvailability,
                            Value::Element(CalendarValue::IncludeInAvailability(
                                IncludeInAvailability::from_flags(personal_flags).unwrap_or(
                                    if is_owner {
                                        IncludeInAvailability::All
                                    } else {
                                        IncludeInAvailability::None
                                    },
                                ),
                            )),
                        );
                    }
                    CalendarProperty::DefaultAlertsWithTime => {
                        result.insert_unchecked(
                            CalendarProperty::DefaultAlertsWithTime,
                            Value::Object(Map::from_iter(
                                calendar
                                    .default_alerts(personal_id, true)
                                    .map(DefaultAlertView::to_entry),
                            )),
                        );
                    }
                    CalendarProperty::DefaultAlertsWithoutTime => {
                        result.insert_unchecked(
                            CalendarProperty::DefaultAlertsWithoutTime,
                            Value::Object(Map::from_iter(
                                calendar
                                    .default_alerts(personal_id, false)
                                    .map(DefaultAlertView::to_entry),
                            )),
                        );
                    }
                    CalendarProperty::TimeZone => {
                        result.insert_unchecked(
                            CalendarProperty::TimeZone,
                            calendar
                                .preferences(personal_id)
                                .and_then(|preferences| preferences.time_zone.tz())
                                .map(|tz| Value::Element(CalendarValue::Timezone(tz)))
                                .unwrap_or(Value::Null),
                        );
                    }
                    CalendarProperty::ShareWith => {
                        result.insert_unchecked(
                            CalendarProperty::ShareWith,
                            JmapRights::share_with::<calendar::Calendar>(
                                account_id,
                                access_token,
                                &calendar.acls.iter().map(AclGrant::from).collect::<Vec<_>>(),
                            ),
                        );
                    }
                    CalendarProperty::MyRights => {
                        result.insert_unchecked(
                            CalendarProperty::MyRights,
                            if access_token.is_shared(account_id) {
                                JmapRights::rights::<calendar::Calendar>(
                                    calendar.acls.effective_acl(access_token),
                                )
                            } else {
                                JmapRights::all_rights::<calendar::Calendar>()
                            },
                        );
                    }
                    property => {
                        result.insert_unchecked(property.clone(), Value::Null);
                    }
                }
            }
            if let Some(values) = &mut metadata_values {
                values.insert_into(document_id, &mut result);
            }
            response.list.push(result.into());
        }

        Ok(response)
    }
}
