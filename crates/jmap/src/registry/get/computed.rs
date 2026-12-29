/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::mapping::public_key::PublicKeyManagement;
use common::{Server, network::dkim::generate_dkim_public_key};
use registry::{
    jmap::{IntoValue, JmapValue},
    schema::{
        prelude::{Object, ObjectInner, Property},
        structs::Account,
    },
};
use scheduling::registry::{SchedulingCaches, SharedAccess, fill_urls};
use store::ahash::AHashSet;
use types::id::Id;
use utils::map::vec_map::VecMap;

pub(super) struct ComputedProperties<'x> {
    pub server: &'x Server,
    pub is_account_filtered: bool,
    pub properties: &'x AHashSet<Property>,
}

type ComputedValues = VecMap<Property, JmapValue<'static>>;

impl ComputedProperties<'_> {
    fn wants(&self, property: Property) -> bool {
        self.properties.is_empty() || self.names(property)
    }

    fn names(&self, property: Property) -> bool {
        self.properties.contains(&property)
    }

    pub async fn values(
        &self,
        id: Id,
        object: &mut Object,
        caches: Option<&mut SchedulingCaches<'_>>,
    ) -> trc::Result<ComputedValues> {
        let mut values = ComputedValues::new();
        if let Some(caches) = caches {
            self.scheduling_values(id, object, caches, &mut values)
                .await?;
        }

        match &object.inner {
            ObjectInner::DkimSignature(obj) if self.wants(Property::PublicKey) => {
                if let Ok(public_key) = generate_dkim_public_key(obj).await {
                    values.append(Property::PublicKey, JmapValue::Str(public_key.into()));
                }
            }
            ObjectInner::Account(obj) => {
                if self.wants(Property::UsedDiskQuota) {
                    let quota = self.server.get_used_quota_account(id.document_id()).await?;
                    values.append(Property::UsedDiskQuota, JmapValue::Number(quota.into()));
                }
                if self.wants(Property::EmailAddress) {
                    let (name, domain_id) = match obj.as_ref() {
                        Account::User(obj) => (obj.name.as_str(), obj.domain_id),
                        Account::Group(obj) => (obj.name.as_str(), obj.domain_id),
                        Account::Resource(obj) => (obj.name.as_str(), obj.domain_id),
                    };
                    values.append(
                        Property::EmailAddress,
                        self.email_address(name, domain_id).await?,
                    );
                }
            }
            ObjectInner::MailingList(obj) if self.wants(Property::EmailAddress) => {
                values.append(
                    Property::EmailAddress,
                    self.email_address(&obj.name, obj.domain_id).await?,
                );
            }
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            ObjectInner::Tenant(obj) if self.wants(Property::UsedDiskQuota) => {
                let quota = self.server.get_used_quota_tenant(id.document_id()).await?;
                values.append(Property::UsedDiskQuota, JmapValue::Number(quota.into()));
            }
            // SPDX-SnippetEnd
            ObjectInner::PublicKey(obj) => {
                self.server
                    .public_key_properties(obj, self.properties, &mut values)
                    .await?;
            }
            ObjectInner::Domain(obj) if self.wants(Property::DnsZoneFile) => {
                values.append(
                    Property::DnsZoneFile,
                    JmapValue::Str(self.server.build_bind_dns_records(id, obj).await?.into()),
                );
            }
            _ => {}
        }

        Ok(values)
    }

    async fn email_address(&self, name: &str, domain_id: Id) -> trc::Result<JmapValue<'static>> {
        let domain = self.server.domain_by_id(domain_id.document_id()).await?;
        let domain_name = domain.as_ref().map(|d| d.name()).unwrap_or_default();
        Ok(JmapValue::Str(format!("{name}@{domain_name}").into()))
    }

    async fn scheduling_values(
        &self,
        id: Id,
        object: &mut Object,
        caches: &mut SchedulingCaches<'_>,
        values: &mut ComputedValues,
    ) -> trc::Result<()> {
        let access = if self.is_account_filtered {
            caches
                .access
                .shared_access(self.server, &object.inner)
                .await?
        } else {
            SharedAccess::Destroy
        };
        if match object.inner {
            ObjectInner::BookingPage(_) => self.wants(Property::PrivateLinks),
            ObjectInner::PollResponse(_) => self.wants(Property::Url),
            _ => false,
        } && access >= SharedAccess::Write
        {
            Box::pin(fill_urls(
                self.server,
                id,
                &mut object.inner,
                &mut caches.sites,
                &mut caches.access,
            ))
            .await?;
        }
        if self.wants(Property::MyRights)
            && let Some(rights) = access.rights(&object.inner)
        {
            values.append(Property::MyRights, rights.into_value());
        }
        match &object.inner {
            ObjectInner::Poll(obj) => {
                if self.wants(Property::Url)
                    && let Some(url) = Box::pin(caches.sites.poll_url(self.server, obj)).await?
                {
                    values.append(Property::Url, JmapValue::Str(url.into()));
                }
                if self.names(Property::EffectiveTimeZone) {
                    let zone = Box::pin(caches.zones.poll_zone(self.server, obj)).await?;
                    values.append(Property::EffectiveTimeZone, zone_value(zone));
                }
            }
            ObjectInner::BookingPage(obj) => {
                if self.wants(Property::Url)
                    && let Some(url) = Box::pin(caches.sites.page_url(self.server, obj)).await?
                {
                    values.append(Property::Url, JmapValue::Str(url.into()));
                }
                if self.names(Property::EffectiveTimeZone) {
                    let zone = Box::pin(caches.zones.page_zone(self.server, id, obj)).await?;
                    values.append(Property::EffectiveTimeZone, zone_value(zone));
                }
                if self.names(Property::ScheduleNames) {
                    let names = Box::pin(caches.zones.schedule_names(self.server, obj.account_id))
                        .await?
                        .map(|name| JmapValue::Str(name.to_string().into()))
                        .collect();
                    values.append(Property::ScheduleNames, JmapValue::Array(names));
                }
            }
            ObjectInner::CalendarLink(link) if self.wants(Property::Url) => {
                let url = Box::pin(caches.sites.link_url(self.server, id, link)).await?;
                values.append(Property::Url, JmapValue::Str(url.into()));
            }
            ObjectInner::Booking(obj) if self.names(Property::EffectiveTimeZone) => {
                let zone = Box::pin(caches.zones.booking_zone(self.server, obj)).await?;
                values.append(Property::EffectiveTimeZone, zone_value(zone));
            }
            _ => {}
        }

        Ok(())
    }
}

fn zone_value(zone: Option<&'static str>) -> JmapValue<'static> {
    zone.map_or(JmapValue::Null, |zone| JmapValue::Str(zone.into()))
}
