/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::mapping::{RegistryGetResponse, RegistryQueryResponse};
use common::{Server, auth::AccessToken};
use jmap_proto::method::query::QueryResponse;
use registry::{
    jmap::{IntoValue, ValueOptions},
    schema::{
        enums::Permission,
        prelude::{Object, ObjectType, Property},
    },
    types::id::ObjectId,
};
use store::registry::RegistryQuery;
use trc::AddContext;
use types::id::Id;

const PUBLIC_PROPERTIES: [Property; 4] = [
    Property::Id,
    Property::Type,
    Property::Description,
    Property::Enable,
];

pub(crate) trait ProviderAdmin {
    fn is_provider_admin(&self) -> bool;
}

trait ProviderTenant {
    fn provider_tenant(&self) -> Option<u32>;
}

trait VisibleProvider {
    fn is_visible_provider(&self, tenant_id: Option<u32>) -> bool;
}

trait VisibleProviders: Sync + Send {
    fn visible_providers(
        &self,
        tenant_id: Option<u32>,
    ) -> impl Future<Output = trc::Result<Vec<Id>>> + Send;
}

impl ProviderAdmin for AccessToken {
    fn is_provider_admin(&self) -> bool {
        self.has_permission(Permission::SysVideoProviderUpdate)
    }
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn video_providers(mut self) -> trc::Result<Self> {
        let server = self.server;
        let tenant_id = self.access_token.provider_tenant();
        if self.properties.is_empty() {
            self.properties.extend(PUBLIC_PROPERTIES);
        } else {
            self.properties
                .retain(|property| PUBLIC_PROPERTIES.contains(property));
        }
        let ids = match self.ids.take() {
            Some(ids) => ids,
            None => server.visible_providers(tenant_id).await?,
        };
        let options = ValueOptions {
            include_secrets: false,
        };
        for id in ids {
            match server
                .registry()
                .get(ObjectId::new(ObjectType::VideoProvider, id))
                .await
                .caused_by(trc::location!())?
            {
                Some(object) if object.is_visible_provider(tenant_id) => {
                    self.insert(id, object.into_value_with(options));
                }
                _ => self.not_found(id),
            }
        }
        Ok(self)
    }
}

impl RegistryQueryResponse<'_> {
    pub(crate) async fn video_providers(self) -> trc::Result<QueryResponse> {
        if !self.request.filter.is_empty() {
            return Err(trc::JmapEvent::UnsupportedFilter
                .into_err()
                .details("Video providers cannot be filtered"));
        }
        if self
            .request
            .sort
            .as_ref()
            .is_some_and(|sort| !sort.is_empty())
        {
            return Err(trc::JmapEvent::UnsupportedSort
                .into_err()
                .details("Video providers cannot be sorted"));
        }
        let ids = self
            .server
            .visible_providers(self.access_token.provider_tenant())
            .await?;
        self.respond(ids, None)
    }
}

impl VisibleProviders for Server {
    async fn visible_providers(&self, tenant_id: Option<u32>) -> trc::Result<Vec<Id>> {
        let limit = self.core.jmap.get_max_objects;
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if tenant_id.is_some() {
            return self
                .registry()
                .query::<Vec<Id>>(
                    RegistryQuery::new(ObjectType::VideoProvider)
                        .with_tenant(tenant_id)
                        .with_limit(limit),
                )
                .await
                .caused_by(trc::location!());
        }
        // SPDX-SnippetEnd
        let mut ids = self
            .registry()
            .query::<Vec<Id>>(RegistryQuery::new(ObjectType::VideoProvider))
            .await
            .caused_by(trc::location!())?;
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        {
            let mut tenanted = self
                .registry()
                .query::<Vec<Id>>(
                    RegistryQuery::new(ObjectType::VideoProvider)
                        .greater_than_or_equal(Property::MemberTenantId, 0u32),
                )
                .await
                .caused_by(trc::location!())?;
            tenanted.sort_unstable();
            ids.retain(|id| tenanted.binary_search(id).is_err());
        }
        // SPDX-SnippetEnd
        #[cfg(not(feature = "enterprise"))]
        let _ = tenant_id;
        ids.truncate(limit);
        Ok(ids)
    }
}

impl VisibleProvider for Object {
    fn is_visible_provider(&self, tenant_id: Option<u32>) -> bool {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        {
            self.inner.member_tenant_id() == tenant_id.map(Id::from)
        }
        // SPDX-SnippetEnd
        #[cfg(not(feature = "enterprise"))]
        {
            let _ = tenant_id;
            true
        }
    }
}

impl ProviderTenant for AccessToken {
    fn provider_tenant(&self) -> Option<u32> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        {
            self.tenant_id()
        }
        // SPDX-SnippetEnd
        #[cfg(not(feature = "enterprise"))]
        {
            None
        }
    }
}
