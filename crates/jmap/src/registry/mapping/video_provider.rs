/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::query::QueryResponseBuilder,
    registry::mapping::{RegistryGetResponse, RegistryQueryResponse},
};
use common::{Server, auth::AccessToken};
use jmap_proto::types::state::State;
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

pub(crate) fn is_provider_admin(access_token: &AccessToken) -> bool {
    access_token.has_permission(Permission::SysVideoProviderUpdate)
}

pub(crate) async fn video_provider_get(
    mut get: RegistryGetResponse<'_>,
) -> trc::Result<RegistryGetResponse<'_>> {
    let server = get.server;
    let tenant_id = caller_tenant(get.access_token);
    if get.properties.is_empty() {
        get.properties.extend(PUBLIC_PROPERTIES);
    } else {
        get.properties
            .retain(|property| PUBLIC_PROPERTIES.contains(property));
    }
    let ids = match get.ids.take() {
        Some(ids) => ids,
        None => visible_providers(server, tenant_id).await?,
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
            Some(object) if is_visible(&object, tenant_id) => {
                get.insert(id, object.into_value_with(options));
            }
            _ => get.not_found(id),
        }
    }
    Ok(get)
}

pub(crate) async fn video_provider_query(
    req: RegistryQueryResponse<'_>,
) -> trc::Result<QueryResponseBuilder> {
    if !req.request.filter.is_empty() {
        return Err(trc::JmapEvent::UnsupportedFilter
            .into_err()
            .details("Video providers cannot be filtered"));
    }
    if req
        .request
        .sort
        .as_ref()
        .is_some_and(|sort| !sort.is_empty())
    {
        return Err(trc::JmapEvent::UnsupportedSort
            .into_err()
            .details("Video providers cannot be sorted"));
    }
    let server = req.server;
    let ids = visible_providers(server, caller_tenant(req.access_token)).await?;
    let mut response = QueryResponseBuilder::new(
        ids.len(),
        server.core.jmap.query_max_results,
        State::Initial,
        &req.request,
    );
    for id in ids {
        if !response.add_id(id) {
            break;
        }
    }
    Ok(response)
}

async fn visible_providers(server: &Server, tenant_id: Option<u32>) -> trc::Result<Vec<Id>> {
    let limit = server.core.jmap.get_max_objects;
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    if tenant_id.is_some() {
        return server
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
    let mut ids = server
        .registry()
        .query::<Vec<Id>>(RegistryQuery::new(ObjectType::VideoProvider))
        .await
        .caused_by(trc::location!())?;
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    {
        let mut tenanted = server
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

fn is_visible(object: &Object, tenant_id: Option<u32>) -> bool {
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    {
        object.inner.member_tenant_id() == tenant_id.map(Id::from)
    }
    // SPDX-SnippetEnd
    #[cfg(not(feature = "enterprise"))]
    {
        let _ = (object, tenant_id);
        true
    }
}

fn caller_tenant(access_token: &AccessToken) -> Option<u32> {
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    {
        access_token.tenant_id()
    }
    // SPDX-SnippetEnd
    #[cfg(not(feature = "enterprise"))]
    {
        let _ = access_token;
        None
    }
}
