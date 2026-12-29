/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{Server, auth::AccessToken};
use registry::{
    schema::{
        enums::Permission,
        prelude::{OBJ_FILTER_ACCOUNT, ObjectInner},
    },
    types::id::ObjectId,
};
use scheduling::registry::{SchedulingCaches, SharedAccess, is_scheduling_object};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use registry::schema::prelude::OBJ_FILTER_TENANT;
// SPDX-SnippetEnd
use trc::AddContext;
use types::id::Id;

pub(crate) trait VisibleObjects: Sync + Send {
    fn visible_object(
        &self,
        access_token: &AccessToken,
        account_id: u32,
        caches: &mut SchedulingCaches<'_>,
        id: ObjectId,
    ) -> impl Future<Output = trc::Result<Option<ObjectInner>>> + Send;
}

#[derive(Clone, Copy)]
pub(crate) struct ObjectFilters {
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    pub is_tenant_filtered: bool,
    // SPDX-SnippetEnd
    pub is_account_filtered: bool,
}

impl ObjectFilters {
    pub(crate) fn new(object_flags: u64, access_token: &AccessToken) -> Self {
        ObjectFilters {
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            is_tenant_filtered: (object_flags & OBJ_FILTER_TENANT) != 0
                && access_token.tenant_id().is_some(),
            // SPDX-SnippetEnd
            is_account_filtered: (object_flags & OBJ_FILTER_ACCOUNT) != 0
                && !access_token.has_permission(Permission::Impersonate),
        }
    }

    pub(crate) async fn hides(
        self,
        server: &Server,
        access_token: &AccessToken,
        account_id: u32,
        object: &ObjectInner,
        caches: Option<&mut SchedulingCaches<'_>>,
    ) -> trc::Result<bool> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if self.is_tenant_filtered
            && access_token.tenant_id().map(Id::from) != object.member_tenant_id()
        {
            return Ok(true);
        }
        // SPDX-SnippetEnd
        if !self.is_account_filtered
            || (object.account_id() == Some(Id::from(account_id))
                && access_token.is_member(account_id))
        {
            return Ok(false);
        }
        match caches {
            Some(caches) if is_scheduling_object(object) => {
                Ok(caches.access.shared_access(server, object).await? == SharedAccess::None)
            }
            _ => Ok(true),
        }
    }
}

impl VisibleObjects for Server {
    async fn visible_object(
        &self,
        access_token: &AccessToken,
        account_id: u32,
        caches: &mut SchedulingCaches<'_>,
        id: ObjectId,
    ) -> trc::Result<Option<ObjectInner>> {
        let Some(object) = self.registry().get(id).await.caused_by(trc::location!())? else {
            return Ok(None);
        };
        if ObjectFilters::new(id.object().flags(), access_token)
            .hides(self, access_token, account_id, &object.inner, Some(caches))
            .await?
        {
            Ok(None)
        } else {
            Ok(Some(object.inner))
        }
    }
}
