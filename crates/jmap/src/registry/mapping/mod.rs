/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{Server, auth::AccessToken};
use jmap_proto::{
    method::{get::GetResponse, query::QueryRequest, set::SetResponse},
    object::registry::Registry,
};
use jmap_tools::Map;
use registry::{
    jmap::{JmapValue, RegistryValue},
    schema::prelude::{ObjectType, Property},
    types::EnumImpl,
};
use std::net::IpAddr;
use store::{
    Deserialize, ValueKey,
    ahash::AHashSet,
    write::{RegistryClass, ValueClass},
};
use types::id::Id;
use utils::map::vec_map::VecMap;

pub mod account;
pub mod action;
pub mod application;
pub mod booking_profile;
pub mod booking_slot;
pub mod bootstrap;
pub mod branding;
pub mod calendar_link;
pub mod calendar_settings;
pub mod cluster;
pub mod dkim;
pub mod domain;
pub mod external_public_key;
pub mod index_queue;
pub mod log;
pub mod mail_rule;
mod managed_script;
pub mod masked_email;
pub mod oauth_client;
pub mod principal;
pub mod public_key;
pub mod queued_message;
pub mod report;
pub mod sender_list;
pub mod sieve;
pub mod spam_sample;
pub mod symmetric_key;
pub mod task;
pub mod tls;
pub mod video_provider;

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
pub mod alert;

#[cfg(feature = "enterprise")]
pub mod archived_item;

#[cfg(feature = "enterprise")]
pub mod telemetry;
// SPDX-SnippetEnd

pub(crate) struct RegistryGetResponse<'x> {
    pub server: &'x Server,
    pub access_token: &'x AccessToken,
    pub account_id: u32,
    pub ids: Option<Vec<Id>>,
    pub properties: AHashSet<Property>,
    pub response: GetResponse<Registry>,
    pub object_type: ObjectType,
    pub object_flags: u64,
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    pub is_tenant_filtered: bool,
    // SPDX-SnippetEnd
    pub is_account_filtered: bool,
}

pub(crate) struct RegistrySetResponse<'x> {
    pub server: &'x Server,
    pub remote_ip: IpAddr,
    pub access_token: &'x AccessToken,
    pub account_id: u32,
    pub create: VecMap<String, JmapValue<'x>>,
    pub update: Vec<(Id, JmapValue<'x>)>,
    pub destroy: Vec<Id>,
    pub response: SetResponse<Registry>,
    pub object_type: ObjectType,
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    pub is_tenant_filtered: bool,
    // SPDX-SnippetEnd
    pub is_account_filtered: bool,
}

pub(crate) struct RegistryQueryResponse<'x> {
    pub server: &'x Server,
    pub access_token: &'x AccessToken,
    pub object_type: ObjectType,
    pub request: QueryRequest<Registry>,
}

trait RegistryItems: Sync + Send {
    fn registry_item<T: Deserialize + 'static>(
        &self,
        object_type: ObjectType,
        id: Id,
    ) -> impl Future<Output = trc::Result<Option<T>>> + Send;
}

impl RegistryItems for Server {
    async fn registry_item<T: Deserialize + 'static>(
        &self,
        object_type: ObjectType,
        id: Id,
    ) -> trc::Result<Option<T>> {
        self.store()
            .get_value(ValueKey::from(ValueClass::Registry(RegistryClass::Item {
                object_id: object_type.to_id(),
                item_id: id.id(),
            })))
            .await
    }
}

pub struct ObjectResponse {
    pub id: Option<Id>,
    pub object: Map<'static, Property, RegistryValue>,
}

impl ObjectResponse {
    pub fn new(id: Id, object: Map<'static, Property, RegistryValue>) -> Self {
        Self {
            id: Some(id),
            object,
        }
    }
}

impl Default for ObjectResponse {
    fn default() -> Self {
        Self {
            id: None,
            object: Map::with_capacity(1),
        }
    }
}
