/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{api::set::SetFailure, registry::mapping::ObjectResponse};
use common::{Server, auth::AccessToken};
use registry::{
    jmap::JmapValue,
    schema::{
        prelude::{ObjectInner, Property},
        structs::Task,
    },
};
use types::id::Id;
use utils::{map::vec_map::VecMap, outbound::OutboundPolicy};

pub(crate) type PrepareResult = Result<ObjectResponse, SetFailure<Property>>;

pub(crate) trait PrepareObject: Sized {
    fn prepare(
        &mut self,
        old: Option<&Self>,
        cx: &mut PrepareContext<'_>,
    ) -> impl Future<Output = PrepareResult> + Send;
}

pub(crate) struct PrepareContext<'x> {
    pub server: &'x Server,
    pub access_token: &'x AccessToken,
    pub account_id: u32,
    pub target: PrepareTarget<'x>,
    pub outbound_policy: OutboundPolicy,
    pub unpatched: VecMap<Property, JmapValue<'x>>,
    pub tasks: Vec<Task>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum PrepareTarget<'x> {
    Create(&'x str),
    Update(Id),
}

macro_rules! prepare_object {
    ($object:expr, $old:expr, $cx:expr, { $($(#[$attr:meta])* $variant:ident,)* }) => {
        match $object {
            $(
                $(#[$attr])*
                ObjectInner::$variant(object) => {
                    let old = match $old {
                        Some(ObjectInner::$variant(old)) => Some(old.as_ref()),
                        _ => None,
                    };
                    object.as_mut().prepare(old, $cx).await
                }
            )*
            _ => Ok(ObjectResponse::default()),
        }
    };
}

impl PrepareContext<'_> {
    pub async fn prepare(
        &mut self,
        object: &mut ObjectInner,
        old: Option<&ObjectInner>,
    ) -> PrepareResult {
        prepare_object!(object, old, self, {
            Account,
            AcmeProvider,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            Alert,
            // SPDX-SnippetEnd
            Application,
            Branding,
            Certificate,
            Coordinator,
            Directory,
            DkimSignature,
            DnsServer,
            Domain,
            ExternalPublicKey,
            InMemoryStore,
            MaskedEmail,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            MessagingGateway,
            // SPDX-SnippetEnd
            MtaRoute,
            NetworkListener,
            OAuthClient,
            PublicKey,
            Role,
            SieveSystemScript,
            SieveUserScript,
            SmimeTrustAnchor,
            SymmetricKey,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            Tenant,
            // SPDX-SnippetEnd
        })
    }
}

impl<'x> PrepareTarget<'x> {
    pub fn client_id(self) -> Option<&'x str> {
        match self {
            PrepareTarget::Create(client_id) => Some(client_id),
            PrepareTarget::Update(_) => None,
        }
    }

    pub fn id(self) -> Option<Id> {
        match self {
            PrepareTarget::Create(_) => None,
            PrepareTarget::Update(id) => Some(id),
        }
    }
}
