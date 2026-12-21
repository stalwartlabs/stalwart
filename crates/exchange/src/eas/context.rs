/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::{
    folders::{
        FolderNode,
        access::LogonAccess,
        shared::{FolderOwner, ScopedNode},
    },
    identity::account_zone,
};
use calcard::common::timezone::Tz;
use common::{Server, auth::AccessToken, cache::exchange::ExchangeDevice};
use exchange_proto::{
    common::token::TokenBuf,
    eas::{http::RequestParams, tokens::ProtocolVersion},
    ids::eas::{
        EasCollectionId, EasCollectionRef, EasItemRef, EasServerId, EasSharedCollectionId,
        EasSharedServerId,
    },
};
use http_proto::HttpSessionData;
use std::borrow::Cow;
use tokio::sync::OnceCell;
use types::type_state::DataType;
use utils::map::bitmap::Bitmap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveDevice {
    pub slot: u16,
    pub policy_key: u32,
    pub wipe: u8,
}

impl From<&ExchangeDevice> for ActiveDevice {
    fn from(device: &ExchangeDevice) -> Self {
        ActiveDevice {
            slot: device.slot,
            policy_key: device.policy_key,
            wipe: device.wipe,
        }
    }
}

#[derive(Clone)]
pub struct EasContext<'x> {
    pub access_token: AccessToken,
    pub account_id: u32,
    pub device_account: u32,
    pub device: ActiveDevice,
    pub version: ProtocolVersion,
    pub params: RequestParams<'x>,
    pub data_types: Bitmap<DataType>,
    pub session: &'x HttpSessionData,
    zone: OnceCell<Tz>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EasDataKind {
    Mail,
    Calendar,
    Contacts,
}

impl<'x> EasContext<'x> {
    pub fn new(
        access_token: AccessToken,
        device: ActiveDevice,
        version: ProtocolVersion,
        params: RequestParams<'x>,
        session: &'x HttpSessionData,
    ) -> Self {
        let mut data_types = Bitmap::from_iter([
            DataType::Email,
            DataType::EmailDelivery,
            DataType::EmailSubmission,
            DataType::Mailbox,
            DataType::Thread,
            DataType::VacationResponse,
            DataType::Calendar,
            DataType::CalendarEvent,
            DataType::AddressBook,
            DataType::ContactCard,
            DataType::Principal,
        ]);
        access_token.restrict_data_types(&mut data_types);
        EasContext {
            account_id: access_token.account_id(),
            device_account: access_token.account_id(),
            access_token,
            device,
            version,
            params,
            data_types,
            session,
            zone: OnceCell::new(),
        }
    }

    pub async fn zone(&self, server: &Server) -> trc::Result<Tz> {
        self.zone
            .get_or_try_init(|| account_zone(server, self.account_id))
            .await
            .copied()
    }

    pub fn allows(&self, kind: EasDataKind) -> bool {
        match kind {
            EasDataKind::Mail => {
                self.data_types.contains(DataType::Email)
                    && self.data_types.contains(DataType::Mailbox)
            }
            EasDataKind::Calendar => self.data_types.contains(DataType::CalendarEvent),
            EasDataKind::Contacts => self.data_types.contains(DataType::ContactCard),
        }
    }

    pub fn allows_type(&self, data_type: DataType) -> bool {
        self.data_types.contains(data_type)
    }

    pub fn owner(&self) -> FolderOwner {
        if self.account_id == self.device_account {
            FolderOwner::Own
        } else {
            FolderOwner::Shared(self.account_id)
        }
    }

    pub fn scoped(&self, owner: FolderOwner) -> Option<Cow<'_, Self>> {
        match owner {
            _ if owner == self.owner() => Some(Cow::Borrowed(self)),
            FolderOwner::Own => Some(Cow::Owned(EasContext {
                account_id: self.device_account,
                zone: OnceCell::new(),
                ..self.clone()
            })),
            FolderOwner::Shared(account_id) => (LogonAccess::of(&self.access_token, account_id)
                == Some(LogonAccess::Member))
            .then(|| {
                Cow::Owned(EasContext {
                    account_id,
                    zone: OnceCell::new(),
                    ..self.clone()
                })
            }),
        }
    }

    pub fn resolve_collection(&self, collection_id: &str) -> Option<ScopedNode> {
        let (owner, EasCollectionId { kind, id }) = match EasCollectionRef::decode(collection_id)? {
            EasCollectionRef::Own(collection) => (FolderOwner::Own, collection),
            EasCollectionRef::Shared(EasSharedCollectionId {
                account,
                collection,
            }) if account != self.device_account => (FolderOwner::Shared(account), collection),
            EasCollectionRef::Shared(_) => return None,
        };
        Some(ScopedNode {
            owner,
            node: FolderNode::from_object_id(kind, id)?,
        })
    }

    pub fn collection_node(&self, collection_id: &str) -> Option<FolderNode> {
        self.resolve_collection(collection_id)
            .filter(|scoped| scoped.owner == self.owner())
            .map(|scoped| scoped.node)
    }

    pub fn resolve_item(&self, server_id: &str) -> Option<FolderOwner> {
        match EasItemRef::decode(server_id)? {
            EasItemRef::Own(_) => Some(FolderOwner::Own),
            EasItemRef::Shared(EasSharedServerId { account, .. })
                if account != self.device_account =>
            {
                Some(FolderOwner::Shared(account))
            }
            EasItemRef::Shared(_) => None,
        }
    }

    pub fn collection_id(&self, node: FolderNode) -> TokenBuf {
        ScopedNode {
            owner: self.owner(),
            node,
        }
        .eas_collection_id()
    }

    pub fn server_id(&self, container: u32, id: u32) -> TokenBuf {
        self.owner().eas_server_id(container, id)
    }

    pub fn decode_server_id(&self, server_id: &str) -> Option<EasServerId> {
        self.owner().decode_eas_server_id(server_id)
    }
}
