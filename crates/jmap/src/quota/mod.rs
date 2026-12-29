/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jmap_proto::request::capability::{Capability, CapabilityIds};
use types::type_state::DataType;

pub mod get;
pub mod query;

pub(crate) const QUOTA_SCOPE: &str = "account";
pub(crate) const QUOTA_RESOURCE_TYPE: &str = "octets";
pub(crate) const QUOTA_TYPES: [DataType; 5] = [
    DataType::Email,
    DataType::SieveScript,
    DataType::FileNode,
    DataType::CalendarEvent,
    DataType::ContactCard,
];

pub(crate) trait QuotaTypes {
    fn quota_types(self) -> impl Iterator<Item = DataType>;
}

impl QuotaTypes for CapabilityIds {
    fn quota_types(self) -> impl Iterator<Item = DataType> {
        QUOTA_TYPES.into_iter().filter(move |typ| {
            Capability::for_data_type(*typ).is_some_and(|capability| self.contains(capability))
        })
    }
}
