/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod attribute;
pub mod collation;
mod element;
mod namespace;
pub mod property;
pub mod request;
pub mod response;

pub use attribute::{Attribute, AttributeValue, XsiType};
pub use collation::{Collation, MatchType};
pub use element::Element;
pub use namespace::{Namespace, Namespaces};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct NamedElement {
    pub ns: Namespace,
    pub element: Element,
}
