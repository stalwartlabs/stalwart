/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jmap_tools::{JsonPointer, JsonPointerItem, Key, PointerDepth, Property};

pub trait PointerProperty: Property {
    fn as_pointer(&self) -> Option<&JsonPointer<Self>>;

    fn from_pointer(pointer: JsonPointer<Self>) -> Self;

    fn parse_pointer(value: &str, depth: PointerDepth) -> Option<Self> {
        value
            .contains('/')
            .then(|| JsonPointer::parse_nested(value, depth))
            .flatten()
            .map(Self::from_pointer)
    }

    fn patch_or_prop(&self) -> &Self {
        if let Some(JsonPointerItem::Key(Key::Property(property))) =
            self.as_pointer().and_then(JsonPointer::last)
        {
            property
        } else {
            self
        }
    }
}
