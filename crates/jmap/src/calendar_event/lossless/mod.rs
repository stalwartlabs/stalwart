/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{EventMap, EventValue, error::EventRejection};
use calcard::jscalendar::JSCalendarProperty;
use jmap_tools::{JsonPointer, JsonPointerItem, Key};
use types::id::Id;

mod occurrence;
mod part;
mod path;
mod required;

pub(super) use self::{
    occurrence::LosslessOccurrence,
    required::{MissingProperties, RequiredProperties},
};
use self::{part::EventPart, path::PartPath};

type EventKey<'x> = Key<'x, JSCalendarProperty<Id>>;
type EventPointerItem = JsonPointerItem<JSCalendarProperty<Id>>;

pub(super) trait LosslessChanges {
    fn assert_lossless(
        &self,
        property: &JSCalendarProperty<Id>,
        value: &EventValue<'_>,
    ) -> Result<(), EventRejection>;
}

impl LosslessChanges for EventMap<'_> {
    fn assert_lossless(
        &self,
        property: &JSCalendarProperty<Id>,
        value: &EventValue<'_>,
    ) -> Result<(), EventRejection> {
        let Some(part) = EventPart::Event.property(property) else {
            return Ok(());
        };
        if !part.drops_null_members(value)
            && (part.keeps(value)
                || self
                    .get(&Key::Property(property.clone()))
                    .is_some_and(|current| part.was_lost(value, current)))
        {
            Ok(())
        } else {
            Err(EventRejection::InvalidValue(property.clone()))
        }
    }
}

pub(super) trait LosslessPointer {
    fn is_lossless_in(&self, event: &EventValue<'_>) -> bool;

    fn assert_lossless_in(&self, event: &EventValue<'_>) -> Result<(), EventRejection>;
}

impl LosslessPointer for JsonPointer<JSCalendarProperty<Id>> {
    fn is_lossless_in(&self, event: &EventValue<'_>) -> bool {
        self.as_slice().is_kept_in(event)
    }

    fn assert_lossless_in(&self, event: &EventValue<'_>) -> Result<(), EventRejection> {
        match self.first() {
            Some(JsonPointerItem::Key(Key::Property(property))) if !self.is_lossless_in(event) => {
                Err(EventRejection::InvalidValue(property.clone()))
            }
            _ => Ok(()),
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/jmap/src/calendar_event/lossless/tests.rs"]
mod tests;
