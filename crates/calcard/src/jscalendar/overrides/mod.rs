/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod diff;
mod ext;
mod template;

pub use diff::OverrideDiff;
pub(crate) use template::{DateMarker, OverrideTemplate};

use crate::jscalendar::{JSCalendarId, JSCalendarProperty, JSCalendarValue};
use ahash::AHashMap;
use jmap_tools::{JsonPointerItem, Key, Map, Value};
use std::{mem::Discriminant, str::FromStr};

type JSCalendarMap<'x, I, B> = Map<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>>;
type JSCalendarObject<'x, I, B> = Value<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>>;
type JSCalendarMember<I, B> = (
    Key<'static, JSCalendarProperty<I>>,
    JSCalendarObject<'static, I, B>,
);
type MemberIndexes<'x, I> = AHashMap<
    Discriminant<JSCalendarProperty<I>>,
    AHashMap<&'x Key<'static, JSCalendarProperty<I>>, usize>,
>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inherited {
    Nothing,
    Start,
    StartAndEnd,
}

impl Inherited {
    fn covers<I: JSCalendarId>(self, property: &JSCalendarProperty<I>) -> bool {
        match (self, property) {
            (Inherited::Nothing, _) => false,
            (
                _,
                JSCalendarProperty::Start
                | JSCalendarProperty::TimeZone
                | JSCalendarProperty::ShowWithoutTime,
            ) => true,
            (
                Inherited::StartAndEnd,
                JSCalendarProperty::Duration
                | JSCalendarProperty::Due
                | JSCalendarProperty::EndTimeZone,
            ) => true,
            _ => false,
        }
    }

    fn covers_key<I: JSCalendarId>(self, key: &Key<'_, JSCalendarProperty<I>>) -> bool {
        match key {
            Key::Property(JSCalendarProperty::Pointer(pointer)) => {
                let mut items = pointer
                    .iter()
                    .filter(|item| !matches!(item, JsonPointerItem::Root));
                matches!(
                    (items.next(), items.next()),
                    (Some(JsonPointerItem::Key(Key::Property(property))), None)
                        if self.covers(property)
                )
            }
            Key::Property(property) => self.covers(property),
            Key::Borrowed(_) | Key::Owned(_) => {
                JSCalendarProperty::<I>::from_str(key.to_string().as_ref())
                    .is_ok_and(|property| self.covers(&property))
            }
        }
    }
}
