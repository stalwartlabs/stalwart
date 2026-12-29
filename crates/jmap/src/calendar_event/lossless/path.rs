/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{EventPointerItem, part::EventPart};
use crate::calendar_event::EventValue;
use calcard::jscalendar::JSCalendarProperty;
use groupware::calendar::rights::MemberKey;
use jmap_tools::{JsonPointerItem, Key};

pub(super) trait PartPath {
    fn part(&self) -> Option<EventPart>;

    fn is_kept_in(&self, event: &EventValue<'_>) -> bool;

    fn is_alert_trigger(&self) -> bool;
}

impl PartPath for [EventPointerItem] {
    fn part(&self) -> Option<EventPart> {
        self.iter()
            .try_fold(EventPart::Event, |part, item| match item {
                JsonPointerItem::Key(key) => part.member(key),
                JsonPointerItem::Number(_) => part.element(),
                _ => None,
            })
    }

    fn is_kept_in(&self, event: &EventValue<'_>) -> bool {
        let [JsonPointerItem::Key(property), path @ ..] = self else {
            return true;
        };
        let (Some(part), Some(value)) = (
            EventPart::Event.member(property),
            event.as_object_and_get(property),
        ) else {
            return true;
        };
        match path.first().and_then(MemberKey::as_member_key) {
            Some(key) if part.is_map() => value
                .as_object_and_get(&key)
                .is_none_or(|member| part.keeps_member(&key, member)),
            _ => part.keeps(value),
        }
    }

    fn is_alert_trigger(&self) -> bool {
        matches!(
            self,
            [
                JsonPointerItem::Key(Key::Property(JSCalendarProperty::Alerts)),
                _,
                JsonPointerItem::Key(Key::Property(JSCalendarProperty::Trigger)),
            ]
        )
    }
}
