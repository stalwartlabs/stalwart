/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::participants::{GuestReference, GuestReferenceKey};
use calcard::{
    common::IanaParse,
    icalendar::{
        ICalendarComponentType, ICalendarDuration, ICalendarEntry, ICalendarParameterName,
        ICalendarParameterValue, ICalendarProperty,
    },
    jscalendar::{JSCalendarProperty, JSCalendarValue},
};
use jmap_tools::{JsonPointer, JsonPointerItem, Key, Value};
use std::borrow::Cow;
use types::{blob::BlobId, id::Id};

type EventPointer = JsonPointer<JSCalendarProperty<Id>>;
type EventPointerItem = JsonPointerItem<JSCalendarProperty<Id>>;
type EventValue<'x> = Value<'x, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>;

const PARTICIPANTS: &str = "participants";
const RECURRENCE_OVERRIDES: &str = "recurrenceOverrides";
const DELEGATION: &str = "delegated";
const INVITED_BY: &str = "invitedBy";
const I_CALENDAR: &str = "iCalendar";
const JSON_ESCAPE: &str = "\\u";
const ADDRESS_SEPARATORS: [&str; 2] = ["@", "%40"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JspropTarget<'x> {
    Participant(Cow<'x, str>),
    AnyParticipant,
    Occurrence,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JspropAudience {
    Everyone,
    Participant {
        id: Cow<'static, str>,
        names_guest: bool,
    },
    Nobody,
}

impl<'x> JspropTarget<'x> {
    pub(crate) fn of_pointer(pointer: &'x str) -> Self {
        let path = pointer.strip_prefix('/').unwrap_or(pointer);
        if let Some(rest) = path
            .strip_prefix(PARTICIPANTS)
            .and_then(|rest| rest.strip_prefix('/'))
        {
            let id = rest.split_once('/').map_or(rest, |(id, _)| id);
            JspropTarget::Participant(id.unescape_segment())
        } else if pointer.is_empty()
            || path.starts_with(PARTICIPANTS)
            || path.starts_with(RECURRENCE_OVERRIDES)
            || path.starts_with(I_CALENDAR)
        {
            JspropTarget::of_items(EventPointer::parse(pointer).as_slice())
        } else {
            JspropTarget::Other
        }
    }

    pub(crate) fn has_participants(&self) -> bool {
        matches!(
            self,
            JspropTarget::Participant(_) | JspropTarget::AnyParticipant
        )
    }

    pub(crate) fn is_wide(&self) -> bool {
        matches!(
            self,
            JspropTarget::AnyParticipant | JspropTarget::Occurrence
        )
    }

    pub(crate) fn of_items(items: &[EventPointerItem]) -> JspropTarget<'static> {
        match items {
            [
                JsonPointerItem::Key(Key::Property(JSCalendarProperty::Pointer(pointer))),
                ..,
            ] => JspropTarget::of_items(pointer.as_slice()),
            [
                JsonPointerItem::Key(Key::Property(JSCalendarProperty::Participants)),
                id,
                ..,
            ] => match id {
                JsonPointerItem::Key(key) => {
                    JspropTarget::Participant(Cow::Owned(key.to_string().into_owned()))
                }
                JsonPointerItem::Number(number) => {
                    JspropTarget::Participant(Cow::Owned(number.to_string()))
                }
                JsonPointerItem::Root | JsonPointerItem::Wildcard | JsonPointerItem::Invalid(_) => {
                    JspropTarget::AnyParticipant
                }
            },
            [JsonPointerItem::Key(Key::Property(JSCalendarProperty::Participants))]
            | [JsonPointerItem::Root, ..] => JspropTarget::AnyParticipant,
            [
                JsonPointerItem::Key(Key::Property(JSCalendarProperty::RecurrenceOverrides)),
                _,
                patch @ ..,
            ] if matches!(patch.first(), Some(JsonPointerItem::Key(Key::Property(_))))
                && JspropTarget::of_items(patch) == JspropTarget::Other =>
            {
                JspropTarget::Occurrence
            }
            [
                JsonPointerItem::Key(Key::Property(JSCalendarProperty::RecurrenceOverrides)),
                ..,
            ] => JspropTarget::AnyParticipant,
            [
                JsonPointerItem::Key(Key::Property(JSCalendarProperty::ICalendar)),
                ..,
            ] => JspropTarget::AnyParticipant,
            _ => JspropTarget::Other,
        }
    }
}

pub(crate) trait JspropEntry {
    fn jsprop_pointer(&self) -> Option<&str>;

    fn jsprop_line(&self) -> Option<(&str, &str)>;

    fn jsprop_target(&self) -> JspropTarget<'_>;

    fn parsed_jsprop(&self) -> Option<(EventPointer, EventValue<'_>)>;

    fn jsprop_audience(&self) -> JspropAudience;

    fn may_name_guests(&self) -> bool;

    fn names_only_visible_guests(
        &self,
        component_type: &ICalendarComponentType,
        is_visible: impl Fn(GuestReference, &str) -> bool + Copy,
    ) -> bool;

    fn jsprop_participant_id(&self) -> Option<Cow<'_, str>>;
}

impl JspropEntry for ICalendarEntry {
    fn jsprop_pointer(&self) -> Option<&str> {
        if self.name == ICalendarProperty::Jsprop {
            self.parameters(&ICalendarParameterName::Jsptr)
                .find_map(|pointer| pointer.as_text())
        } else {
            None
        }
    }

    fn jsprop_line(&self) -> Option<(&str, &str)> {
        self.jsprop_pointer()
            .zip(self.values.first().and_then(|value| value.as_text()))
    }

    fn jsprop_target(&self) -> JspropTarget<'_> {
        self.jsprop_pointer()
            .map_or(JspropTarget::Other, JspropTarget::of_pointer)
    }

    fn parsed_jsprop(&self) -> Option<(EventPointer, EventValue<'_>)> {
        let mut params = self
            .params
            .iter()
            .filter(|param| !matches!(param.value, ICalendarParameterValue::Value(_)));
        let (Some(pointer), None, [value]) = (params.next(), params.next(), &self.values[..])
        else {
            return None;
        };
        let pointer = (pointer.name == ICalendarParameterName::Jsptr)
            .then(|| pointer.value.as_text())
            .flatten()?;
        let value = EventValue::parse_json(value.as_text()?).ok()?;
        Some((EventPointer::parse(pointer), value))
    }

    fn jsprop_audience(&self) -> JspropAudience {
        let Some((pointer, value)) = self.parsed_jsprop() else {
            return JspropAudience::Nobody;
        };
        let items = pointer.as_slice().unnested();
        match (JspropTarget::of_items(items), items) {
            (
                JspropTarget::Participant(id),
                [_, _, JsonPointerItem::Key(Key::Property(member))],
            ) if !id.is_empty() => {
                let names_guest = member.guest_reference().is_some();
                if (names_guest && value.is_guest_list())
                    || (member.is_plain_participant_member() && value.is_plain())
                {
                    JspropAudience::Participant { id, names_guest }
                } else {
                    JspropAudience::Nobody
                }
            }
            (JspropTarget::Other, items) if items.is_plain_event_member(&value) => {
                JspropAudience::Everyone
            }
            _ => JspropAudience::Nobody,
        }
    }

    fn may_name_guests(&self) -> bool {
        self.jsprop_pointer().is_some_and(|pointer| {
            pointer.contains(DELEGATION)
                || pointer.contains(INVITED_BY)
                || self
                    .values
                    .iter()
                    .filter_map(|value| value.as_text())
                    .any(|value| {
                        value.contains(DELEGATION)
                            || value.contains(INVITED_BY)
                            || value.contains(JSON_ESCAPE)
                    })
        })
    }

    fn names_only_visible_guests(
        &self,
        component_type: &ICalendarComponentType,
        is_visible: impl Fn(GuestReference, &str) -> bool + Copy,
    ) -> bool {
        let Some(pointer) = self.jsprop_pointer().map(EventPointer::parse) else {
            return true;
        };
        let items = pointer.as_slice().unnested();
        let member = if *component_type == ICalendarComponentType::Participant {
            Some(items)
        } else {
            items.participant_member()
        };
        let value = || {
            self.values
                .first()
                .and_then(|value| value.as_text())
                .and_then(|value| EventValue::parse_json(value).ok())
        };
        match member {
            Some([]) => value().is_some_and(|participant| {
                participant.as_object().is_none_or(|members| {
                    members.iter().all(|(member, names)| {
                        member.guest_reference().is_none_or(|reference| {
                            names.are_visible_guests(|name| is_visible(reference, name))
                        })
                    })
                })
            }),
            Some([member, name @ ..]) => {
                member.guest_reference().is_none_or(|reference| match name {
                    [] => value().is_some_and(|names| {
                        names.are_visible_guests(|name| is_visible(reference, name))
                    }),
                    [name] => name
                        .to_cow()
                        .is_some_and(|name| is_visible(reference, &name)),
                    _ => false,
                })
            }
            None => true,
        }
    }

    fn jsprop_participant_id(&self) -> Option<Cow<'_, str>> {
        match self.jsprop_target() {
            JspropTarget::Participant(id) => Some(id),
            JspropTarget::AnyParticipant | JspropTarget::Occurrence | JspropTarget::Other => None,
        }
    }
}

trait ParticipantMember {
    fn unnested(&self) -> &[EventPointerItem];

    fn participant_member(&self) -> Option<&[EventPointerItem]>;

    fn is_plain_event_member(&self, value: &EventValue<'_>) -> bool;
}

impl ParticipantMember for [EventPointerItem] {
    fn unnested(&self) -> &[EventPointerItem] {
        match self {
            [JsonPointerItem::Key(Key::Property(JSCalendarProperty::Pointer(pointer)))] => {
                pointer.as_slice()
            }
            items => items,
        }
    }

    fn participant_member(&self) -> Option<&[EventPointerItem]> {
        match self {
            [
                JsonPointerItem::Key(Key::Property(JSCalendarProperty::Participants)),
                _,
                member @ ..,
            ] => Some(member),
            _ => None,
        }
    }

    fn is_plain_event_member(&self, value: &EventValue<'_>) -> bool {
        if !value.is_plain() {
            return false;
        }
        match self {
            [JsonPointerItem::Key(Key::Property(member))] => match member {
                JSCalendarProperty::ShowWithoutTime => matches!(value, Value::Bool(_)),
                JSCalendarProperty::Priority
                | JSCalendarProperty::Sequence
                | JSCalendarProperty::PercentComplete => matches!(value, Value::Number(_)),
                JSCalendarProperty::Duration => value.as_str().is_some_and(|duration| {
                    ICalendarDuration::parse(duration.as_bytes()).is_some()
                }),
                _ => false,
            },
            [
                JsonPointerItem::Key(Key::Property(object)),
                id,
                JsonPointerItem::Key(Key::Property(member)),
            ] => {
                let is_known = match (object, member) {
                    (JSCalendarProperty::Links, JSCalendarProperty::Size) => {
                        matches!(value, Value::Number(_))
                    }
                    (JSCalendarProperty::Links, JSCalendarProperty::Rel)
                    | (JSCalendarProperty::VirtualLocations, JSCalendarProperty::Description) => {
                        matches!(value, Value::Str(_))
                    }
                    _ => false,
                };
                is_known
                    && match id {
                        JsonPointerItem::Key(id) => !id.to_string().holds_address(),
                        JsonPointerItem::Number(_) => true,
                        _ => false,
                    }
            }
            _ => false,
        }
    }
}

trait StoredText {
    fn holds_address(&self) -> bool;
}

impl StoredText for str {
    fn holds_address(&self) -> bool {
        ADDRESS_SEPARATORS
            .iter()
            .any(|separator| self.contains(separator))
    }
}

trait StoredMember {
    fn is_plain_participant_member(&self) -> bool;
}

impl StoredMember for JSCalendarProperty<Id> {
    fn is_plain_participant_member(&self) -> bool {
        matches!(
            self,
            JSCalendarProperty::Name
                | JSCalendarProperty::Description
                | JSCalendarProperty::Kind
                | JSCalendarProperty::Role
                | JSCalendarProperty::Progress
                | JSCalendarProperty::ParticipationStatus
                | JSCalendarProperty::ParticipationComment
                | JSCalendarProperty::ScheduleAgent
                | JSCalendarProperty::ScheduleForceSend
                | JSCalendarProperty::ScheduleSequence
                | JSCalendarProperty::ScheduleStatus
                | JSCalendarProperty::ScheduleUpdated
        )
    }
}

trait StoredValue {
    fn is_plain(&self) -> bool;

    fn is_guest_list(&self) -> bool;
}

impl StoredValue for EventValue<'_> {
    fn is_plain(&self) -> bool {
        match self {
            Value::Null | Value::Bool(_) | Value::Number(_) => true,
            Value::Str(text) => !text.holds_address(),
            _ => false,
        }
    }

    fn is_guest_list(&self) -> bool {
        match self {
            Value::Str(_) => true,
            Value::Array(names) => names.iter().all(|name| matches!(name, Value::Str(_))),
            Value::Object(names) => names
                .values()
                .all(|value| matches!(value, Value::Null | Value::Bool(_))),
            _ => false,
        }
    }
}

trait GuestNames {
    fn are_visible_guests(&self, is_visible: impl Fn(&str) -> bool) -> bool;
}

impl GuestNames for EventValue<'_> {
    fn are_visible_guests(&self, is_visible: impl Fn(&str) -> bool) -> bool {
        match self {
            Value::Str(name) => is_visible(name),
            Value::Array(names) => names
                .iter()
                .all(|name| name.as_str().is_some_and(|name| is_visible(&name))),
            Value::Object(names) => names.keys().all(|name| is_visible(&name.to_string())),
            value => value.is_null(),
        }
    }
}

pub(crate) trait PointerSegment {
    fn unescape_segment(&self) -> Cow<'_, str>;
}

impl PointerSegment for str {
    fn unescape_segment(&self) -> Cow<'_, str> {
        if self.contains('~') {
            Cow::Owned(self.replace("~1", "/").replace("~0", "~"))
        } else {
            Cow::Borrowed(self)
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/calendar/jsprop/tests.rs"]
mod tests;
