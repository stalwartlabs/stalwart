/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::jsprop::JSPropPointer,
    icalendar::{ICalendarComponentType, ICalendarParameterName, ICalendarParameterValue},
    jscalendar::{
        JSCalendarId, JSCalendarProperty,
        import::{
            EntryState, ImportedValue, State,
            participants::{OWNER_ROLE, ROLES},
        },
    },
};
use jmap_tools::{JsonPointer, JsonPointerItem, Key, Value};

trait RolePointer: Sized {
    fn is_owner_role(&self) -> bool;

    fn roles_of_participant(&self) -> Option<Self>;
}

impl<I: JSCalendarId> RolePointer for JsonPointer<JSCalendarProperty<I>> {
    fn is_owner_role(&self) -> bool {
        matches!(
            self.as_slice(),
            [roles, role]
                if roles.as_string_key() == Some(ROLES)
                    && role.as_string_key() == Some(OWNER_ROLE)
        )
    }

    fn roles_of_participant(&self) -> Option<Self> {
        match self.as_slice() {
            [
                participants
                @ JsonPointerItem::Key(Key::Property(JSCalendarProperty::Participants)),
                id,
                roles @ JsonPointerItem::Key(name),
                _,
            ] if name.as_string_key() == Some(ROLES) => Some(JsonPointer::new(vec![
                participants.clone(),
                id.clone(),
                roles.clone(),
            ])),
            _ => None,
        }
    }
}

impl<I: JSCalendarId, B: JSCalendarId> State<I, B> {
    pub(super) fn import_jsprop(&mut self, entry: &EntryState, value: String) -> Option<String> {
        let Some(pointer) =
            entry
                .entry
                .params
                .iter()
                .find_map(|param| match (&param.name, &param.value) {
                    (ICalendarParameterName::Jsptr, ICalendarParameterValue::Text(pointer)) => {
                        Some(JsonPointer::<JSCalendarProperty<I>>::parse(pointer))
                    }
                    _ => None,
                })
        else {
            return Some(value);
        };
        if self.ignores_jsprop(&pointer) {
            return None;
        }
        if self.accepts_jsprop(&pointer)
            && let Some(patch) = pointer.parse_jsprop_value(&value)
        {
            if self.reads_owner_role && patch.as_bool() == Some(true) && pointer.is_owner_role() {
                self.has_owner_role = true;
                return None;
            }
            if !patch.is_null()
                && let Some(roles) = pointer.roles_of_participant()
            {
                self.patch_objects.push((roles, Value::new_object()));
            }
            self.patch_objects.push((pointer, patch));
            return None;
        }
        Some(value)
    }

    pub(super) fn jsprop(&self, property: &JSCalendarProperty<I>) -> Option<&ImportedValue<I, B>> {
        self.patch_objects
            .iter()
            .find(|(pointer, _)| {
                matches!(pointer.as_slice(),
                    [JsonPointerItem::Key(Key::Property(name))] if name == property)
            })
            .map(|(_, value)| value)
    }

    fn ignores_jsprop(&self, pointer: &JsonPointer<JSCalendarProperty<I>>) -> bool {
        let is_calendar_object = matches!(
            self.component_type,
            ICalendarComponentType::VCalendar
                | ICalendarComponentType::VEvent
                | ICalendarComponentType::VTodo
        );
        JSCalendarProperty::sets_misplaced_excluded(pointer)
            || (is_calendar_object
                && (JSCalendarProperty::is_metadata_pointer(pointer)
                    || matches!(
                        pointer.first(),
                        Some(JsonPointerItem::Key(Key::Property(
                            JSCalendarProperty::Version
                        )))
                    )))
    }

    fn accepts_jsprop(&self, pointer: &JsonPointer<JSCalendarProperty<I>>) -> bool {
        pointer
            .as_slice()
            .iter()
            .all(|item| matches!(item, JsonPointerItem::Key(_) | JsonPointerItem::Number(_)))
            && !(self.is_dateless_task()
                && matches!(
                    pointer.first(),
                    Some(JsonPointerItem::Key(Key::Property(
                        JSCalendarProperty::ShowWithoutTime | JSCalendarProperty::TimeZone
                    )))
                ))
    }
}
