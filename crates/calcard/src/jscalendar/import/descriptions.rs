/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    icalendar::{
        ICalendarComponentType, ICalendarEntry, ICalendarParameterName, ICalendarProperty,
        ICalendarValue,
    },
    jscalendar::{
        JSCalendarId, JSCalendarProperty,
        import::{EntryState, State, params::ExtractParams},
    },
};

const TEXT_MEDIA_PREFIX: &str = "text/";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::jscalendar) enum DescriptionSource {
    Styled,
    Plain,
    DerivedStyled,
    DerivedPlain,
}

impl ICalendarComponentType {
    pub(in crate::jscalendar) fn converts_styled_description(&self) -> bool {
        matches!(
            self,
            ICalendarComponentType::VEvent
                | ICalendarComponentType::VTodo
                | ICalendarComponentType::Participant
                | ICalendarComponentType::VCalendar
        )
    }
}

impl ICalendarEntry {
    pub(in crate::jscalendar) fn description_source(
        &self,
        component_type: &ICalendarComponentType,
    ) -> Option<DescriptionSource> {
        let (stated, derived) = match self.name {
            ICalendarProperty::Description
                if component_type.converts_styled_description()
                    || *component_type == ICalendarComponentType::VLocation =>
            {
                (DescriptionSource::Plain, DescriptionSource::DerivedPlain)
            }
            ICalendarProperty::StyledDescription
                if component_type.converts_styled_description() && self.is_text_media() =>
            {
                (DescriptionSource::Styled, DescriptionSource::DerivedStyled)
            }
            _ => return None,
        };
        matches!(self.values.first(), Some(ICalendarValue::Text(_)))
            .then(|| if self.is_derived() { derived } else { stated })
    }

    fn is_text_media(&self) -> bool {
        self.parameter(&ICalendarParameterName::Fmttype)
            .is_none_or(|media_type| {
                media_type
                    .as_text()
                    .and_then(|media_type| media_type.get(..TEXT_MEDIA_PREFIX.len()))
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(TEXT_MEDIA_PREFIX))
            })
    }
}

impl DescriptionSource {
    pub(super) fn preferred(
        entries: &[ICalendarEntry],
        component_type: &ICalendarComponentType,
    ) -> Option<Self> {
        entries
            .iter()
            .filter_map(|entry| entry.description_source(component_type))
            .min()
    }

    pub(super) fn is_kept_next_to(&self, preferred: Option<Self>) -> bool {
        preferred == Some(DescriptionSource::Styled) && !self.is_derived()
    }

    pub(in crate::jscalendar) fn is_derived(&self) -> bool {
        matches!(
            self,
            DescriptionSource::DerivedStyled | DescriptionSource::DerivedPlain
        )
    }
}

impl<I: JSCalendarId, B: JSCalendarId> State<I, B> {
    pub(super) fn import_description(&mut self, entry: &mut EntryState, text: String) {
        if entry.entry.name == ICalendarProperty::StyledDescription {
            self.entries
                .extract_params(&mut entry.entry, &[ICalendarParameterName::Fmttype]);
            if !self
                .entries
                .contains(JSCalendarProperty::DescriptionContentType)
            {
                entry.set_map_name();
            }
        }
        self.convert_text(entry, JSCalendarProperty::Description, text);
        if self.component_type == ICalendarComponentType::Participant {
            self.map_component = true;
        }
    }
}
