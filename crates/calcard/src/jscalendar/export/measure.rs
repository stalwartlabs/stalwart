/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::export::OutputBudget,
    icalendar::{ICalendar, ICalendarComponent, ICalendarParameterValue, ICalendarValue, Uri},
};

const ENTRY_SEPARATORS_SIZE: usize = ":\r\n".len();

#[derive(Debug, Clone, Copy)]
pub(super) struct OutputMark {
    used: usize,
    first_component: usize,
}

impl OutputMark {
    pub(super) fn new(ical: &ICalendar, output: &OutputBudget) -> Self {
        Self {
            used: output.used(),
            first_component: ical.components.len(),
        }
    }

    #[inline(never)]
    pub(super) fn measure(&self, ical: &ICalendar) -> usize {
        self.used
            + ical
                .components
                .iter()
                .skip(self.first_component)
                .map(ICalendarComponent::text_size)
                .sum::<usize>()
    }
}

impl ICalendarComponent {
    pub(super) fn text_size(&self) -> usize {
        self.entries
            .iter()
            .map(|entry| {
                entry
                    .values
                    .iter()
                    .map(|value| match value {
                        ICalendarValue::Text(text) => text.len(),
                        ICalendarValue::Binary(data) => data.len(),
                        ICalendarValue::Uri(uri) => uri.text_size(),
                        _ => 0,
                    })
                    .chain(entry.params.iter().map(|param| match &param.value {
                        ICalendarParameterValue::Text(text) => text.len(),
                        ICalendarParameterValue::Uri(uri) => uri.text_size(),
                        _ => 0,
                    }))
                    .sum::<usize>()
                    + entry.name.as_str().len()
                    + ENTRY_SEPARATORS_SIZE
            })
            .sum()
    }
}

impl Uri {
    fn text_size(&self) -> usize {
        match self {
            Uri::Location(text) => text.len(),
            Uri::Data(data) => data.data.len(),
        }
    }
}
