/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::instance::{
    EventInstanceBuilder, InstanceBinaries, InstanceDates, StableInstanceDuration,
};
use crate::{
    blob::embedded::{EmbeddedBlobIds, ImportFailure},
    calendar_event::EventValue,
};
use calcard::{
    icalendar::{ICalendar, ICalendarComponent},
    jscalendar::{JSCalendar, import::ImportOptions},
};
use groupware::calendar::{CalendarEventData, expand::CalendarEventExpansion};
use types::{blob::BlobId, collection::Collection, id::Id};

pub(super) struct InstanceConverter {
    account_id: u32,
    document_id: u32,
    binaries: InstanceBinaries,
    include_ical_components: bool,
    templates: Vec<(u32, EventValue<'static>)>,
}

impl InstanceConverter {
    pub(super) fn new(
        account_id: u32,
        document_id: u32,
        needs_binaries: bool,
        include_ical_components: bool,
    ) -> Self {
        InstanceConverter {
            account_id,
            document_id,
            binaries: if needs_binaries {
                InstanceBinaries::Keep
            } else {
                InstanceBinaries::Skip
            },
            include_ical_components,
            templates: Vec::new(),
        }
    }

    pub(super) fn convert_base(&self, mut event: ICalendar) -> trc::Result<EventValue<'static>> {
        if self.binaries == InstanceBinaries::Skip {
            event.remove_binary_entries();
        }
        self.convert(event)
    }

    pub(super) fn convert_instance(
        &mut self,
        data: &CalendarEventData,
        expansion: &CalendarEventExpansion,
        user_data: Option<&ICalendarComponent>,
    ) -> trc::Result<Option<EventValue<'static>>> {
        let component_id = expansion.comp_id;
        let is_shared_component =
            user_data.is_none() && data.has_stable_instance_duration(component_id);
        if is_shared_component
            && let Some((_, template)) = self.templates.iter().find(|(id, _)| *id == component_id)
        {
            let mut jscal = template.clone();
            jscal.set_instance_dates(expansion);
            return Ok(Some(jscal));
        }
        let Some(ical) = data.instance(expansion, user_data, self.binaries) else {
            return Ok(None);
        };
        let jscal = self.convert(ical)?;
        if is_shared_component {
            self.templates.push((component_id, jscal.clone()));
        }
        Ok(Some(jscal))
    }

    fn convert(&self, ical: ICalendar) -> trc::Result<EventValue<'static>> {
        let options = ImportOptions::new()
            .include_ical_components(self.include_ical_components)
            .return_first(true);
        match self.binaries {
            InstanceBinaries::Keep => ical.into_jscalendar_with::<Id, BlobId, _>(
                options.with_blob_id_generator(EmbeddedBlobIds::new(
                    self.account_id,
                    Collection::CalendarEvent,
                    self.document_id,
                )),
            ),
            InstanceBinaries::Skip => ical.into_jscalendar_with::<Id, BlobId, _>(options),
        }
        .map(JSCalendar::into_inner)
        .map_err(ImportFailure::into_event)
    }
}
