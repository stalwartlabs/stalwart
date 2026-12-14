/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Scheduler,
    objects::Saved,
    registry::{HookError, within_quota},
};
use registry::{
    schema::{
        enums::{BookingSection, BookingStatus, StorageQuota},
        prelude::{Object, ObjectType, Property},
        structs::{Booking, BookingPage},
    },
    types::{
        EnumImpl, datetime::UTCDateTime, id::ObjectId, index::composite_u64, list::List, map::Map,
    },
};
use store::{
    rand::{RngExt, rng},
    registry::{
        RegistryQuery,
        write::{RegistryWrite, RegistryWriteResult},
    },
    write::now,
};
use trc::AddContext;
use types::id::Id;
use utils::map::vec_map::VecMap;

const SLUG_ATTEMPTS: usize = 10;
const ACTIVE: (BookingStatus, BookingStatus) = (
    BookingStatus::AwaitingVerification,
    BookingStatus::RescheduleRequested,
);
const _: () = assert!(
    ACTIVE.0 as u16 == 0
        && ACTIVE.1 as u16 + 1 == BookingStatus::Declined as u16
        && BookingStatus::Cancelled as u16 > ACTIVE.1 as u16
        && BookingStatus::Expired as u16 > ACTIVE.1 as u16
);

impl Scheduler<'_> {
    pub(crate) async fn sync_template(&self, template_id: Id, template: Option<&BookingPage>) {
        if let Err(err) = self.sync_template_inner(template_id, template).await {
            trc::error!(
                err.id(template_id.id())
                    .details("Failed to sync managed template copies")
                    .caused_by(trc::location!())
            );
        }
    }

    async fn sync_template_inner(
        &self,
        template_id: Id,
        template: Option<&BookingPage>,
    ) -> trc::Result<()> {
        let template = template.filter(|template| template.is_template);
        let mut assigned = template.map_or_else(Vec::new, |template| {
            template
                .assigned_account_ids
                .iter()
                .copied()
                .filter(|account_id| *account_id != template.account_id)
                .collect::<Vec<_>>()
        });
        assigned.sort_unstable();
        assigned.dedup();
        let mut covered = Vec::with_capacity(assigned.len());
        for copy_id in self.template_copies(template_id).await? {
            let Some(copy) = self.load::<BookingPage>(copy_id).await? else {
                continue;
            };
            let account_id = copy.object.account_id;
            match template {
                Some(template)
                    if assigned.binary_search(&account_id).is_ok()
                        && covered.binary_search(&account_id).is_err() =>
                {
                    if let Err(position) = covered.binary_search(&account_id) {
                        covered.insert(position, account_id);
                    }
                    let mut updated = copy.object.clone();
                    updated.locked_sections = template.locked_sections.clone();
                    for section in template.locked_sections.iter() {
                        copy_section(*section, template, &mut updated);
                    }
                    if updated != copy.object
                        && let Saved::Conflict = self.save(copy, updated).await?.saved
                    {
                        trc::event!(
                            Scheduling(trc::SchedulingEvent::RequestRefused),
                            Id = copy_id.id(),
                            Details = "Managed copy changed while syncing its template",
                        );
                    }
                }
                _ if self.has_active_bookings(copy_id).await? => {
                    let mut detached = copy.object.clone();
                    detached.template_id = None;
                    detached.locked_sections = Map::default();
                    detached.enable = false;
                    if let Saved::Conflict = self.save(copy, detached).await?.saved {
                        trc::event!(
                            Scheduling(trc::SchedulingEvent::RequestRefused),
                            Id = copy_id.id(),
                            Details = "Managed copy changed while detaching it from its template",
                        );
                    }
                }
                _ => {
                    let object_id = ObjectId::new(ObjectType::BookingPage, copy_id);
                    let object = Object::with_revision(copy.object.into(), copy.revision);
                    self.registry()
                        .write(RegistryWrite::delete_object(object_id, &object))
                        .await
                        .caused_by(trc::location!())?;
                }
            }
        }

        let Some(template) = template else {
            return Ok(());
        };
        for account_id in assigned {
            if covered.binary_search(&account_id).is_err()
                && let Err(err) = self.create_copy(template_id, template, account_id).await
            {
                trc::error!(
                    err.id(template_id.id())
                        .account_id(account_id.document_id())
                        .details("Failed to create managed template copy")
                        .caused_by(trc::location!())
                );
            }
        }
        Ok(())
    }

    async fn template_copies(&self, template_id: Id) -> trc::Result<Vec<Id>> {
        self.registry()
            .query::<Vec<Id>>(
                RegistryQuery::new(ObjectType::BookingPage)
                    .equal(Property::TemplateId, template_id.id()),
            )
            .await
            .caused_by(trc::location!())
    }

    async fn has_copy(&self, template_id: Id, account_id: Id) -> trc::Result<bool> {
        for copy_id in self.template_copies(template_id).await? {
            if self
                .load::<BookingPage>(copy_id)
                .await?
                .is_some_and(|copy| copy.object.account_id == account_id)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) async fn has_upcoming_bookings(&self, page_id: Id) -> trc::Result<bool> {
        let (first, last) = ACTIVE;
        let mut ids = Vec::new();
        self.registry()
            .index_entries(
                ObjectType::Booking,
                Property::BookingStatusByPage,
                &composite_u64(page_id.id(), u64::from(first.to_id())),
                &composite_u64(page_id.id(), u64::from(last.to_id())),
                |_, id| ids.push(id),
            )
            .await
            .caused_by(trc::location!())?;
        let now = now() as i64;
        for id in ids {
            if self
                .load::<Booking>(id)
                .await?
                .is_some_and(|booking| booking.object.end.timestamp() > now)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn has_active_bookings(&self, page_id: Id) -> trc::Result<bool> {
        let (first, last) = ACTIVE;
        let mut active = false;
        self.registry()
            .index_entries(
                ObjectType::Booking,
                Property::BookingStatusByPage,
                &composite_u64(page_id.id(), u64::from(first.to_id())),
                &composite_u64(page_id.id(), u64::from(last.to_id())),
                |_, _| active = true,
            )
            .await
            .caused_by(trc::location!())?;
        Ok(active)
    }

    async fn create_copy(
        &self,
        template_id: Id,
        template: &BookingPage,
        account_id: Id,
    ) -> trc::Result<()> {
        let mut copy = BookingPage {
            account_id,
            name: template.name.clone(),
            slug: template.slug.clone(),
            description: template.description.clone(),
            category: template.category.clone(),
            sort_order: template.sort_order,
            enable: false,
            visibility: template.visibility,
            audience: template.audience,
            kind: template.kind.clone(),
            hosts: List::default(),
            host_ids: Map::default(),
            resource_ids: template.resource_ids.clone(),
            durations: template.durations.clone(),
            availability: template.availability.clone(),
            locations: template.locations.clone(),
            form: template.form.clone(),
            confirmation: template.confirmation.clone(),
            changes: template.changes.clone(),
            reminders: template.reminders.clone(),
            private_links: VecMap::new(),
            retention: template.retention,
            locked_sections: template.locked_sections.clone(),
            template_id: Some(template_id),
            created_at: UTCDateTime::now(),
            ..Default::default()
        };
        copy.availability.target_calendar_id = None;
        if !within_quota(
            self,
            account_id.document_id(),
            ObjectType::BookingPage,
            StorageQuota::MaxBookingPages,
        )
        .await?
        {
            trc::event!(
                Scheduling(trc::SchedulingEvent::RequestRefused),
                Id = template_id.id(),
                AccountId = account_id.document_id(),
                Details = "Managed copy skipped: booking page quota reached",
            );
            return Ok(());
        }
        for attempt in 0..SLUG_ATTEMPTS {
            if attempt > 0 {
                copy.slug = if attempt + 1 < SLUG_ATTEMPTS {
                    format!("{}-{}", template.slug, attempt + 1)
                } else {
                    format!("{}-{:08x}", template.slug, rng().random::<u32>())
                };
            }
            let object = Object::new(copy.clone().into());
            match self
                .registry()
                .write(RegistryWrite::insert(&object))
                .await
                .caused_by(trc::location!())?
            {
                RegistryWriteResult::Success(_) => return Ok(()),
                RegistryWriteResult::PrimaryKeyConflict {
                    property: Property::BookingPageSlug,
                    ..
                } => {
                    if self.has_copy(template_id, account_id).await? {
                        return Ok(());
                    }
                }
                failure => {
                    return Err(trc::EventType::Registry(trc::RegistryEvent::WriteError)
                        .into_err()
                        .account_id(account_id.document_id())
                        .reason(failure)
                        .caused_by(trc::location!()));
                }
            }
        }
        Err(trc::EventType::Registry(trc::RegistryEvent::WriteError)
            .into_err()
            .account_id(account_id.document_id())
            .details("No free slug for the managed copy")
            .caused_by(trc::location!()))
    }
}

pub(crate) fn check_locked(page: &BookingPage, old: &BookingPage) -> Result<(), HookError> {
    if old.template_id.is_none() {
        return Ok(());
    }
    if page.is_template {
        return Err(HookError::InvalidProperty(
            Property::IsTemplate,
            "A managed copy cannot be a template",
        ));
    }
    if page.locked_sections != old.locked_sections {
        return Err(HookError::InvalidProperty(
            Property::LockedSections,
            "Locked sections are set by the template",
        ));
    }
    for section in old.locked_sections.iter() {
        if let Some(property) = section_change(*section, page, old) {
            return Err(HookError::InvalidProperty(
                property,
                "This section is locked by the template",
            ));
        }
    }
    Ok(())
}

pub(crate) fn needs_sync(old: &BookingPage, new: &BookingPage) -> bool {
    old.is_template != new.is_template
        || old.assigned_account_ids != new.assigned_account_ids
        || old.locked_sections != new.locked_sections
        || new
            .locked_sections
            .iter()
            .any(|section| section_change(*section, new, old).is_some())
}

fn section_change(section: BookingSection, a: &BookingPage, b: &BookingPage) -> Option<Property> {
    match section {
        BookingSection::Details => {
            if a.name != b.name {
                Some(Property::Name)
            } else if a.description != b.description {
                Some(Property::Description)
            } else {
                None
            }
        }
        BookingSection::Durations => (a.durations != b.durations).then_some(Property::Durations),
        BookingSection::Availability => {
            let mut availability = a.availability.clone();
            availability.target_calendar_id = b.availability.target_calendar_id;
            (availability != b.availability).then_some(Property::Availability)
        }
        BookingSection::Locations => (a.locations != b.locations).then_some(Property::Locations),
        BookingSection::Form => (a.form != b.form).then_some(Property::Form),
        BookingSection::Confirmation => {
            (a.confirmation != b.confirmation).then_some(Property::Confirmation)
        }
        BookingSection::Changes => (a.changes != b.changes).then_some(Property::Changes),
        BookingSection::Reminders => (a.reminders != b.reminders).then_some(Property::Reminders),
        BookingSection::Retention => (a.retention != b.retention).then_some(Property::Retention),
    }
}

fn copy_section(section: BookingSection, from: &BookingPage, to: &mut BookingPage) {
    match section {
        BookingSection::Details => {
            to.name.clone_from(&from.name);
            to.description.clone_from(&from.description);
        }
        BookingSection::Durations => to.durations.clone_from(&from.durations),
        BookingSection::Availability => {
            let target_calendar_id = to.availability.target_calendar_id;
            to.availability.clone_from(&from.availability);
            to.availability.target_calendar_id = target_calendar_id;
        }
        BookingSection::Locations => to.locations.clone_from(&from.locations),
        BookingSection::Form => to.form.clone_from(&from.form),
        BookingSection::Confirmation => to.confirmation.clone_from(&from.confirmation),
        BookingSection::Changes => to.changes.clone_from(&from.changes),
        BookingSection::Reminders => to.reminders.clone_from(&from.reminders),
        BookingSection::Retention => to.retention = from.retention,
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/scheduling/src/booking/template/tests.rs"]
mod tests;
