/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::instance::EventUpdate;
use crate::{
    blob::embedded::{EventWithIgnoredGuests, ImportFailure},
    calendar_event::{
        error::EventRejection,
        hidden::{HiddenParticipants, OwnAdditions},
        server_set::{BlobProperties, TrackedValues},
    },
};
use calcard::{
    icalendar::ICalendar,
    jscalendar::{JSCalendar, import::ImportOptions},
};
use groupware::calendar::{identity::CalendarAddresses, rights::EventChanges};
use types::{blob::BlobId, id::Id};

pub(super) struct EventView<'y> {
    pub(super) group: JSCalendar<'y, Id, BlobId>,
    scope: ViewScope<'y>,
    base: Option<BaseValues>,
}

enum ViewScope<'y> {
    Personal(EventChanges),
    Any {
        before: JSCalendar<'y, Id, BlobId>,
        hidden: Option<HiddenParticipants<'y>>,
    },
}

pub(super) struct BaseValues {
    pub(super) client: TrackedValues,
    pub(super) before: TrackedValues,
    pub(super) dates: TrackedValues,
    pub(super) blob_properties: BlobProperties,
}

pub(super) struct EditedView<'y> {
    pub(super) group: JSCalendar<'y, Id, BlobId>,
    pub(super) changes: EventChanges,
    pub(super) hidden: Option<OwnAdditions>,
    pub(super) with_ignored_guests: Option<EventWithIgnoredGuests<'y>>,
    pub(super) base: Option<BaseValues>,
}

impl<'y> EventView<'y> {
    pub(super) fn new(
        event: ICalendar,
        update: &EventUpdate<'y>,
        was_origin: bool,
        hidden_from: Option<&CalendarAddresses>,
        is_new_blob: impl Fn(&BlobId) -> bool,
    ) -> trc::Result<Self> {
        let mut group = event
            .into_jscalendar_with::<Id, BlobId, _>(ImportOptions::new().copy_prod_id(true))
            .map_err(ImportFailure::into_event)?;
        let base = update.base_patch().map(|patch| BaseValues {
            client: TrackedValues::from_patch(patch),
            before: TrackedValues::from_event(&group, Some(was_origin)),
            dates: TrackedValues::default(),
            blob_properties: BlobProperties::from_patch(patch, is_new_blob),
        });
        let hidden = hidden_from.map(|identities| HiddenParticipants::hide(&mut group, identities));
        let personal_changes = if hidden.is_none() {
            update.per_user_patch_changes()
        } else {
            None
        };
        let scope = match personal_changes {
            Some(changes) => ViewScope::Personal(changes),
            None => ViewScope::Any {
                before: group.clone(),
                hidden,
            },
        };
        Ok(EventView { group, scope, base })
    }

    pub(super) fn finish(
        self,
        stored_flags: u16,
        flags: u16,
        identities: &CalendarAddresses,
        assert_allowed: impl FnOnce(&EventChanges) -> Result<(), EventRejection>,
    ) -> Result<EditedView<'y>, EventRejection> {
        let EventView { group, scope, base } = self;
        let mut with_ignored_guests = None;
        let (group, changes, hidden) = match scope {
            ViewScope::Personal(changes) => (group, changes, None),
            ViewScope::Any { before, hidden } => {
                let changes =
                    EventChanges::between(&before, &group, stored_flags, flags, identities);
                match hidden {
                    Some(hidden) => {
                        assert_allowed(&changes)?;
                        let merged = hidden
                            .merge(&before, group, identities)
                            .map_err(|_| EventRejection::Unconvertible)?;
                        with_ignored_guests = merged.with_ignored_guests;
                        (merged.group, changes, Some(merged.additions))
                    }
                    None => (group, changes, None),
                }
            }
        };
        let base = base.map(|base| BaseValues {
            dates: TrackedValues::from_dates(&group),
            ..base
        });
        Ok(EditedView {
            group,
            changes,
            hidden,
            with_ignored_guests,
            base,
        })
    }
}
