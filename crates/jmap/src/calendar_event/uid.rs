/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    CalendarSyntheticId, EventInstances,
    error::{EventRejection, WriteFailure},
    set::{DestroyChecks, DestroyedOccurrences},
};
use calcard::icalendar::ICalendar;
use common::{
    DavName, GroupwareResources, Server,
    storage::{dav::CachedUid, index::UniqueClaim},
};
use groupware::calendar::{CalendarEventContent, CalendarEventData, index::ICalendarObjectUid};
use std::borrow::Cow;
use store::{
    ValueKey,
    ahash::AHashMap,
    write::{
        Archive, ArchiveBytes, AssignedIds, BatchBuilder, PendingId, Slot,
        serialize::rkyv_deserialize,
    },
};
use trc::AddContext;
use types::{collection::Collection, field::CalendarEventField, id::Id};

enum UidEntry {
    Stored {
        document_id: u32,
        calendar_ids: Vec<u32>,
        updated_recurrence_ids: Option<Vec<i64>>,
    },
    Created {
        slot: Slot,
        calendar_ids: Vec<u32>,
        recurrence_ids: Vec<i64>,
    },
}

pub(super) enum UidConflict {
    Duplicate { uid: String, holder: PendingId },
    SharedCalendar { uid: String, calendar_id: u32 },
}

pub(super) struct DuplicateCreate {
    uid: String,
    holder: Slot,
}

#[derive(Clone, Copy)]
pub(super) struct DestroyedIds<'a> {
    pub events: &'a [Id],
    pub occurrences: &'a [Id],
    pub checks: &'a DestroyChecks,
}

pub struct UidRelease {
    calendar_id: u32,
    document_id: u32,
}

impl DestroyedIds<'_> {
    fn has_event(&self, document_id: u32) -> bool {
        !self.checks.is_refused(document_id)
            && self
                .events
                .iter()
                .any(|id| !id.is_synthetic() && id.document_id() == document_id)
    }

    fn has_occurrences(&self, document_id: u32) -> bool {
        !self.checks.is_refused(document_id)
            && self
                .occurrences
                .iter()
                .any(|id| id.document_id() == document_id)
    }

    fn is_unchecked(&self, document_id: u32) -> bool {
        !self.checks.contains(document_id)
            && (self.has_event(document_id) || self.has_occurrences(document_id))
    }
}

impl UidRelease {
    pub fn write(&self, batch: &mut BatchBuilder, account_id: u32, uid: &str) {
        UniqueClaim::new(
            CalendarEventField::UidClaim.into(),
            uid.as_bytes(),
            [self.calendar_id],
        )
        .release_by(
            batch
                .with_account_id(account_id)
                .with_collection(Collection::CalendarEvent),
            self.document_id,
        );
    }
}

impl From<UidConflict> for WriteFailure {
    fn from(conflict: UidConflict) -> Self {
        match conflict {
            UidConflict::Duplicate {
                uid,
                holder: PendingId::Slot(holder),
            } => WriteFailure::Duplicate(DuplicateCreate { uid, holder }),
            UidConflict::Duplicate {
                uid,
                holder: PendingId::Assigned(holder),
            } => EventRejection::DuplicateUid(uid, holder).into(),
            UidConflict::SharedCalendar { uid, calendar_id } => {
                EventRejection::SharedUidCalendar { uid, calendar_id }.into()
            }
        }
    }
}

impl DuplicateCreate {
    pub fn into_rejection(self, assigned_ids: &AssignedIds) -> EventRejection {
        EventRejection::DuplicateUid(self.uid, assigned_ids.slot(self.holder))
    }
}

#[derive(Default)]
pub struct UidIndex<'x>(AHashMap<Cow<'x, str>, Vec<UidEntry>>);

impl<'x> UidIndex<'x> {
    pub fn new<'y>(
        resources: &'x GroupwareResources,
        cached_uids: impl IntoIterator<Item = Cow<'y, str>>,
    ) -> Self {
        let mut index = UidIndex::default();
        index.extend(resources, cached_uids);
        index
    }

    pub fn extend<'y>(
        &mut self,
        resources: &'x GroupwareResources,
        cached_uids: impl IntoIterator<Item = Cow<'y, str>>,
    ) {
        for uid in cached_uids {
            if self.0.contains_key(uid.as_ref()) {
                continue;
            }
            let mut key = None;
            let entries = resources
                .resources
                .find_by_uid(Cow::Borrowed(uid.as_ref()))
                .map(|resource| {
                    key = resource.uid();
                    UidEntry::Stored {
                        document_id: resource.document_id(),
                        calendar_ids: resource
                            .child_names()
                            .iter()
                            .map(|name| name.parent_id)
                            .collect(),
                        updated_recurrence_ids: None,
                    }
                })
                .collect::<Vec<_>>();
            if let Some(key) = key {
                self.0.insert(Cow::Borrowed(key), entries);
            }
        }
    }

    fn documents(&self, uid: &str) -> &[UidEntry] {
        self.0
            .get(uid.cached_uid().as_ref())
            .map_or(&[], Vec::as_slice)
    }

    pub(super) fn stored_ids(&self, uid: &str) -> impl Iterator<Item = u32> {
        self.documents(uid).iter().filter_map(|entry| match entry {
            UidEntry::Stored { document_id, .. } => Some(*document_id),
            UidEntry::Created { .. } => None,
        })
    }

    pub(super) fn unchecked_destroys(&self, uid: &str, destroyed: DestroyedIds<'_>) -> Vec<u32> {
        self.stored_ids(uid)
            .filter(|document_id| destroyed.is_unchecked(*document_id))
            .collect()
    }

    pub fn record(&mut self, slot: Slot, ical: &ICalendar, calendar_ids: &[u32]) {
        let Some(uid) = ical.object_uid().map(CachedUid::cached_uid) else {
            return;
        };
        let entry = UidEntry::Created {
            slot,
            calendar_ids: calendar_ids.to_vec(),
            recurrence_ids: ical.instance_recurrence_ids(),
        };
        match self.0.get_mut(uid.as_ref()) {
            Some(entries) => entries.push(entry),
            None => {
                self.0.insert(Cow::Owned(uid.into_owned()), vec![entry]);
            }
        }
    }

    pub(super) fn record_update(&mut self, document_id: u32, uid: &str, recurrence_ids: Vec<i64>) {
        let updated = self
            .0
            .get_mut(uid.cached_uid().as_ref())
            .into_iter()
            .flatten()
            .find_map(|entry| match entry {
                UidEntry::Stored {
                    document_id: stored_id,
                    updated_recurrence_ids,
                    ..
                } if *stored_id == document_id => Some(updated_recurrence_ids),
                _ => None,
            });
        if let Some(updated) = updated {
            *updated = Some(recurrence_ids);
        }
    }

    pub(super) async fn assert_is_unique(
        &self,
        server: &Server,
        account_id: u32,
        ical: &ICalendar,
        names: &[DavName],
        document_id: Option<u32>,
        destroyed: DestroyedIds<'_>,
    ) -> trc::Result<Result<Vec<UidRelease>, UidConflict>> {
        let Some(uid) = ical.object_uid() else {
            return Ok(Ok(Vec::new()));
        };
        let mut releases = Vec::new();
        let instances = ical.instance_recurrence_ids();
        let is_distinct_instance = |recurrence_ids: &[i64]| {
            !instances.is_empty()
                && !recurrence_ids.is_empty()
                && !recurrence_ids
                    .iter()
                    .any(|recurrence_id| instances.contains(recurrence_id))
        };

        for entry in self.documents(uid) {
            let (holder, calendar_ids, is_distinct) = match entry {
                UidEntry::Created {
                    slot,
                    calendar_ids,
                    recurrence_ids,
                } => (
                    PendingId::Slot(*slot),
                    calendar_ids,
                    is_distinct_instance(recurrence_ids),
                ),
                UidEntry::Stored {
                    document_id: stored_id,
                    calendar_ids,
                    updated_recurrence_ids,
                } => {
                    if document_id == Some(*stored_id) {
                        continue;
                    }
                    let mut release = || {
                        releases.extend(
                            names
                                .iter()
                                .map(DavName::parent_id)
                                .filter(|calendar_id| calendar_ids.contains(calendar_id))
                                .map(|calendar_id| UidRelease {
                                    calendar_id,
                                    document_id: *stored_id,
                                }),
                        );
                    };
                    if destroyed.has_event(*stored_id) || destroyed.checks.is_missing(*stored_id) {
                        release();
                        continue;
                    }
                    let is_same_event = if instances.is_empty() {
                        !destroyed.has_occurrences(*stored_id)
                    } else {
                        destroyed.checks.is_refused_unread(*stored_id)
                    };
                    let is_distinct = if let Some(recurrence_ids) = updated_recurrence_ids {
                        is_distinct_instance(recurrence_ids)
                    } else if is_same_event {
                        false
                    } else {
                        let read_content;
                        let stored_content = match destroyed.checks.content(*stored_id) {
                            Some(content) => Some(content),
                            None => {
                                read_content = server
                                    .store()
                                    .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                                        account_id,
                                        Collection::CalendarEvent,
                                        *stored_id,
                                        CalendarEventField::Content,
                                    ))
                                    .await?;
                                read_content.as_ref()
                            }
                        };
                        let stored_content = stored_content
                            .map(|content| content.unarchive::<CalendarEventContent>())
                            .transpose()
                            .caused_by(trc::location!())?
                            .map(|content| content.unfiltered());
                        if destroyed.has_occurrences(*stored_id)
                            && let Some(data) = stored_content
                            && rkyv_deserialize::<_, CalendarEventData>(data)
                                .caused_by(trc::location!())?
                                .is_destroyed_by(*stored_id, destroyed.occurrences)
                        {
                            release();
                            continue;
                        }
                        is_distinct_instance(
                            &stored_content
                                .map(|data| data.event.instance_recurrence_ids())
                                .unwrap_or_default(),
                        )
                    };
                    (PendingId::Assigned(*stored_id), calendar_ids, is_distinct)
                }
            };

            if !is_distinct {
                return Ok(Err(UidConflict::Duplicate {
                    uid: uid.to_string(),
                    holder,
                }));
            }

            if let Some(calendar_id) = names
                .iter()
                .map(DavName::parent_id)
                .find(|calendar_id| calendar_ids.contains(calendar_id))
            {
                return Ok(Err(UidConflict::SharedCalendar {
                    uid: uid.to_string(),
                    calendar_id,
                }));
            }
        }

        Ok(Ok(releases))
    }
}
