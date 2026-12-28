/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::common::timezone::ZonedDateTime;
use crate::{
    common::{
        blob::{BlobOptions, BlobResolver, BlobResolverFn, NoBlobIds, ResolvedBlobs},
        export::{EmbeddedBudget, ExportError, OutputBudget, RejectedPatch},
        jsprop::{MAX_ID_LENGTH, converted::ConvertedLookup},
        timezone::Tz,
    },
    datecalc::MAX_UNPRODUCTIVE_WORK,
    icalendar::{ICalendar, ICalendarComponentType},
    jscalendar::{ComponentUid, JSCalendarId, JSCalendarProperty, JSCalendarValue},
};
use jmap_tools::{Key, Map, Value};
use std::hash::Hash;

mod alerts;
pub mod convert;
mod dates;
mod jcal;
mod jsprop;
mod links;
mod locations;
mod measure;
mod overrides;
pub mod params;
mod participants;
pub mod props;
mod recurrence;
mod relations;
mod root;
mod values;

impl OutputBudget {
    fn component_uid(&mut self, parent_uid: &str, id: &str) -> Option<String> {
        (parent_uid.len() <= MAX_ID_LENGTH || self.take(parent_uid.len()))
            .then(|| parent_uid.component_uid(id))
    }
}

struct State<'x, I: JSCalendarId, B: JSCalendarId> {
    entries: Map<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
    default_component_type: ICalendarComponentType,
    uid: Option<&'x str>,
    tz: Option<Tz>,
    tz_end: Option<Tz>,
    tz_rid: Option<Tz>,
    start: Option<ZonedDateTime>,
    recurrence_id: Option<ZonedDateTime>,
    is_date: bool,
}

#[allow(clippy::type_complexity)]
struct ConvertedComponent<'x, I: JSCalendarId, B: JSCalendarId> {
    pub(super) name: ICalendarComponentType,
    pub(super) converted_props: Vec<(
        Vec<Key<'x, JSCalendarProperty<I>>>,
        Value<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
    )>,
    pub(super) converted_props_count: usize,
    pub(super) converted_lookup: ConvertedLookup,
    pub(super) properties: Vec<Value<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>>>,
    pub(super) components: Vec<Value<'x, JSCalendarProperty<I>, JSCalendarValue<I, B>>>,
}

#[derive(Debug, Clone, Copy)]
pub struct ExportOptions<R = NoBlobIds> {
    max_expansions: usize,
    blobs: BlobOptions<R>,
    max_output_size: Option<usize>,
}

pub(super) struct ExportContext<'a, B> {
    max_expansions: usize,
    unproductive_budget: usize,
    blobs: Option<ResolvedBlobs<'a, B>>,
    budget: EmbeddedBudget,
    output: OutputBudget,
    error: Option<ExportError>,
    rejected_patches: Vec<RejectedPatch>,
}

const DEFAULT_MAX_EXPANSIONS: usize = 3000;
const ENTRY_CAPACITY_EXTRA: usize = 1;

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            max_expansions: DEFAULT_MAX_EXPANSIONS,
            blobs: BlobOptions::default(),
            max_output_size: None,
        }
    }
}

impl ExportOptions {
    pub fn new() -> Self {
        Self::default()
    }
}

impl<R> ExportOptions<R> {
    pub fn max_expansions(mut self, max_expansions: usize) -> Self {
        self.max_expansions = max_expansions;
        self
    }

    pub fn with_blob_resolver<B, F>(self, blob_resolver: F) -> ExportOptions<BlobResolverFn<F>>
    where
        F: FnMut(&B) -> Option<Vec<u8>>,
    {
        self.with_resolver(BlobResolverFn(blob_resolver))
    }

    pub fn with_resolver<T>(self, blob_resolver: T) -> ExportOptions<T> {
        ExportOptions {
            max_expansions: self.max_expansions,
            blobs: self.blobs.with_handler(blob_resolver),
            max_output_size: self.max_output_size,
        }
    }

    pub fn max_embedded_size(mut self, max_embedded_size: usize) -> Self {
        self.blobs = self.blobs.with_max_embedded_size(max_embedded_size);
        self
    }

    pub fn max_output_size(mut self, max_output_size: usize) -> Self {
        self.max_output_size = Some(max_output_size);
        self
    }

    pub(super) fn context<B: Clone + Eq + Hash>(&mut self) -> ExportContext<'_, B>
    where
        R: BlobResolver<B>,
    {
        ExportContext {
            max_expansions: self.max_expansions,
            unproductive_budget: MAX_UNPRODUCTIVE_WORK,
            budget: self.blobs.budget(),
            output: OutputBudget::new(self.max_output_size),
            blobs: self.blobs.resolved_blobs(),
            error: None,
            rejected_patches: Vec::new(),
        }
    }
}

impl<I: JSCalendarId, B: JSCalendarId> State<'_, I, B> {
    fn entry_capacity(&self) -> usize {
        self.entries
            .iter()
            .map(|(key, value)| match (key, value) {
                (
                    Key::Property(
                        JSCalendarProperty::Participants
                        | JSCalendarProperty::Links
                        | JSCalendarProperty::Locations
                        | JSCalendarProperty::VirtualLocations
                        | JSCalendarProperty::Categories
                        | JSCalendarProperty::RelatedTo
                        | JSCalendarProperty::RecurrenceOverrides,
                    ),
                    Value::Object(members),
                ) => members.len(),
                (Key::Property(JSCalendarProperty::ICalendar), Value::Object(ical)) => ical
                    .iter()
                    .filter_map(|(key, value)| match (key, value) {
                        (Key::Property(JSCalendarProperty::Properties), Value::Array(items)) => {
                            Some(items.len())
                        }
                        _ => None,
                    })
                    .sum(),
                (Key::Property(JSCalendarProperty::Updated), _) => 2,
                (
                    Key::Property(
                        JSCalendarProperty::Type
                        | JSCalendarProperty::Alerts
                        | JSCalendarProperty::Entries
                        | JSCalendarProperty::TimeZone
                        | JSCalendarProperty::EndTimeZone
                        | JSCalendarProperty::RecurrenceIdTimeZone
                        | JSCalendarProperty::Locale
                        | JSCalendarProperty::MainLocationId
                        | JSCalendarProperty::DescriptionContentType
                        | JSCalendarProperty::SentBy
                        | JSCalendarProperty::Version
                        | JSCalendarProperty::Excluded
                        | JSCalendarProperty::Method
                        | JSCalendarProperty::Metadata
                        | JSCalendarProperty::PrivateMetadata,
                    ),
                    _,
                ) => 0,
                _ => 1,
            })
            .sum::<usize>()
            + ENTRY_CAPACITY_EXTRA
    }
}

impl<B> ExportContext<'_, B> {
    fn fail(&mut self, error: ExportError) {
        if self.error.is_none() {
            self.error = Some(error);
        }
    }

    fn has_failed(&self) -> bool {
        self.error.is_some() || self.output.is_exceeded()
    }

    fn reject_patch(&mut self, recurrence_id: String, pointer: String) {
        self.rejected_patches.push(RejectedPatch {
            recurrence_id,
            pointer,
        });
    }

    fn embed(&mut self, data: &[u8]) -> bool {
        match self.budget.take(data) {
            Err(error) => {
                self.blobs = None;
                self.fail(error);
                false
            }
            Ok(()) => true,
        }
    }

    fn into_result(self, ical: ICalendar) -> Result<(ICalendar, Vec<RejectedPatch>), ExportError> {
        self.output.check()?;
        match self.error {
            Some(error) => Err(error),
            None if ical.has_calendar_components() => Ok((ical, self.rejected_patches)),
            None => Err(ExportError::NoComponents),
        }
    }
}
