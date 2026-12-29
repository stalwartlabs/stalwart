/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use ahash::{AHashSet, RandomState};
use jmap_tools::{JsonPointer, Key, Map, Value};
use smallvec::IntoIter;
use std::{collections::BTreeSet, mem::Discriminant};

use crate::{
    common::{
        IanaType,
        blob::{BlobIdFn, BlobIdGenerator, BlobIds, BlobOptions, NoBlobIds},
        budget::CopyBudget,
        jsprop::{
            MAX_ID_LENGTH,
            ordered::{OrderedMap, PositionIndexes},
        },
        timezone::{Tz, ZonedDateTime},
    },
    icalendar::{
        ICalendarComponentType, ICalendarEntry, ICalendarParameterName, ICalendarProperty,
        ICalendarValue, ICalendarValueType,
    },
    jscalendar::{JSCalendarDateTime, JSCalendarId, JSCalendarProperty, JSCalendarValue},
};

pub mod alarm_ids;
mod alarms;
mod components;
pub mod convert;
mod dates;
pub(super) mod descriptions;
mod entry;
mod jcal;
mod jsprop;
mod links;
mod locations;
mod members;
mod object;
pub mod params;
mod participants;
mod recurrence;
mod relations;
mod series;

type ImportedMap<I, B> = Map<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>>;

type ImportedValue<I, B> = Value<'static, JSCalendarProperty<I>, JSCalendarValue<I, B>>;

type ImportedMember<I, B> = (Key<'static, JSCalendarProperty<I>>, ImportedValue<I, B>);

type ImportedPatch<I, B> = (JsonPointer<JSCalendarProperty<I>>, ImportedValue<I, B>);

type RemainingValues = IntoIter<ICalendarValue, 1>;

#[derive(Default)]
struct State<I: JSCalendarId, B: JSCalendarId> {
    component_type: ICalendarComponentType,
    entries: PropertyMap<I, B>,
    ical_converted_properties: OrderedMap<String, ICalendarConvertedProperty<I, B>>,
    ical_properties: Vec<ImportedValue<I, B>>,
    ical_components: Option<ImportedValue<I, B>>,
    recurrence_overrides: RecurrenceOverrides<I, B>,
    patch_objects: Vec<ImportedPatch<I, B>>,
    link_ids: LinkIds,
    virtual_location_ids: LinkIds,
    key_indexes: PositionIndexes<MemberPath<I>>,
    participants_by_address: Option<Box<AddressIndex>>,
    attendee_components: AHashSet<usize>,
    parameters: ImportedMap<I, B>,
    jsid: Option<String>,
    uid: Option<String>,
    main_location_id: Option<String>,
    recurrence_id: Option<ZonedDateTime>,
    recurrence_id_is_date: bool,
    start: Option<ZonedDateTime>,
    start_is_date: bool,
    due: Option<ZonedDateTime>,
    tz_start: Option<Tz>,
    tz_end: Option<Tz>,
    has_dates: bool,
    has_end: bool,
    ends_by_date: bool,
    recurs: bool,
    sequence: i64,
    has_stated_owner: bool,
    reads_owner_role: bool,
    has_owner_role: bool,
    has_unknown_privacy: bool,
    has_locations: bool,
    has_derived_location: bool,
    has_address_lookup: bool,
    map_component: bool,
    is_recurrence_instance: bool,
    include_ical_components: bool,
    max_id_length: usize,
}

type PropertyTag<I> = Discriminant<JSCalendarProperty<I>>;

type MemberPath<I> = (PropertyTag<I>, Option<(usize, PropertyTag<I>)>);

struct PropertyMap<I: JSCalendarId, B: JSCalendarId>(ImportedMap<I, B>);

#[derive(Default)]
struct RecurrenceOverrides<I: JSCalendarId, B: JSCalendarId>(
    Vec<(JSCalendarDateTime, State<I, B>)>,
);

#[derive(Debug)]
struct ICalendarConvertedProperty<I: JSCalendarId, B: JSCalendarId> {
    name: ICalendarProperty,
    value_type: Option<IanaType<ICalendarValueType, String>>,
    params: ICalendarParams<I, B>,
}

#[derive(Debug, Default)]
struct ICalendarParams<I: JSCalendarId, B: JSCalendarId>(
    Vec<(ICalendarParameterName, ParamValues<I, B>)>,
);

#[derive(Debug)]
enum ParamValues<I: JSCalendarId, B: JSCalendarId> {
    One(ImportedValue<I, B>),
    Many(Vec<ImportedValue<I, B>>),
}

#[derive(Debug, Default)]
struct AddressIndex {
    state: RandomState,
    positions: BTreeSet<(u64, usize)>,
    indexed: usize,
}

#[derive(Debug, Default)]
struct LinkIds(OrderedMap<String, LinkId>);

#[derive(Debug, Clone, Copy)]
struct LinkId {
    position: Option<usize>,
    next_suffix: u32,
}

impl Default for LinkId {
    fn default() -> Self {
        Self {
            position: None,
            next_suffix: 2,
        }
    }
}

#[derive(Debug, Clone)]
struct EntryState {
    entry: ICalendarEntry,
    converted_to: Option<ConvertedTo>,
    map_name: bool,
    keep_converted_path: bool,
}

#[derive(Debug, Clone)]
enum ConvertedTo {
    Name(&'static str),
    Pointer(String),
}

#[derive(Debug, Clone, Copy)]
pub struct ImportOptions<G = NoBlobIds> {
    include_ical_components: bool,
    return_first: bool,
    copy_prod_id: bool,
    max_copied_size: Option<usize>,
    blobs: BlobOptions<G>,
}

pub(super) struct ImportContext<'a, B> {
    include_ical_components: bool,
    return_first: bool,
    copy_prod_id: bool,
    max_id_length: usize,
    keep_repeated_methods: bool,
    blob_ids: Option<BlobIds<'a, B>>,
    task_series: Vec<(String, alarms::TaskAnchors)>,
    copy_budget: CopyBudget,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            include_ical_components: true,
            return_first: false,
            copy_prod_id: false,
            max_copied_size: None,
            blobs: BlobOptions::default(),
        }
    }
}

impl ImportOptions {
    pub fn new() -> Self {
        Self::default()
    }
}

impl<G> ImportOptions<G> {
    pub fn include_ical_components(mut self, include: bool) -> Self {
        self.include_ical_components = include;
        self
    }

    pub fn return_first(mut self, return_first: bool) -> Self {
        self.return_first = return_first;
        self
    }

    pub fn copy_prod_id(mut self, copy_prod_id: bool) -> Self {
        self.copy_prod_id = copy_prod_id;
        self
    }

    pub fn for_comparison(mut self, max_copied_size: usize) -> Self {
        self.max_copied_size = Some(max_copied_size);
        self
    }

    pub fn with_blob_ids<B, F>(self, blob_ids: F) -> ImportOptions<BlobIdFn<F>>
    where
        F: FnMut(&[u8]) -> Option<B>,
    {
        self.with_blob_id_generator(BlobIdFn(blob_ids))
    }

    pub fn with_blob_id_generator<T>(self, blob_id_generator: T) -> ImportOptions<T> {
        ImportOptions {
            include_ical_components: self.include_ical_components,
            return_first: self.return_first,
            copy_prod_id: self.copy_prod_id,
            max_copied_size: self.max_copied_size,
            blobs: self.blobs.with_handler(blob_id_generator),
        }
    }

    pub(super) fn context<B: Clone>(&mut self) -> ImportContext<'_, B>
    where
        G: BlobIdGenerator<B>,
    {
        ImportContext {
            include_ical_components: self.include_ical_components,
            return_first: self.return_first,
            copy_prod_id: self.copy_prod_id,
            max_id_length: self.max_copied_size.map_or(MAX_ID_LENGTH, |_| usize::MAX),
            keep_repeated_methods: self.max_copied_size.is_some(),
            blob_ids: self.blobs.blob_ids(),
            task_series: Vec::new(),
            copy_budget: self
                .max_copied_size
                .map_or_else(CopyBudget::default, CopyBudget::with_size),
        }
    }
}
