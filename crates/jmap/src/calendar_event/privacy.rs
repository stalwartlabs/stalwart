/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::calendar_event::{CalendarSyntheticId, EventValue};
use calcard::jscalendar::{JSCalendarPrivacy, JSCalendarProperty, JSCalendarValue};
use common::{GroupwareResources, storage::dav::CachedUid};
use groupware::calendar::privacy::{CachedEventPrivacy, EventPrivacy};
use jmap_proto::request::MaybeInvalid;
use jmap_tools::{Key, Value};
use std::borrow::Cow;
use store::{
    ahash::{AHashMap, AHashSet},
    roaring::RoaringBitmap,
};
use types::id::Id;
use utils::map::vec_map::VecMap;

#[derive(Default)]
pub(super) struct UidPrivacyConflicts {
    pub creates: AHashSet<String>,
    pub updates: RoaringBitmap,
}

pub(super) struct UidCreate<'x> {
    id: &'x String,
    uid: Cow<'x, str>,
    privacy: EventPrivacy,
}

impl<'x> UidCreate<'x> {
    pub fn new(id: &'x String, object: &'x EventValue<'_>) -> Option<Self> {
        UidCreate::with_source(id, object, None, EventPrivacy::Public)
    }

    pub fn with_source(
        id: &'x String,
        object: &'x EventValue<'_>,
        source_uid: Option<&'x str>,
        source_privacy: EventPrivacy,
    ) -> Option<Self> {
        let uid = match object.property(JSCalendarProperty::Uid) {
            Some(Value::Str(uid)) => uid.cached_uid(),
            _ => Cow::Borrowed(source_uid?),
        };
        Some(UidCreate {
            id,
            uid,
            privacy: object.patched_privacy().unwrap_or(source_privacy),
        })
    }
}

impl UidPrivacyConflicts {
    pub fn new<'x>(
        cache: &GroupwareResources,
        creates: impl IntoIterator<Item = UidCreate<'x>>,
        updates: Option<&VecMap<MaybeInvalid<Id>, EventValue<'_>>>,
        will_destroy: &[Id],
    ) -> Self {
        let mut touched: AHashMap<Cow<'_, str>, UidEvents<'_>> = AHashMap::new();

        for UidCreate { id, uid, privacy } in creates {
            let events = touched.entry(uid).or_default();
            events.create_ids.push(id);
            events.create_privacies.push(privacy);
        }

        let mut patched: AHashMap<u32, EventPrivacy> = AHashMap::new();
        for (id, object) in updates.into_iter().flat_map(|updates| updates.iter()) {
            if let MaybeInvalid::Value(id) = id
                && !id.is_synthetic()
                && let Some(privacy) = object.patched_privacy()
                && let Some(uid) = cache
                    .resources
                    .find(id.document_id(), false)
                    .and_then(|resource| resource.uid())
            {
                patched.insert(id.document_id(), privacy);
                touched.entry(Cow::Borrowed(uid)).or_default();
            }
        }

        let mut conflicts = UidPrivacyConflicts::default();
        if touched.is_empty() {
            return conflicts;
        }
        for (uid, events) in &mut touched {
            events.documents.extend(
                cache
                    .resources
                    .find_by_uid(Cow::Borrowed(uid.as_ref()))
                    .filter_map(|resource| {
                        Some((resource.document_id(), resource.event_privacy()?))
                    }),
            );
        }

        for events in touched.into_values() {
            let mut privacies = events.create_privacies.iter().copied().chain(
                events
                    .documents
                    .iter()
                    .filter(|(document_id, _)| {
                        !will_destroy
                            .iter()
                            .any(|id| !id.is_synthetic() && id.document_id() == *document_id)
                    })
                    .map(|(document_id, privacy)| {
                        patched.get(document_id).copied().unwrap_or(*privacy)
                    }),
            );
            if privacies
                .next()
                .is_some_and(|first| privacies.any(|privacy| privacy != first))
            {
                conflicts
                    .creates
                    .extend(events.create_ids.into_iter().cloned());
                conflicts.updates.extend(
                    events
                        .documents
                        .iter()
                        .map(|(document_id, _)| *document_id)
                        .filter(|document_id| patched.contains_key(document_id)),
                );
            }
        }

        conflicts
    }
}

#[derive(Default)]
struct UidEvents<'x> {
    create_ids: Vec<&'x String>,
    create_privacies: Vec<EventPrivacy>,
    documents: Vec<(u32, EventPrivacy)>,
}

trait PatchedEvent<'x> {
    fn property(&self, property: JSCalendarProperty<Id>) -> Option<&EventValue<'x>>;

    fn patched_privacy(&self) -> Option<EventPrivacy>;
}

impl<'x> PatchedEvent<'x> for EventValue<'x> {
    fn property(&self, property: JSCalendarProperty<Id>) -> Option<&EventValue<'x>> {
        self.as_object()
            .and_then(|object| object.get(&Key::Property(property)))
    }

    fn patched_privacy(&self) -> Option<EventPrivacy> {
        match self.property(JSCalendarProperty::Privacy)? {
            Value::Element(JSCalendarValue::Privacy(privacy)) => Some(match privacy {
                JSCalendarPrivacy::Public => EventPrivacy::Public,
                JSCalendarPrivacy::Private => EventPrivacy::Private,
                JSCalendarPrivacy::Secret => EventPrivacy::Secret,
            }),
            Value::Str(_) => Some(EventPrivacy::Private),
            Value::Null => Some(EventPrivacy::Public),
            _ => None,
        }
    }
}
