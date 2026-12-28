/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::jsprop::{MAX_ID_LENGTH, ordered::INDEX_THRESHOLD},
    jscalendar::import::members::MemberId,
};
use ahash::AHashSet;
use std::borrow::Cow;

#[derive(Debug, Default)]
pub struct AlarmIds<'x>(Vec<Option<Cow<'x, str>>>);

impl<'x> AlarmIds<'x> {
    pub(super) fn push(&mut self, jsid: Option<Cow<'x, str>>) {
        self.0.push(jsid);
    }

    pub fn into_ids(mut self) -> Vec<Cow<'x, str>> {
        if self.0.len() <= INDEX_THRESHOLD {
            self.settle();
        } else {
            self.settle_indexed();
        }
        self.0.into_iter().map(Option::unwrap_or_default).collect()
    }

    fn settle(&mut self) {
        let Self(ids) = self;
        for position in 0..ids.len() {
            let Some((jsid, earlier)) = ids.get(..=position).and_then(<[_]>::split_last) else {
                return;
            };
            if jsid.is_some() && !earlier.contains(jsid) {
                continue;
            }
            let id = Self::unused_id(jsid.as_deref(), position + 1, |id| {
                ids.iter().flatten().any(|taken| taken == id)
            });
            if let Some(jsid) = ids.get_mut(position) {
                *jsid = Some(id);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn settle_indexed(&mut self) {
        let Self(ids) = self;
        let mut taken = AHashSet::with_capacity(ids.len());
        let unsettled = ids
            .iter()
            .map(|jsid| jsid.as_ref().is_none_or(|jsid| !taken.insert(jsid.clone())))
            .collect::<Vec<_>>();
        for (position, (jsid, _)) in ids
            .iter_mut()
            .zip(unsettled)
            .enumerate()
            .filter(|(_, (_, is_unsettled))| *is_unsettled)
        {
            let id = Self::unused_id(jsid.as_deref(), position + 1, |id| taken.contains(id));
            taken.insert(id.clone());
            *jsid = Some(id);
        }
    }

    fn unused_id(
        jsid: Option<&str>,
        number: usize,
        is_taken: impl Fn(&str) -> bool,
    ) -> Cow<'x, str> {
        let mut id = match jsid {
            Some(jsid) => format!("{jsid}-{number}"),
            None => format!("k{number}"),
        };
        while is_taken(&id) {
            id = format!("{id}-{number}");
        }
        Cow::Owned(id)
    }
}

impl<'x> FromIterator<Option<&'x str>> for AlarmIds<'x> {
    fn from_iter<T: IntoIterator<Item = Option<&'x str>>>(jsids: T) -> Self {
        Self(
            jsids
                .into_iter()
                .map(|jsid| {
                    jsid.filter(|jsid| jsid.is_member_id(MAX_ID_LENGTH))
                        .map(Cow::Borrowed)
                })
                .collect(),
        )
    }
}
