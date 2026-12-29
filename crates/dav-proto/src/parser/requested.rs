/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{Error, Result, tokenizer::Tokenizer};
use crate::schema::property::DavProperty;

const MAX_PROPERTIES: usize = 1000;
const MAX_DEAD_NAMES_LEN: usize = 64 * 1024;
const LINEAR_SCAN_MAX: usize = 32;
const SEEN_WORDS: usize = 32;
const PRINCIPAL_SLOTS: usize = 32;
const NAME_SLOTS: usize = 64;
const SLOT_FACTOR: u64 = 0x9E37_79B9_7F4A_7C15;

#[derive(Default)]
pub(crate) struct RequestedProperties(Vec<DavProperty>);

trait PropertyLimits {
    fn enforce_limits(&mut self) -> Result<()>;
    fn remove_repetitions(&mut self);
}

struct Summary {
    may_repeat: bool,
    dead_names_len: usize,
}

impl RequestedProperties {
    pub fn collect(stream: &mut Tokenizer<'_>) -> Result<Vec<DavProperty>> {
        let mut requested = RequestedProperties::default();
        requested.extend(stream)?;
        requested.finish()
    }

    pub fn extend(&mut self, stream: &mut Tokenizer<'_>) -> Result<()> {
        stream.append_properties(&mut self.0, |properties| {
            if properties.len() > 2 * MAX_PROPERTIES {
                properties.enforce_limits()
            } else {
                Ok(())
            }
        })
    }

    pub fn finish(mut self) -> Result<Vec<DavProperty>> {
        self.0.enforce_limits()?;
        Ok(self.0)
    }
}

impl PropertyLimits for Vec<DavProperty> {
    fn enforce_limits(&mut self) -> Result<()> {
        let mut summary = Summary::new(self);
        if summary.may_repeat {
            self.remove_repetitions();
            summary = Summary::new(self);
        }
        if self.len() > MAX_PROPERTIES || summary.dead_names_len > MAX_DEAD_NAMES_LEN {
            return Err(Error::TooManyProperties);
        }
        Ok(())
    }

    fn remove_repetitions(&mut self) {
        let mut repeated = vec![false; self.len()];
        if self.len() <= LINEAR_SCAN_MAX {
            for (index, (property, repeated)) in self.iter().zip(&mut repeated).enumerate() {
                let name = property.qualified_name();
                *repeated = self
                    .iter()
                    .take(index)
                    .any(|other| other.qualified_name() == name);
            }
        } else {
            let mut order = self
                .iter()
                .map(DavProperty::qualified_name)
                .enumerate()
                .collect::<Vec<_>>();
            order
                .sort_unstable_by(|(a_index, a), (b_index, b)| a.cmp(b).then(a_index.cmp(b_index)));
            for ((_, previous), (index, name)) in order.iter().zip(order.iter().skip(1)) {
                if previous == name
                    && let Some(repeated) = repeated.get_mut(*index)
                {
                    *repeated = true;
                }
            }
        }
        let mut repeated = repeated.into_iter();
        self.retain(|_| !repeated.next().unwrap_or_default());
    }
}

impl Summary {
    fn new(properties: &[DavProperty]) -> Self {
        let mut seen = [0u64; SEEN_WORDS];
        let mut summary = Summary {
            may_repeat: false,
            dead_names_len: 0,
        };
        for property in properties {
            let slot = match property {
                DavProperty::WebDav(property) => property.clone() as usize,
                DavProperty::Principal(property) => PRINCIPAL_SLOTS + property.clone() as usize,
                DavProperty::Dead(name) => {
                    summary.dead_names_len +=
                        name.namespace().map_or(0, str::len) + name.name().len();
                    Self::name_slot(name.name())
                }
                property => Self::name_slot(property.as_ref()),
            };
            if let Some(word) = seen.get_mut(slot / 64 % SEEN_WORDS) {
                let bit = 1 << (slot % 64);
                summary.may_repeat |= *word & bit != 0;
                *word |= bit;
            }
        }
        summary
    }

    fn name_slot(name: &str) -> usize {
        let tail = name.as_bytes().last_chunk().map_or_else(
            || {
                name.bytes()
                    .fold(0, |tail, byte| tail << 8 | u64::from(byte))
            },
            |tail| u64::from_le_bytes(*tail),
        );
        NAME_SLOTS
            + (tail.wrapping_mul(SLOT_FACTOR) >> 48) as usize % (SEEN_WORDS * 64 - NAME_SLOTS)
    }
}

impl DavProperty {
    fn qualified_name(&self) -> (&str, &str) {
        let namespace = match self {
            DavProperty::Dead(name) => name.namespace().unwrap_or_default(),
            _ => "",
        };
        (self.as_ref(), namespace)
    }
}
