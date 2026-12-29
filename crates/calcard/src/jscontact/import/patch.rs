/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::jsprop::{
        ordered::MEMBER_SCAN_LIMIT,
        patch::{PatchIndex, PointerItemExt},
    },
    jscontact::{
        JSContactId, JSContactProperty,
        import::{ImportedPatch, ImportedValue},
    },
};
use jmap_tools::{JsonPointerHandler, JsonPointerItem, Value};

pub(super) trait CardPatch<I: JSContactId>: Sized {
    fn apply_patch(
        &mut self,
        pointer: &[JsonPointerItem<JSContactProperty<I>>],
        patch: Self,
    ) -> bool;
    fn apply_indexed_patch(
        &mut self,
        index: &mut PatchIndex,
        pointer: &[JsonPointerItem<JSContactProperty<I>>],
        patch: Self,
    );
}

pub(super) trait CardPatches<I: JSContactId, B: JSContactId> {
    fn apply_to(self, card: &mut ImportedValue<I, B>);
}

impl<I: JSContactId, B: JSContactId> CardPatches<I, B> for Vec<ImportedPatch<I, B>> {
    fn apply_to(self, card: &mut ImportedValue<I, B>) {
        if self.len() <= MEMBER_SCAN_LIMIT {
            for (pointer, patch) in self {
                card.apply_patch(pointer.as_slice(), patch);
            }
        } else {
            let mut index = PatchIndex::default();
            for (pointer, patch) in self {
                card.apply_indexed_patch(&mut index, pointer.as_slice(), patch);
            }
            index.apply_removals(card);
        }
    }
}

impl<I: JSContactId, B: JSContactId> CardPatch<I> for ImportedValue<I, B> {
    fn apply_patch(
        &mut self,
        pointer: &[JsonPointerItem<JSContactProperty<I>>],
        patch: Self,
    ) -> bool {
        match (pointer.split_first(), self) {
            (Some((JsonPointerItem::Root, rest)), value) => value.apply_patch(rest, patch),
            (Some((JsonPointerItem::Number(index), rest)), Value::Array(items)) => {
                match (items.get_mut(*index as usize), rest.is_empty()) {
                    (Some(item), false) => item.apply_patch(rest, patch),
                    (Some(item), true) if !patch.is_null() => {
                        *item = patch;
                        true
                    }
                    _ => false,
                }
            }
            (Some((JsonPointerItem::Key(_) | JsonPointerItem::Number(_), rest)), value)
                if rest
                    .iter()
                    .all(|item| !matches!(item, JsonPointerItem::Number(_))) =>
            {
                value.patch_jptr(pointer.iter().peekable(), patch)
            }
            (Some((JsonPointerItem::Key(key), rest)), Value::Object(obj)) => obj
                .get_mut(key)
                .is_some_and(|item| item.apply_patch(rest, patch)),
            (Some((JsonPointerItem::Number(index), rest)), Value::Object(obj)) => {
                let index = index.to_string();
                obj.iter_mut()
                    .find(|(key, _)| key.to_string() == index)
                    .is_some_and(|(_, item)| item.apply_patch(rest, patch))
            }
            _ => false,
        }
    }

    fn apply_indexed_patch(
        &mut self,
        mut index: &mut PatchIndex,
        mut pointer: &[JsonPointerItem<JSContactProperty<I>>],
        patch: Self,
    ) {
        let mut value = self;
        let last_number = pointer
            .iter()
            .rposition(|item| matches!(item, JsonPointerItem::Number(_)))
            .map_or(0, |position| pointer.len() - position);
        let mut skips_root = true;

        while let Some((item, rest)) = pointer.split_first() {
            let position = match (item, &*value) {
                (JsonPointerItem::Root, _) if skips_root => {
                    pointer = rest;
                    continue;
                }
                (JsonPointerItem::Number(number), Value::Array(items)) => usize::try_from(*number)
                    .ok()
                    .filter(|position| *position < items.len()),
                (JsonPointerItem::Key(_) | JsonPointerItem::Number(_), Value::Object(obj)) => {
                    skips_root &= rest.len() >= last_number && last_number > 0;
                    index.position(obj.as_vec(), item)
                }
                _ => return,
            };
            match (value, position, rest.is_empty()) {
                (Value::Array(items), Some(position), is_last) => {
                    let Some(item) = items.get_mut(position) else {
                        return;
                    };
                    if is_last {
                        if !patch.is_null() {
                            index.replace(position, item, patch);
                        }
                        return;
                    }
                    value = item;
                    index = index.child(position);
                }
                (Value::Object(obj), Some(position), false) => {
                    let Some((_, item)) = obj.as_mut_vec().get_mut(position) else {
                        return;
                    };
                    value = item;
                    index = index.child(position);
                }
                (Value::Object(obj), Some(position), true) => {
                    if patch.is_null() {
                        index.remove(obj.as_mut_vec(), position);
                    } else if let Some((_, item)) = obj.as_mut_vec().get_mut(position) {
                        index.replace(position, item, patch);
                    }
                    return;
                }
                (Value::Object(obj), None, true) => {
                    if !patch.is_null()
                        && let Some(key) = item.member_key()
                    {
                        obj.insert_unchecked(key, patch);
                    }
                    return;
                }
                _ => return,
            }
            pointer = rest;
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/calcard/src/jscontact/import/patch/tests.rs"]
mod tests;
