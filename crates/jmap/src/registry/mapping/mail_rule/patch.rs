/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{mapping::managed_script::ServerSetProperties, patch::PatchOptions};
use email::sieve::rules::canonical_keyword;
use jmap_proto::error::set::SetError;
use jmap_tools::{JsonPointer, JsonPointerItem, Key, Value};
use registry::{
    jmap::{IntoValue, JmapValue},
    schema::{
        enums::MailRuleAddressOperator,
        prelude::Property,
        structs::{MailRule, MailRuleCondition},
    },
    types::{list::List, map::Map as MemberSet},
};
use std::num::IntErrorKind;

const PATCH: PatchOptions = PatchOptions::REFUSING_UNPATCHED;

pub(super) struct RulePatches<'x>(Vec<(JsonPointer<Property>, JmapValue<'x>)>);

trait RulePointer {
    fn normalize_indexes(&mut self) -> Result<(), SetError<Property>>;

    fn resolve_removed_member(&mut self, rule: &MailRule);
}

trait ListIndex {
    fn normalize_index(&mut self) -> Result<(), SetError<Property>>;
}

trait RuleParts {
    fn condition_at(&self, list: Property, index: u64) -> Option<&MailRuleCondition>;

    fn reset_replaced_object(&mut self, ptr: &JsonPointer<Property>);
}

#[derive(Clone, Copy)]
enum Spelling {
    Keyword,
    Domain,
}

impl Spelling {
    fn find<'x>(self, members: &'x MemberSet<String>, requested: &str) -> Option<&'x String> {
        match self {
            Spelling::Keyword => {
                let requested =
                    canonical_keyword(requested.chars().filter(|ch| !ch.is_whitespace()).collect())
                        .ok()?;
                members.iter().find(|stored| **stored == requested)
            }
            Spelling::Domain => {
                let requested = requested.trim().trim_start_matches('@');
                members
                    .iter()
                    .find(|stored| stored.eq_ignore_ascii_case(requested))
            }
        }
    }
}

impl<'x> RulePatches<'x> {
    pub fn parse(value: JmapValue<'x>) -> Result<Self, SetError<Property>> {
        let patches = value
            .into_expanded_object()
            .map(|(key, value)| {
                let mut ptr = JsonPointer::from(key);
                ptr.normalize_indexes().map(|_| (ptr, value))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(RulePatches)?;
        patches.check_overlaps()?;
        Ok(patches)
    }

    pub fn apply(&mut self, rule: &mut MailRule) -> Result<(), SetError<Property>> {
        self.0.iter_mut().try_for_each(|(ptr, value)| {
            match value {
                Value::Object(_) => rule.reset_replaced_object(ptr),
                Value::Null | Value::Bool(false) => ptr.resolve_removed_member(rule),
                _ => {}
            }
            PATCH.patch(rule, ptr, value.clone(), false)
        })
    }

    pub fn changed_properties(
        &self,
        requested: &MailRule,
        stored: &MailRule,
    ) -> ServerSetProperties {
        let mut properties = ServerSetProperties::new();
        self.insert_changed(
            &mut properties,
            Property::Name,
            &requested.name,
            &stored.name,
        );
        self.insert_changed(
            &mut properties,
            Property::Conditions,
            &requested.conditions,
            &stored.conditions,
        );
        self.insert_changed(
            &mut properties,
            Property::Actions,
            &requested.actions,
            &stored.actions,
        );
        properties
    }

    fn check_overlaps(&self) -> Result<(), SetError<Property>> {
        let mut paths = self
            .0
            .iter()
            .map(|(ptr, _)| ptr.as_slice())
            .collect::<Vec<_>>();
        paths.sort_unstable();
        if paths
            .windows(2)
            .any(|pair| matches!(pair, [first, second] if second.starts_with(first)))
        {
            Err(SetError::invalid_patch()
                .with_description("A patch path is the prefix of another one."))
        } else {
            Ok(())
        }
    }

    fn insert_changed<T: Clone + PartialEq + IntoValue>(
        &self,
        properties: &mut ServerSetProperties,
        property: Property,
        requested: &T,
        stored: &T,
    ) {
        let mut sent = self
            .0
            .iter()
            .filter_map(|(ptr, value)| match ptr.as_slice().split_first() {
                Some((JsonPointerItem::Key(Key::Property(key)), path)) if *key == property => {
                    Some((path, value))
                }
                _ => None,
            })
            .peekable();
        let is_changed = requested != stored;
        if !is_changed && sent.peek().is_none() {
            return;
        }
        let stored = stored.clone().into_value();
        if is_changed
            || !sent.all(|(path, sent)| Self::is_as_sent(Self::value_at(&stored, path), sent))
        {
            properties.insert_unchecked(property, stored);
        }
    }

    fn value_at<'v, 'y>(
        value: &'v JmapValue<'y>,
        path: &[JsonPointerItem<Property>],
    ) -> Option<&'v JmapValue<'y>> {
        path.iter().try_fold(value, |value, item| {
            let object = value.as_object()?;
            match item {
                JsonPointerItem::Key(key) => object.get(key),
                JsonPointerItem::Number(number) => object.get(&Key::Owned(number.to_string())),
                _ => None,
            }
        })
    }

    fn is_as_sent(stored: Option<&JmapValue<'_>>, sent: &JmapValue<'_>) -> bool {
        match (stored, sent) {
            (None, Value::Null | Value::Bool(false)) => true,
            (Some(Value::Object(stored)), Value::Object(sent)) => sent
                .iter()
                .all(|(key, value)| Self::is_as_sent(stored.get(key), value)),
            (Some(stored), sent) => stored == sent,
            (None, _) => false,
        }
    }
}

impl RulePointer for JsonPointer<Property> {
    fn normalize_indexes(&mut self) -> Result<(), SetError<Property>> {
        if let [
            JsonPointerItem::Key(Key::Property(Property::Conditions)),
            _,
            index,
            rest @ ..,
        ] = self.as_mut_slice()
        {
            index.normalize_index()?;
            if let [
                JsonPointerItem::Key(Key::Property(Property::Slots)),
                slot,
                ..,
            ] = rest
            {
                slot.normalize_index()?;
            }
        }
        Ok(())
    }

    fn resolve_removed_member(&mut self, rule: &MailRule) {
        let Some((member, path)) = self.as_mut_slice().split_last_mut() else {
            return;
        };
        let (members, spelling): (&MemberSet<String>, Spelling) = match path {
            [
                JsonPointerItem::Key(Key::Property(Property::Actions)),
                JsonPointerItem::Key(Key::Property(Property::AddKeywords)),
            ] => (&rule.actions.add_keywords, Spelling::Keyword),
            [
                JsonPointerItem::Key(Key::Property(Property::Actions)),
                JsonPointerItem::Key(Key::Property(Property::RemoveKeywords)),
            ] => (&rule.actions.remove_keywords, Spelling::Keyword),
            [
                JsonPointerItem::Key(Key::Property(Property::Conditions)),
                JsonPointerItem::Key(Key::Property(list)),
                JsonPointerItem::Number(index),
                JsonPointerItem::Key(Key::Property(property)),
            ] => match (rule.condition_at(*list, *index), property) {
                (Some(MailRuleCondition::Keyword(test)), Property::Keywords) => {
                    (&test.keywords, Spelling::Keyword)
                }
                (
                    Some(
                        MailRuleCondition::From(test)
                        | MailRuleCondition::To(test)
                        | MailRuleCondition::Cc(test)
                        | MailRuleCondition::ToOrCc(test)
                        | MailRuleCondition::RecipientAddress(test),
                    ),
                    Property::Values,
                ) if test.operator == MailRuleAddressOperator::Domain => {
                    (&test.values, Spelling::Domain)
                }
                _ => return,
            },
            _ => return,
        };
        let Some(requested) = member.as_string_key() else {
            return;
        };
        if members.iter().any(|stored| stored == requested) {
            return;
        }
        if let Some(stored) = spelling.find(members, requested) {
            *member = JsonPointerItem::Key(Key::Owned(stored.clone()));
        }
    }
}

impl ListIndex for JsonPointerItem<Property> {
    fn normalize_index(&mut self) -> Result<(), SetError<Property>> {
        let index = match self {
            JsonPointerItem::Number(index) => u32::try_from(*index).ok(),
            _ => match self.as_string_key().map(str::parse::<u32>) {
                Some(Ok(index)) => Some(index),
                Some(Err(err)) if *err.kind() == IntErrorKind::PosOverflow => None,
                _ => return Ok(()),
            },
        };
        match index {
            Some(index) => {
                *self = JsonPointerItem::Number(u64::from(index));
                Ok(())
            }
            None => {
                Err(SetError::invalid_patch().with_description("A list index is out of range."))
            }
        }
    }
}

impl RuleParts for MailRule {
    fn condition_at(&self, list: Property, index: u64) -> Option<&MailRuleCondition> {
        let conditions: &List<MailRuleCondition> = match list {
            Property::MatchAll => &self.conditions.match_all,
            Property::MatchAny => &self.conditions.match_any,
            Property::MatchNone => &self.conditions.match_none,
            _ => return None,
        };
        conditions.0.get(&u32::try_from(index).ok()?)
    }

    fn reset_replaced_object(&mut self, ptr: &JsonPointer<Property>) {
        match ptr.as_slice() {
            [JsonPointerItem::Key(Key::Property(Property::Conditions))] => {
                self.conditions = Default::default();
            }
            [JsonPointerItem::Key(Key::Property(Property::Actions))] => {
                self.actions = Default::default();
            }
            [
                JsonPointerItem::Key(Key::Property(Property::Actions)),
                JsonPointerItem::Key(Key::Property(property)),
            ] => match property {
                Property::Redirect => self.actions.redirect = None,
                Property::Reply => self.actions.reply = None,
                Property::Reject => self.actions.reject = None,
                _ => {}
            },
            [
                JsonPointerItem::Key(Key::Property(Property::Conditions)),
                _,
                _,
                JsonPointerItem::Key(Key::Property(Property::Slots)),
                _,
            ] => {
                let _ = PATCH.patch(self, ptr, Value::Null, false);
            }
            _ => {}
        }
    }
}
