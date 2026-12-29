/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jmap_proto::{
    method::query::ArchivedFilter,
    object::{
        email::{ArchivedEmailFilter, EmailFilter},
        push_subscription::{PushSubscriptionProperty, PushSubscriptionValue},
    },
    types::date::UTCDate,
};
use jmap_tools::{Key, Map, Value};
use std::slice;
use types::id::Id;

type FilterValue = Value<'static, PushSubscriptionProperty, PushSubscriptionValue>;

pub(super) struct FilterTokens<'x>(slice::Iter<'x, ArchivedFilter<EmailFilter>>);

impl<'x> FilterTokens<'x> {
    pub fn new(filter: &'x [ArchivedFilter<EmailFilter>]) -> Self {
        FilterTokens(filter.iter())
    }

    pub fn into_value(mut self) -> Option<FilterValue> {
        let token = self.0.next()?;
        self.node(token)
    }

    fn node(&mut self, token: &ArchivedFilter<EmailFilter>) -> Option<FilterValue> {
        match token {
            ArchivedFilter::And => Some(self.operator("AND")),
            ArchivedFilter::Or => Some(self.operator("OR")),
            ArchivedFilter::Not => Some(self.operator("NOT")),
            ArchivedFilter::Property(condition) => Some(condition.to_value()),
            ArchivedFilter::Close => None,
        }
    }

    fn operator(&mut self, name: &'static str) -> FilterValue {
        let mut conditions = Vec::new();
        while let Some(token) = self.0.next() {
            if matches!(token, ArchivedFilter::Close) {
                break;
            }
            conditions.extend(self.node(token));
        }

        Value::Object(
            Map::with_capacity(2)
                .with_key_value(Key::Borrowed("operator"), Value::Str(name.into()))
                .with_key_value(Key::Borrowed("conditions"), Value::Array(conditions)),
        )
    }
}

trait ConditionValue {
    fn to_value(&self) -> FilterValue;
}

impl ConditionValue for ArchivedEmailFilter {
    fn to_value(&self) -> FilterValue {
        let (key, value): (&'static str, FilterValue) = match self {
            ArchivedEmailFilter::InMailbox(id) => ("inMailbox", Id::from(id).as_string().into()),
            ArchivedEmailFilter::InMailboxOtherThan(ids) => (
                "inMailboxOtherThan",
                Value::Array(
                    ids.iter()
                        .map(|id| Id::from(id).as_string().into())
                        .collect(),
                ),
            ),
            ArchivedEmailFilter::Before(date) => ("before", UTCDate::from(date).to_string().into()),
            ArchivedEmailFilter::After(date) => ("after", UTCDate::from(date).to_string().into()),
            ArchivedEmailFilter::MinSize(size) => ("minSize", (size.to_native() as u64).into()),
            ArchivedEmailFilter::MaxSize(size) => ("maxSize", (size.to_native() as u64).into()),
            ArchivedEmailFilter::AllInThreadHaveKeyword(keyword) => {
                ("allInThreadHaveKeyword", keyword.to_string().into())
            }
            ArchivedEmailFilter::SomeInThreadHaveKeyword(keyword) => {
                ("someInThreadHaveKeyword", keyword.to_string().into())
            }
            ArchivedEmailFilter::NoneInThreadHaveKeyword(keyword) => {
                ("noneInThreadHaveKeyword", keyword.to_string().into())
            }
            ArchivedEmailFilter::HasKeyword(keyword) => ("hasKeyword", keyword.to_string().into()),
            ArchivedEmailFilter::NotKeyword(keyword) => ("notKeyword", keyword.to_string().into()),
            ArchivedEmailFilter::HasAttachment(value) => ("hasAttachment", (*value).into()),
            ArchivedEmailFilter::From(value) => ("from", value.as_str().to_string().into()),
            ArchivedEmailFilter::To(value) => ("to", value.as_str().to_string().into()),
            ArchivedEmailFilter::Cc(value) => ("cc", value.as_str().to_string().into()),
            ArchivedEmailFilter::Bcc(value) => ("bcc", value.as_str().to_string().into()),
            ArchivedEmailFilter::Subject(value) => ("subject", value.as_str().to_string().into()),
            ArchivedEmailFilter::Body(value) => ("body", value.as_str().to_string().into()),
            ArchivedEmailFilter::Header(values) => (
                "header",
                Value::Array(
                    values
                        .iter()
                        .map(|value| value.as_str().to_string().into())
                        .collect(),
                ),
            ),
            ArchivedEmailFilter::Text(value) => ("text", value.as_str().to_string().into()),
            ArchivedEmailFilter::SentBefore(date) => {
                ("sentBefore", UTCDate::from(date).to_string().into())
            }
            ArchivedEmailFilter::SentAfter(date) => {
                ("sentAfter", UTCDate::from(date).to_string().into())
            }
            ArchivedEmailFilter::InThread(id) => ("inThread", Id::from(id).as_string().into()),
            ArchivedEmailFilter::Id(ids) => (
                "id",
                Value::Array(
                    ids.iter()
                        .map(|id| Id::from(id).as_string().into())
                        .collect(),
                ),
            ),
            ArchivedEmailFilter::_T(_) => return Value::Object(Map::with_capacity(0)),
        };
        Value::Object(Map::with_capacity(1).with_key_value(Key::Borrowed(key), value))
    }
}
