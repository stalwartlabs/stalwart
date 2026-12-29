/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jmap_tools::{Element, Key, Property};
use serde::{Serialize, Serializer};
use std::{borrow::Cow, str::FromStr};
use types::{id::Id, text::Text};

#[derive(Debug, Clone, Default)]
pub struct SearchSnippet;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SearchSnippetProperty {
    EmailId,
    Subject,
    Preview,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SearchSnippetValue {
    Id(Id),
}

static_property!(SearchSnippetProperty {
    "emailId" => EmailId,
    "subject" => Subject,
    "preview" => Preview,
});

impl Element for SearchSnippetValue {
    type Property = SearchSnippetProperty;

    fn try_parse<P>(key: &Key<'_, Self::Property>, value: &str) -> Option<Self> {
        if let Key::Property(prop) = key {
            match prop {
                SearchSnippetProperty::EmailId => {
                    Id::from_str(value).ok().map(SearchSnippetValue::Id)
                }
                _ => None,
            }
        } else {
            None
        }
    }

    value_text!();
}

impl SearchSnippetValue {
    pub fn text(&self) -> Text<'_> {
        match self {
            SearchSnippetValue::Id(id) => Text::Id(*id),
        }
    }
}
