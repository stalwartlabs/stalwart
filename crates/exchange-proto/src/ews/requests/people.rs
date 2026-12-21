/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct FindPeople<'a> {
        shape: opt M "PersonaShape" => PersonaShape<'a> = |p, a| EwsValue::parse(p, a)?,
        indexed_page_item_view: req M "IndexedPageItemView" => IndexedView = |p, a| IndexedView::parse(p, a)?,
        restriction: opt M "Restriction" => Restriction<'a> = |p, _| Restriction::parse(p)?,
        aggregation_restriction: opt M "AggregationRestriction" => Restriction<'a> = |p, _| Restriction::parse(p)?,
        sort_order: olist M "SortOrder" => Vec<FieldOrder<'a>> = |p, _| FieldOrder::parse_list(p)?,
        parent_folder_id: opt M "ParentFolderId" => TargetFolderId<'a> = |p, a| EwsValue::parse(p, a)?,
        query_string: opt M "QueryString" => Cow<'a, str> = |p, a| EwsValue::parse(p, a)?,
        search_people_suggestion_index: opt M "SearchPeopleSuggestionIndex" => bool = |p, a| EwsValue::parse(p, a)?,
        topic_query_string: opt M "TopicQueryString" => Cow<'a, str> = |p, a| EwsValue::parse(p, a)?,
        context: olist M "Context" => Vec<ContextProperty<'a>> = |p, _| repeated(p, Ns::Types, "ContextProperty")?,
        query_sources: olist M "QuerySources" => Vec<Cow<'a, str>> = |p, _| repeated(p, Ns::Types, "Source")?,
    }
}

ews_request! {
    pub struct GetPersona<'a> {
        persona_id: opt M "PersonaId" => ItemId<'a> = |p, a| EwsValue::parse(p, a)?,
        email_address: opt M "EmailAddress" => EmailAddress<'a> = |p, a| EwsValue::parse(p, a)?,
        parent_folder_id: opt M "ParentFolderId" => TargetFolderId<'a> = |p, a| EwsValue::parse(p, a)?,
    }
}

ews_request! {
    pub struct GetUserPhoto<'a> {
        email: req M "Email" => Cow<'a, str> = |p, a| EwsValue::parse(p, a)?,
        size_requested: req M "SizeRequested" => UserPhotoSize = |p, a| EwsValue::parse(p, a)?,
    }
}
