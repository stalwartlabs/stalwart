/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    backend::sql::search::SqlSearchField,
    search::{
        CalendarSearchField, ContactSearchField, EmailSearchField, FileSearchField, SearchField,
        TracingSearchField,
    },
};
use mysql_async::Pool;
use std::{fmt::Display, sync::Arc};

use self::sql::SqlStatements;

pub mod blob;
mod fulltext;
pub mod lookup;
pub mod main;
mod pooled;
pub mod read;
pub mod search;
pub mod sql;
pub mod write;

pub struct MysqlStore {
    pub(crate) conn_pool: Pool,
    pub(crate) sql: Arc<SqlStatements>,
}

#[inline(always)]
fn into_error(err: impl Display) -> trc::Error {
    trc::StoreEvent::MysqlError.reason(err)
}

const ER_DUP_ENTRY: u16 = 1062;
const ER_UNKNOWN_ERROR: u16 = 1105;
const ER_TRANS_CACHE_FULL: u16 = 1197;
const ER_LOCK_WAIT_TIMEOUT: u16 = 1205;
const ER_LOCK_DEADLOCK: u16 = 1213;
const ER_LOCK_TABLE_FULL: u16 = 1206;
const ER_STATEMENT_TIMEOUT: u16 = 1969;
const ER_QUERY_TIMEOUT: u16 = 3024;

#[inline(always)]
pub(crate) fn is_timeout_error(err: &mysql_async::Error) -> bool {
    matches!(err, mysql_async::Error::Server(err)
        if matches!(
            err.code,
            ER_LOCK_WAIT_TIMEOUT | ER_STATEMENT_TIMEOUT | ER_QUERY_TIMEOUT
        )
    )
}

#[inline(always)]
pub(crate) fn is_chunk_too_large_error(err: &mysql_async::Error) -> bool {
    is_timeout_error(err)
        || matches!(err, mysql_async::Error::Server(err)
            if matches!(
                err.code,
                ER_UNKNOWN_ERROR | ER_TRANS_CACHE_FULL | ER_LOCK_TABLE_FULL
            )
        )
}

#[inline(always)]
pub(crate) fn is_deadlock_error(err: &mysql_async::Error) -> bool {
    matches!(err, mysql_async::Error::Server(err) if err.code == ER_LOCK_DEADLOCK)
}

#[derive(Clone, Copy)]
enum ColumnType {
    Int,
    BigInt,
    Text,
    MediumText,
    Json,
}

impl ColumnType {
    fn as_str(&self) -> &'static str {
        match self {
            ColumnType::Int => "INT",
            ColumnType::BigInt => "BIGINT",
            ColumnType::Text => "TEXT",
            ColumnType::MediumText => "MEDIUMTEXT",
            ColumnType::Json => "JSON",
        }
    }

    fn max_text_len(&self) -> usize {
        match self {
            ColumnType::Text => 65_535,
            ColumnType::MediumText | ColumnType::Json | ColumnType::Int | ColumnType::BigInt => {
                16_777_215
            }
        }
    }
}

trait MysqlSearchField: SqlSearchField {
    fn column_type(&self) -> ColumnType;
}

impl MysqlSearchField for EmailSearchField {
    fn column_type(&self) -> ColumnType {
        match self {
            EmailSearchField::Headers => ColumnType::Json,
            EmailSearchField::From => ColumnType::Text,
            EmailSearchField::To => ColumnType::Text,
            EmailSearchField::Cc => ColumnType::Text,
            EmailSearchField::Bcc => ColumnType::Text,
            EmailSearchField::Subject => ColumnType::Text,
            EmailSearchField::Body => ColumnType::MediumText,
            EmailSearchField::Attachment => ColumnType::MediumText,
        }
    }
}

impl MysqlSearchField for CalendarSearchField {
    fn column_type(&self) -> ColumnType {
        ColumnType::Text
    }
}

impl MysqlSearchField for ContactSearchField {
    fn column_type(&self) -> ColumnType {
        match self {
            ContactSearchField::Kind => ColumnType::Text,
            _ => ColumnType::Text,
        }
    }
}

impl MysqlSearchField for FileSearchField {
    fn column_type(&self) -> ColumnType {
        match self {
            FileSearchField::Content => ColumnType::MediumText,
        }
    }
}
impl MysqlSearchField for TracingSearchField {
    fn column_type(&self) -> ColumnType {
        match self {
            TracingSearchField::EventType => ColumnType::BigInt,
            TracingSearchField::QueueId => ColumnType::BigInt,
            TracingSearchField::Keywords => ColumnType::Text,
        }
    }
}

impl MysqlSearchField for SearchField {
    fn column_type(&self) -> ColumnType {
        match self {
            SearchField::AccountId => ColumnType::Int,
            SearchField::DocumentId => ColumnType::Int,
            SearchField::Id => ColumnType::BigInt,
            SearchField::Email(field) => field.column_type(),
            SearchField::Calendar(field) => field.column_type(),
            SearchField::Contact(field) => field.column_type(),
            SearchField::File(field) => field.column_type(),
            SearchField::Tracing(field) => field.column_type(),
        }
    }
}
