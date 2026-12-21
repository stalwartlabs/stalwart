/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::{
    access::{WriteOp, allows_write},
    cache::ExchangeCacheFetch,
    eas::{
        convert::{
            compose::{SmartMode, SourceThread, thread_message},
            flag::{LastVerb, MailRow, VerbState},
        },
        folder_sync::MAX_STATE_ATTEMPTS,
    },
    mail::{CommitOutcome, FlagEdit, FlagOutcome, MailEdits},
    store::{account::ExchangeAccountStore, object::OwnerStamp},
};
use common::{Server, auth::AccessToken};
use email::{
    cache::{MessageCacheFetch, email::MessageCacheAccess},
    message::metadata::MetadataRow,
};
use exchange_proto::{
    common::time::{FileTime, UtcSeconds},
    convert::conversation::ConversationIndex,
    eas::types::EasDateTime,
};
use store::{rand, write::now};
use trc::AddContext;
use types::type_state::DataType;

pub(crate) async fn mark_original(
    server: &Server,
    access_token: &AccessToken,
    session_id: u64,
    account_id: u32,
    document_id: u32,
    verb: LastVerb,
) {
    if !allows_write(access_token, DataType::Email, WriteOp::Update) {
        return;
    }
    let edit = match verb {
        LastVerb::ReplyToSender | LastVerb::ReplyToAll => FlagEdit {
            read: Some(true),
            answered: Some(true),
            ..Default::default()
        },
        LastVerb::Forward => FlagEdit {
            read: Some(true),
            forwarded: Some(true),
            ..Default::default()
        },
    };
    let verb = VerbState {
        verb,
        time: Some(EasDateTime(
            UtcSeconds(i64::try_from(now()).unwrap_or(i64::MAX)),
            0,
        )),
    };
    for _ in 0..MAX_STATE_ATTEMPTS {
        match mark_once(
            server,
            access_token,
            session_id,
            account_id,
            document_id,
            edit,
            verb,
        )
        .await
        .caused_by(trc::location!())
        {
            Ok(CommitOutcome::Conflict) => {}
            Ok(CommitOutcome::Committed(_)) => return,
            Err(err) => {
                trc::error!(err);
                return;
            }
        }
    }
}

async fn mark_once(
    server: &Server,
    access_token: &AccessToken,
    session_id: u64,
    account_id: u32,
    document_id: u32,
    edit: FlagEdit,
    verb: VerbState,
) -> trc::Result<CommitOutcome> {
    let cache = server.get_cached_messages(account_id).await?;
    let Some(data) = cache.message_data(document_id) else {
        return Ok(CommitOutcome::Committed(None));
    };
    let mut edits = MailEdits::new(account_id);
    let logged = match edits.set_flags(&server.core.email.limits, document_id, &data, edit)? {
        FlagOutcome::Changed => true,
        FlagOutcome::Unchanged => false,
        FlagOutcome::KeywordLimit => return Ok(CommitOutcome::Committed(None)),
    };
    let exchange = server.get_cached_exchange(account_id).await?;
    let max_size = server.core.exchange.max_object_size;
    let mut row = MailRow::load(server, &exchange, account_id, document_id).await?;
    if verb.write(&mut row.next) && !row.next.exceeds(max_size) {
        let owner = server
            .exchange_quota_owner(access_token, account_id)
            .await?;
        edits.write_object(row.write(
            owner,
            document_id,
            if logged {
                OwnerStamp::Logged
            } else {
                OwnerStamp::Email {
                    thread_id: data.thread_id,
                }
            },
            max_size,
        ))?;
    }
    edits.commit(server, access_token, session_id).await
}

pub(crate) fn threaded(
    row: &MetadataRow,
    raw: Vec<u8>,
    mode: SmartMode,
    thread_id: u32,
    received_at: u64,
) -> trc::Result<Vec<u8>> {
    let meta = row.unarchive().caused_by(trc::location!())?;
    let headers = row.raw_headers().caused_by(trc::location!())?;
    let root = meta.root();
    let part = root.root_part();
    let list = part.headers();
    let header = |name: &str| {
        list.last_named(name, &headers)
            .and_then(|header| header.raw_value(&headers))
            .map(<[u8]>::trim_ascii)
    };
    let index = ConversationIndex::resolve(
        header("Thread-Index"),
        UtcSeconds(i64::try_from(received_at).unwrap_or(i64::MAX)),
        thread_id,
    )
    .child(
        FileTime::from_utc(UtcSeconds(i64::try_from(now()).unwrap_or(i64::MAX)), 0),
        rand::random(),
    );
    let source = SourceThread {
        message_id: root.envelope().message_id().last(),
        references: header("References").or_else(|| header("In-Reply-To")),
        index,
    };
    Ok(thread_message(raw, &source, mode))
}
