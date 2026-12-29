/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use calcard::{icalendar::ICalendar, vcard::VCard};
use common::{
    DavName, Server,
    auth::{AccessToken, BuildAccessToken},
    storage::index::ObjectIndexBuilder,
};
use email::{
    mailbox::INBOX_ID,
    message::ingest::{EmailIngest, IngestEmail, IngestSource},
    sieve::{SieveScript, rules::is_managed_script},
};
use groupware::{
    cache::GroupwareCache,
    calendar::event::writer::{
        AttendeeLimit, CreateOptions, EventCreate, EventWriteError, EventWriter, ItipMode,
    },
    contact::writer::{CardCreate, CardWriteError, CardWriter},
    file::{FileNode, FileNodeContent, FileProperties, storage::ServerTimes},
    write::WriteContext,
};
use mail_parser::MessageParser;
use registry::schema::{
    enums::{ArchivedItemType, StorageQuota},
    structs::TaskRestoreArchivedItem,
};
use std::{borrow::Cow, iter};
use store::write::{BatchBuilder, BlobLink, BlobOp};
use trc::{AddContext, EventType, LimitEvent};
use types::{
    blob::BlobClass,
    collection::{Collection, SyncCollection},
    field::SieveField,
};

use crate::task_manager::outcome::Outcome;

pub(crate) trait RestoreItemTask: Sync + Send {
    fn restore_item(&self, task: &TaskRestoreArchivedItem) -> impl Future<Output = Outcome> + Send;
}

impl RestoreItemTask for Server {
    async fn restore_item(&self, task: &TaskRestoreArchivedItem) -> Outcome {
        match self.try_restore_item(task).await {
            Ok(outcome) => outcome,
            Err(err) => {
                let result = Outcome::error(&err);
                trc::error!(
                    err.account_id(task.account_id.document_id())
                        .details("Failed to restore item")
                );
                result
            }
        }
    }
}

type Restored = Result<(), Outcome>;

const ARCHIVED_BLOB_MISSING: &str = "Archived blob no longer exists";
const DEFAULT_RESTORE_NAME: &str = "restored";
const MAX_RESTORE_SUFFIX: u32 = 100;

trait ArchiveRestore: Sync + Send {
    fn try_restore_item(
        &self,
        task: &TaskRestoreArchivedItem,
    ) -> impl Future<Output = trc::Result<Outcome>> + Send;

    fn released(
        &self,
        task: &TaskRestoreArchivedItem,
    ) -> impl Future<Output = trc::Result<Restored>> + Send;

    fn restore_email(
        &self,
        task: &TaskRestoreArchivedItem,
        access_token: &AccessToken,
        bytes: &[u8],
    ) -> impl Future<Output = trc::Result<Restored>> + Send;

    fn restore_event(
        &self,
        task: &TaskRestoreArchivedItem,
        account_id: u32,
        access_token: &AccessToken,
        bytes: &[u8],
    ) -> impl Future<Output = trc::Result<Restored>> + Send;

    fn restore_card(
        &self,
        task: &TaskRestoreArchivedItem,
        account_id: u32,
        access_token: &AccessToken,
        bytes: &[u8],
    ) -> impl Future<Output = trc::Result<Restored>> + Send;

    fn restore_file(
        &self,
        task: &TaskRestoreArchivedItem,
        account_id: u32,
        access_token: &AccessToken,
    ) -> impl Future<Output = trc::Result<Restored>> + Send;

    fn restore_script(
        &self,
        task: &TaskRestoreArchivedItem,
        account_id: u32,
        access_token: &AccessToken,
        bytes: &[u8],
    ) -> impl Future<Output = trc::Result<Restored>> + Send;
}

impl ArchiveRestore for Server {
    async fn try_restore_item(&self, task: &TaskRestoreArchivedItem) -> trc::Result<Outcome> {
        let account_id = task.account_id.document_id();
        let access_token = match self.access_token(account_id).await {
            Ok(access_token) => access_token.build(),
            Err(err) if err.matches(trc::EventType::Security(trc::SecurityEvent::Unauthorized)) => {
                return Ok(Outcome::Obsolete("Account no longer exists"));
            }
            Err(err) => return Err(err.caused_by(trc::location!())),
        };

        let bytes = match task.archived_item_type {
            ArchivedItemType::FileNode => Vec::new(),
            _ => match self
                .get_blob(task.blob_id.hash.as_slice(), 0..usize::MAX)
                .await?
            {
                Some(bytes) => bytes,
                None => return Ok(Outcome::Obsolete(ARCHIVED_BLOB_MISSING)),
            },
        };

        let restored = match task.archived_item_type {
            ArchivedItemType::Email => self.restore_email(task, &access_token, &bytes).await?,
            ArchivedItemType::CalendarEvent => {
                self.restore_event(task, account_id, &access_token, &bytes)
                    .await?
            }
            ArchivedItemType::ContactCard => {
                self.restore_card(task, account_id, &access_token, &bytes)
                    .await?
            }
            ArchivedItemType::FileNode => {
                self.restore_file(task, account_id, &access_token).await?
            }
            ArchivedItemType::SieveScript => {
                self.restore_script(task, account_id, &access_token, &bytes)
                    .await?
            }
        };

        Ok(match restored {
            Ok(()) => Outcome::done(),
            Err(outcome) => outcome,
        })
    }

    async fn released(&self, task: &TaskRestoreArchivedItem) -> trc::Result<Restored> {
        let mut batch = BatchBuilder::new();
        release_archive_link(&mut batch, task);
        self.store().write_batch(&mut batch).await?;
        Ok(Ok(()))
    }

    async fn restore_email(
        &self,
        task: &TaskRestoreArchivedItem,
        access_token: &AccessToken,
        bytes: &[u8],
    ) -> trc::Result<Restored> {
        match self
            .email_ingest(IngestEmail {
                raw_message: bytes,
                message: MessageParser::new().parse(bytes).as_ref(),
                blob_hash: Some(&task.blob_id.hash),
                access_token,
                mailbox_ids: vec![INBOX_ID],
                keywords: vec![],
                received_at: (task.created_at.timestamp() as u64).into(),
                source: IngestSource::Restore,
                metadata: None,
                session_id: 0,
            })
            .await
        {
            Ok(_) => self.released(task).await,
            Err(mut err)
                if err.matches(trc::EventType::MessageIngest(
                    trc::MessageIngestEvent::Error,
                )) =>
            {
                Ok(Err(Outcome::fatal(
                    err.take_value(trc::Key::Reason)
                        .and_then(|v| v.into_string())
                        .map_or_else(|| "Message ingestion failed".to_string(), Into::into),
                )))
            }
            Err(err) => Err(err.caused_by(trc::location!())),
        }
    }

    async fn restore_event(
        &self,
        task: &TaskRestoreArchivedItem,
        account_id: u32,
        access_token: &AccessToken,
        bytes: &[u8],
    ) -> trc::Result<Restored> {
        let Some(ical) = str::from_utf8(bytes)
            .ok()
            .and_then(|text| ICalendar::parse(text).ok())
        else {
            return Ok(Err(Outcome::fatal("Archived event is not valid iCalendar")));
        };
        let account_info = self.account_info(account_id).await?;
        let Some(calendar_id) = self
            .get_or_create_default_calendar(account_info.account(), account_info.account())
            .await?
        else {
            return Ok(Err(Outcome::fatal("No calendar available to restore into")));
        };
        let resources = self
            .fetch_groupware_resources(account_id, account_id, SyncCollection::Calendar)
            .await?;
        let writer = EventWriter::new(WriteContext {
            server: self,
            access_token,
            account_id,
            resources: &resources,
            account_info: &account_info,
        });
        let written = match writer.prepare_create(calendar_id, &ical).await {
            Ok(new) => {
                writer
                    .create_with(
                        new,
                        EventCreate {
                            name: DavName::new_with_rand_name(calendar_id).name,
                            ical,
                            size: None,
                            itip: ItipMode::Suppress,
                        },
                        CreateOptions {
                            attendee_limit: AttendeeLimit::Ignored,
                            ..Default::default()
                        },
                    )
                    .await
            }
            Err(err) => Err(err),
        };

        let reason = match written {
            Ok(_) => return self.released(task).await,
            Err(EventWriteError::Store(err)) => return fail_on_quota(err),
            Err(EventWriteError::UidConflict { .. }) => {
                "An event with the same UID already exists in the calendar"
            }
            Err(EventWriteError::UnsupportedComponent) => {
                "The calendar does not support the archived component type"
            }
            Err(EventWriteError::InvalidObject) => "Archived event is not a valid calendar object",
            Err(EventWriteError::TooManyRecipients) => "Archived event has too many recipients",
            Err(_) => "Event could not be restored",
        };
        Ok(Err(Outcome::fatal(reason)))
    }

    async fn restore_card(
        &self,
        task: &TaskRestoreArchivedItem,
        account_id: u32,
        access_token: &AccessToken,
        bytes: &[u8],
    ) -> trc::Result<Restored> {
        let Some(vcard) = str::from_utf8(bytes)
            .ok()
            .and_then(|text| VCard::parse(text).ok())
        else {
            return Ok(Err(Outcome::fatal("Archived contact is not valid vCard")));
        };
        let account_info = self.account_info(account_id).await?;
        let Some(addressbook_id) = self
            .get_or_create_default_addressbook(account_info.account(), account_info.account())
            .await?
        else {
            return Ok(Err(Outcome::fatal(
                "No address book available to restore into",
            )));
        };
        let resources = self
            .fetch_groupware_resources(account_id, account_id, SyncCollection::AddressBook)
            .await?;
        let writer = CardWriter {
            server: self,
            access_token,
            account_id,
            resources: &resources,
        };
        let written = match writer.prepare_create(addressbook_id) {
            Ok(new) => {
                writer
                    .create(
                        new,
                        CardCreate {
                            name: DavName::new_with_rand_name(addressbook_id).name,
                            vcard,
                            size: None,
                        },
                    )
                    .await
            }
            Err(err) => Err(err),
        };

        let reason = match written {
            Ok(_) => return self.released(task).await,
            Err(CardWriteError::Store(err)) => return fail_on_quota(err),
            Err(CardWriteError::UidConflict { .. }) => {
                "A contact with the same UID already exists in the address book"
            }
            Err(_) => "Contact could not be restored",
        };
        Ok(Err(Outcome::fatal(reason)))
    }

    async fn restore_file(
        &self,
        task: &TaskRestoreArchivedItem,
        account_id: u32,
        access_token: &AccessToken,
    ) -> trc::Result<Restored> {
        let Some(size) = self
            .store()
            .blob_link_size(
                &task.blob_id.hash,
                BlobClass::Reserved {
                    account_id,
                    expires: task.archived_until.timestamp() as u64,
                },
            )
            .await?
        else {
            return Ok(Err(Outcome::Obsolete(ARCHIVED_BLOB_MISSING)));
        };
        let Ok(size) = u32::try_from(size) else {
            return Ok(Err(Outcome::fatal("Archived file is too large")));
        };
        let account = self.account(account_id).await?;
        let resources = self
            .fetch_groupware_resources(account_id, account_id, SyncCollection::FileNode)
            .await?;
        if let Err(err) = self.assert_object_quota(&account, StorageQuota::MaxFiles, 1, || {
            resources.resources.count(false)
        }) {
            return fail_on_quota(err);
        }
        if let Err(err) = self
            .has_available_tenant_quota(&account, u64::from(size))
            .await
        {
            return fail_on_quota(err);
        }
        let Some(name) = restore_names(task.name.as_deref())
            .find(|name| resources.by_path(name).is_none())
            .map(Cow::into_owned)
        else {
            return Ok(Err(Outcome::fatal(
                "A file with the same name already exists in the root folder",
            )));
        };

        let node = FileNode {
            name,
            content: FileNodeContent::File(FileProperties {
                blob_hash: task.blob_id.hash.clone(),
                size,
                media_type: None,
                executable: false,
            }),
            created: task.created_at.timestamp(),
            ..Default::default()
        };
        let mut batch = BatchBuilder::new();
        let document_id = batch.reserve_document_id(account_id, Collection::FileNode);
        batch.with_account_id(account_id);
        self.limit_disk_quota(&mut batch, &account);
        release_archive_link(&mut batch, task);
        node.insert(
            access_token.changed_by(),
            account_id,
            document_id,
            ServerTimes {
                created: false,
                ..ServerTimes::ALL
            },
            &mut batch,
        )
        .caused_by(trc::location!())?;

        match self.commit_batch(batch).await {
            Ok(_) => Ok(Ok(())),
            Err(err) => fail_on_quota(err),
        }
    }

    async fn restore_script(
        &self,
        task: &TaskRestoreArchivedItem,
        account_id: u32,
        access_token: &AccessToken,
        bytes: &[u8],
    ) -> trc::Result<Restored> {
        let account = self.account(account_id).await?;
        if self
            .document_ids(account_id, Collection::SieveScript, SieveField::Name)
            .await?
            .len()
            >= u64::from(self.object_quota(account.object_quotas(), StorageQuota::MaxSieveScripts))
        {
            return Ok(Err(Outcome::fatal("Too many Sieve scripts")));
        }
        if let Err(err) = self
            .has_available_tenant_quota(&account, bytes.len() as u64)
            .await
        {
            return fail_on_quota(err);
        }
        let compiled = match self.core.sieve.untrusted_compiler.compile(bytes) {
            Ok(compiled) => compiled,
            Err(err) => {
                return Ok(Err(Outcome::fatal(format!(
                    "Archived Sieve script does not compile: {err}"
                ))));
            }
        };
        let mut restore_name = None;
        for name in restore_names(task.name.as_deref()) {
            if !is_managed_script(&name)
                && self
                    .document_ids_matching(
                        account_id,
                        Collection::SieveScript,
                        SieveField::Name,
                        name.to_lowercase().as_bytes(),
                    )
                    .await?
                    .is_empty()
            {
                restore_name = Some(name.into_owned());
                break;
            }
        }
        let Some(name) = restore_name else {
            return Ok(Err(Outcome::fatal(
                "A Sieve script with the same name already exists",
            )));
        };

        let script = SieveScript::new(name, task.blob_id.hash.clone())
            .with_size(bytes.len() as u32)
            .with_script(&compiled);
        let mut batch = BatchBuilder::new();
        let document_id = batch.reserve_document_id(account_id, Collection::SieveScript);
        batch.with_account_id(account_id);
        self.limit_disk_quota(&mut batch, &account);
        batch
            .with_collection(Collection::SieveScript)
            .create_document(document_id)
            .custom(
                ObjectIndexBuilder::<(), _>::new()
                    .with_changes(script)
                    .with_changed_by(access_token.changed_by()),
            )
            .caused_by(trc::location!())?;
        release_archive_link(&mut batch, task);

        match self.commit_batch(batch).await {
            Ok(_) => Ok(Ok(())),
            Err(err) => fail_on_quota(err),
        }
    }
}

fn release_archive_link(batch: &mut BatchBuilder, task: &TaskRestoreArchivedItem) {
    batch
        .with_account_id(task.account_id.document_id())
        .clear(BlobOp::Link {
            hash: task.blob_id.hash.clone(),
            to: BlobLink::Temporary {
                until: task.archived_until.timestamp() as u64,
            },
        });
}

fn restore_names(name: Option<&str>) -> impl Iterator<Item = Cow<'_, str>> {
    let name = name
        .filter(|name| !name.is_empty())
        .unwrap_or(DEFAULT_RESTORE_NAME);
    let (stem, extension) = match name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => (stem, Some(extension)),
        _ => (name, None),
    };
    iter::once(Cow::Borrowed(name)).chain((1..=MAX_RESTORE_SUFFIX).map(move |suffix| {
        Cow::Owned(match extension {
            Some(extension) => format!("{stem} ({suffix}).{extension}"),
            None => format!("{stem} ({suffix})"),
        })
    }))
}

fn fail_on_quota(err: trc::Error) -> trc::Result<Restored> {
    if matches!(
        err.event_type(),
        EventType::Limit(LimitEvent::Quota | LimitEvent::TenantQuota)
    ) {
        Ok(Err(Outcome::fatal("Quota exceeded")))
    } else {
        Err(err.caused_by(trc::location!()))
    }
}
