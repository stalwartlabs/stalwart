/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    config::mailstore::limits::{EmailLimits, MAX_HEADER_ENTRIES, MAX_HEADER_SIZE},
    gateway::config::GatewayConfig,
    storage::ObjectQuota,
};
use ahash::{AHashMap, AHashSet};
use nlp::language::Language;
use registry::{
    schema::{
        enums::{SearchCalendarField, SearchContactField, SearchEmailField, StorageQuota},
        prelude::ObjectType,
        structs::{
            AddressBook, Authentication, BackupTarget, Calendar, DataRetention, Domain, Email,
            Encryption, FileStorage, Jmap, Search, SieveUserInterpreter, SystemSettings,
        },
    },
    types::EnumImpl,
};
use std::{sync::Arc, time::Duration};
use store::{
    registry::bootstrap::Bootstrap,
    search::{
        CalendarSearchField, ContactSearchField, EmailSearchField, FileSearchField, SearchField,
    },
    write::SearchIndex,
};
use types::special_use::SpecialUse;
use utils::cron::SimpleCron;

#[derive(Clone)]
pub struct EmailConfig {
    pub default_language: Language,
    pub default_domain_id: u32,
    pub default_domain_name: String,

    pub mailbox_max_depth: usize,
    pub mailbox_name_max_len: usize,
    pub limits: EmailLimits,

    pub mail_attachments_max_size: usize,
    pub mail_max_size: usize,
    pub mail_autoexpunge_after: Option<u64>,
    pub email_submission_autoexpunge_after: Option<u64>,

    pub changes_max_history: Option<usize>,
    pub share_notification_max_history: Option<Duration>,

    pub sieve_max_script_name: usize,

    pub default_folders: Vec<DefaultFolder>,
    pub shared_folder: String,

    pub encrypt: bool,
    pub gateway: Option<Arc<GatewayConfig>>,

    pub index_batch_size: usize,
    pub index_concurrency: usize,
    pub index_fields: AHashMap<SearchIndex, AHashSet<SearchField>>,
    pub extract_limits: ExtractLimits,

    pub max_objects: ObjectQuota,

    pub account_purge_frequency: SimpleCron,
    pub data_purge_frequency: SimpleCron,
    pub blob_purge_frequency: SimpleCron,
    pub backup_frequency: SimpleCron,
    pub backup_enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtractLimits {
    pub max_document_size: usize,
    pub max_text_size: usize,
    pub max_decompressed_size: u64,
    pub max_part_size: u64,
    pub max_parts: usize,
    pub max_archive_entries: usize,
    pub max_pdf_objects: usize,
    pub max_rtf_depth: usize,
}

#[derive(Clone, Debug)]
pub struct DefaultFolder {
    pub name: String,
    pub aliases: Vec<String>,
    pub special_use: SpecialUse,
    pub subscribe: bool,
    pub create: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidMailboxName {
    TooLong,
    ControlCharacter,
}

impl InvalidMailboxName {
    pub const fn description(&self) -> &'static str {
        match self {
            InvalidMailboxName::TooLong => "Mailbox name is too long.",
            InvalidMailboxName::ControlCharacter => {
                "Mailbox name cannot contain control characters."
            }
        }
    }
}

impl EmailConfig {
    pub fn validate_mailbox_name(&self, name: &str) -> Result<(), InvalidMailboxName> {
        if name.len() > self.mailbox_name_max_len {
            Err(InvalidMailboxName::TooLong)
        } else if name.chars().any(char::is_control) {
            Err(InvalidMailboxName::ControlCharacter)
        } else {
            Ok(())
        }
    }

    #[inline(always)]
    pub fn gateway_outbound_enabled(&self) -> bool {
        self.gateway
            .as_ref()
            .is_some_and(|gateway| gateway.outbound_enabled)
    }

    pub async fn parse(bp: &mut Bootstrap) -> Self {
        let email = bp.setting_infallible::<Email>().await;
        let encryption = bp.setting_infallible::<Encryption>().await;
        let gateway = GatewayConfig::parse(bp, &encryption);
        let dr = bp.setting_infallible::<DataRetention>().await;
        let sieve = bp.setting_infallible::<SieveUserInterpreter>().await;
        let search = bp.setting_infallible::<Search>().await;
        let jmap = bp.setting_infallible::<Jmap>().await;
        let file = bp.setting_infallible::<FileStorage>().await;
        let calendar = bp.setting_infallible::<Calendar>().await;
        let address_book = bp.setting_infallible::<AddressBook>().await;
        let system = bp.setting_infallible::<SystemSettings>().await;
        let auth = bp.setting_infallible::<Authentication>().await;

        // Obtain default domain name
        let default_domain_name = if system.default_domain_id.is_valid()
            && let Some(default_domain) =
                bp.get_infallible::<Domain>(system.default_domain_id).await
        {
            default_domain.name
        } else {
            if system.default_domain_id.is_valid() {
                bp.build_error(
                    ObjectType::SystemSettings.singleton(),
                    format!(
                        "Default domain with ID {} not found",
                        system.default_domain_id
                    ),
                );
            }
            "localhost.local".to_string()
        };

        // Parse default object quotas
        let mut max_objects = ObjectQuota::default();
        for (item, max) in [
            (StorageQuota::MaxEmails, email.max_messages),
            (StorageQuota::MaxMailboxes, email.max_mailboxes),
            (StorageQuota::MaxSieveScripts, sieve.max_scripts),
            (StorageQuota::MaxEmailIdentities, email.max_identities),
            (StorageQuota::MaxEmailSubmissions, email.max_submissions),
            (StorageQuota::MaxAppPasswords, auth.max_app_passwords),
            (StorageQuota::MaxApiKeys, auth.max_api_keys),
            (StorageQuota::MaxPasskeys, auth.max_passkeys),
            (StorageQuota::MaxPublicKeys, email.max_public_keys),
            (StorageQuota::MaxPushSubscriptions, jmap.max_subscriptions),
            (StorageQuota::MaxCalendars, calendar.max_calendars),
            (StorageQuota::MaxCalendarEvents, calendar.max_events),
            (
                StorageQuota::MaxParticipantIdentities,
                calendar.max_participant_identities,
            ),
            (
                StorageQuota::MaxCalendarEventNotifications,
                calendar.max_event_notifications,
            ),
            (
                StorageQuota::MaxAddressBooks,
                address_book.max_address_books,
            ),
            (StorageQuota::MaxContactCards, address_book.max_contacts),
            (StorageQuota::MaxFiles, file.max_files),
            (StorageQuota::MaxFolders, file.max_folders),
            (StorageQuota::MaxBookingPages, calendar.max_booking_pages),
            (StorageQuota::MaxPolls, calendar.max_polls),
            (StorageQuota::MaxCalendarLinks, calendar.max_calendar_links),
        ] {
            if let Some(max) = max {
                max_objects.set(item, max as u32);
            }
        }
        if let Some(max) = email.max_masked_addresses {
            max_objects.set(StorageQuota::MaxMaskedAddresses, max as u32);
        }

        // Parse default folders
        let mut default_folders = Vec::new();
        let mut shared_folder = "Shared Folders".to_string();
        for (special_use, folder) in email.default_folders {
            let special_use = match special_use {
                registry::schema::enums::SpecialUse::Inbox => SpecialUse::Inbox,
                registry::schema::enums::SpecialUse::Trash => SpecialUse::Trash,
                registry::schema::enums::SpecialUse::Junk => SpecialUse::Junk,
                registry::schema::enums::SpecialUse::Drafts => SpecialUse::Drafts,
                registry::schema::enums::SpecialUse::Archive => SpecialUse::Archive,
                registry::schema::enums::SpecialUse::Sent => SpecialUse::Sent,
                registry::schema::enums::SpecialUse::Important => SpecialUse::Important,
                registry::schema::enums::SpecialUse::Memos => SpecialUse::Memos,
                registry::schema::enums::SpecialUse::Scheduled => SpecialUse::Scheduled,
                registry::schema::enums::SpecialUse::Snoozed => SpecialUse::Snoozed,
                registry::schema::enums::SpecialUse::Shared => {
                    shared_folder = folder.name;
                    continue;
                }
            };
            default_folders.push(DefaultFolder {
                name: folder.name,
                aliases: folder.aliases.into_inner(),
                special_use,
                subscribe: folder.subscribe,
                create: folder.create
                    || matches!(
                        special_use,
                        SpecialUse::Inbox | SpecialUse::Trash | SpecialUse::Junk
                    ),
            });
        }
        for (special_use, name) in [
            (SpecialUse::Inbox, "Inbox"),
            (SpecialUse::Trash, "Deleted Items"),
            (SpecialUse::Junk, "Junk Mail"),
            (SpecialUse::Drafts, "Drafts"),
            (SpecialUse::Sent, "Sent Items"),
        ] {
            if !default_folders.iter().any(|f| f.special_use == special_use) {
                default_folders.push(DefaultFolder {
                    name: name.to_string(),
                    aliases: Vec::new(),
                    special_use,
                    subscribe: true,
                    create: true,
                });
            }
        }

        // Search Index settings
        let mut index_fields = AHashMap::new();
        if search.index_email {
            index_fields.insert(
                SearchIndex::Email,
                search
                    .index_email_fields
                    .into_iter()
                    .map(|field| {
                        SearchField::Email(match field {
                            SearchEmailField::From => EmailSearchField::From,
                            SearchEmailField::To => EmailSearchField::To,
                            SearchEmailField::Cc => EmailSearchField::Cc,
                            SearchEmailField::Bcc => EmailSearchField::Bcc,
                            SearchEmailField::Subject => EmailSearchField::Subject,
                            SearchEmailField::Body => EmailSearchField::Body,
                            SearchEmailField::Attachment => EmailSearchField::Attachment,
                            SearchEmailField::Headers => EmailSearchField::Headers,
                        })
                    })
                    .collect(),
            );
        }
        if search.index_contacts {
            index_fields.insert(
                SearchIndex::Contacts,
                search
                    .index_contact_fields
                    .into_iter()
                    .map(|field| {
                        SearchField::Contact(match field {
                            SearchContactField::Member => ContactSearchField::Member,
                            SearchContactField::Kind => ContactSearchField::Kind,
                            SearchContactField::Name => ContactSearchField::Name,
                            SearchContactField::Nickname => ContactSearchField::Nickname,
                            SearchContactField::Organization => ContactSearchField::Organization,
                            SearchContactField::Email => ContactSearchField::Email,
                            SearchContactField::Phone => ContactSearchField::Phone,
                            SearchContactField::OnlineService => ContactSearchField::OnlineService,
                            SearchContactField::Address => ContactSearchField::Address,
                            SearchContactField::Note => ContactSearchField::Note,
                        })
                    })
                    .collect(),
            );
        }
        if search.index_files {
            index_fields.insert(
                SearchIndex::File,
                AHashSet::from_iter([SearchField::File(FileSearchField::Content)]),
            );
        }
        if search.index_calendar {
            index_fields.insert(
                SearchIndex::Calendar,
                search
                    .index_calendar_fields
                    .into_iter()
                    .map(|field| {
                        SearchField::Calendar(match field {
                            SearchCalendarField::Title => CalendarSearchField::Title,
                            SearchCalendarField::Description => CalendarSearchField::Description,
                            SearchCalendarField::Location => CalendarSearchField::Location,
                            SearchCalendarField::Owner => CalendarSearchField::Owner,
                            SearchCalendarField::Attendee => CalendarSearchField::Attendee,
                        })
                    })
                    .collect(),
            );
        }
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if search.index_telemetry {
            index_fields.insert(SearchIndex::Tracing, AHashSet::new());
        }
        // SPDX-SnippetEnd

        let header_count = (email.max_header_count as usize).min(MAX_HEADER_ENTRIES);
        if header_count < email.max_header_count as usize {
            bp.build_warning(
                ObjectType::Email.singleton(),
                format!(
                    "maxHeaderCount {} exceeds the supported maximum, using {header_count}",
                    email.max_header_count
                ),
            );
        }
        let header_size = (email.max_header_size as usize).min(MAX_HEADER_SIZE);
        if header_size < email.max_header_size as usize {
            bp.build_warning(
                ObjectType::Email.singleton(),
                format!(
                    "maxHeaderSize {} exceeds the supported maximum, using {header_size}",
                    email.max_header_size
                ),
            );
        }

        EmailConfig {
            default_language: Language::from_iso_639(search.default_language.as_str())
                .unwrap_or(Language::English),
            mailbox_max_depth: email.max_mailbox_depth as usize,
            mailbox_name_max_len: email.max_mailbox_name_length as usize,
            limits: EmailLimits {
                mailboxes_per_email: email.max_mailboxes_per_email as usize,
                keywords_per_email: email.max_flags_per_email as usize,
                keyword_length: email.max_flag_length as usize,
                header_count,
                header_size,
            },
            mail_attachments_max_size: email.max_attachment_size as usize,
            mail_max_size: email.max_message_size as usize,
            mail_autoexpunge_after: dr.expunge_trash_after.map(|d| d.into_inner().as_secs()),
            email_submission_autoexpunge_after: dr
                .expunge_submissions_after
                .map(|d| d.into_inner().as_secs()),
            changes_max_history: dr.max_changes_history.map(|v| v as usize),
            share_notification_max_history: dr.expunge_share_notify_after.map(|v| v.into_inner()),
            sieve_max_script_name: sieve.max_script_name_length as usize,
            encrypt: encryption.at_rest_enable,
            gateway,
            index_batch_size: std::cmp::max(search.index_batch_size as usize, 1),
            index_concurrency: std::cmp::max(search.max_concurrent_index_tasks as usize, 1),
            index_fields,
            extract_limits: ExtractLimits {
                max_document_size: search.max_extract_document_size as usize,
                max_text_size: search.max_extract_text_size as usize,
                max_decompressed_size: search.max_extract_decompressed_size,
                max_part_size: search.max_extract_part_size,
                max_parts: search.max_extract_parts as usize,
                max_archive_entries: search.max_extract_archive_entries as usize,
                max_pdf_objects: search.max_extract_pdf_objects as usize,
                max_rtf_depth: search.max_extract_rtf_depth as usize,
            },
            max_objects,
            default_folders,
            shared_folder,
            account_purge_frequency: dr.expunge_schedule.into(),
            data_purge_frequency: dr.data_cleanup_schedule.into(),
            blob_purge_frequency: dr.blob_cleanup_schedule.into(),
            backup_frequency: dr.backup_schedule.into(),
            backup_enabled: !matches!(dr.backup_target, BackupTarget::Disabled),
            default_domain_id: system.default_domain_id.id() as u32,
            default_domain_name,
        }
    }
}
