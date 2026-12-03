/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    config::{
        mailstore::jmap::{BLOB_MAX_DATA_SOURCES, JmapConfig},
        metadata::MetadataConfig,
    },
    storage::dav::{
        FORBIDDEN_FILE_NAME_CHARS, FORBIDDEN_FILE_NODE_NAMES, MAX_DAV_FILE_NAME_LEN,
        MAX_FILE_NODE_DEPTH,
    },
};
use ahash::AHashSet;
use calcard::icalendar::ICalendarDuration;
use jmap_proto::{
    object::{
        email::EmailComparator,
        file_node::{FileNodeComparator, FileNodeNodeType},
    },
    request::capability::{
        BlobCapabilities, CalendarCapabilities, Capabilities, Capability, ContactsCapabilities,
        CoreCapabilities, DataTypeMetadataInfo, EmptyCapabilities, FileNodeCapabilities,
        MailCapabilities, MetadataCapabilities, PrincipalAvailabilityCapabilities,
        PrincipalCapabilities, SieveAccountCapabilities, SieveSessionCapabilities,
        SubmissionCapabilities, WebPushCapabilities,
    },
    types::date::UTCDate,
};
use registry::{
    schema::structs::{AddressBook, Calendar, Email, SieveUserInterpreter},
    types::EnumImpl,
};
use store::registry::bootstrap::Bootstrap;
use types::{
    metadata::{NamespaceScope, REGISTERED_NAMESPACES},
    type_state::DataType,
};
use utils::map::vec_map::VecMap;

impl JmapConfig {
    pub async fn add_capabilities(&mut self, bp: &mut Bootstrap, metadata: &MetadataConfig) {
        // Add core capabilities
        self.capabilities.session.append(
            Capability::Core,
            Capabilities::Core(CoreCapabilities {
                max_size_upload: self.upload_max_size as u64,
                max_concurrent_upload: self.upload_max_concurrent.unwrap_or(u32::MAX as u64),
                max_size_request: self.request_max_size as u64,
                max_concurrent_requests: self.request_max_concurrent.unwrap_or(u32::MAX as u64),
                max_calls_in_request: self.request_max_calls as u64,
                max_objects_in_get: self.get_max_objects as u64,
                max_objects_in_set: self.set_max_objects as u64,
                collation_algorithms: vec![
                    "i;ascii-numeric".to_string(),
                    "i;ascii-casemap".to_string(),
                    "i;unicode-casemap".to_string(),
                ],
            }),
        );

        // Add email capabilities
        let email = bp.setting_infallible::<Email>().await;
        self.capabilities.session.append(
            Capability::Mail,
            Capabilities::Empty(EmptyCapabilities::default()),
        );
        self.capabilities.session.append(
            Capability::MailShare,
            Capabilities::Empty(EmptyCapabilities::default()),
        );
        self.capabilities.account.insert(
            Capability::Mail,
            Capabilities::Mail(MailCapabilities {
                max_mailboxes_per_email: email.max_mailboxes_per_email.into(),
                max_mailbox_depth: email.max_mailbox_depth,
                max_size_mailbox_name: email.max_mailbox_name_length,
                max_size_attachments_per_email: email.max_attachment_size,
                email_query_sort_options: vec![
                    EmailComparator::ReceivedAt,
                    EmailComparator::Size,
                    EmailComparator::From,
                    EmailComparator::To,
                    EmailComparator::Subject,
                    EmailComparator::SentAt,
                    EmailComparator::HasKeyword(Default::default()),
                    EmailComparator::AllInThreadHaveKeyword(Default::default()),
                    EmailComparator::SomeInThreadHaveKeyword(Default::default()),
                ],
                may_create_top_level_mailbox: true,
            }),
        );

        // Add calendar capabilities
        let calendar = bp.setting_infallible::<Calendar>().await;
        self.capabilities.session.append(
            Capability::Calendars,
            Capabilities::Empty(EmptyCapabilities::default()),
        );
        self.capabilities.account.insert(
            Capability::Calendars,
            Capabilities::Calendar(CalendarCapabilities {
                max_calendars_per_event: calendar.max_calendars_per_event.into(),
                min_date_time: UTCDate {
                    year: 1,
                    month: 1,
                    day: 1,
                    hour: 0,
                    minute: 0,
                    second: 0,
                    tz_before_gmt: false,
                    tz_hour: 0,
                    tz_minute: 0,
                },
                max_date_time: UTCDate {
                    year: 9999,
                    month: 12,
                    day: 31,
                    hour: 23,
                    minute: 59,
                    second: 59,
                    tz_before_gmt: false,
                    tz_hour: 0,
                    tz_minute: 0,
                },
                max_expanded_query_duration: ICalendarDuration::from_seconds(
                    calendar.max_expanded_query_duration.into_inner().as_secs() as i64,
                )
                .to_string(),
                max_participants_per_event: calendar.max_attendees.into(),
                may_create_calendar: true,
            }),
        );

        self.capabilities.session.append(
            Capability::CalendarsParse,
            Capabilities::Empty(EmptyCapabilities::default()),
        );
        self.capabilities.account.insert(
            Capability::CalendarsParse,
            Capabilities::Empty(EmptyCapabilities::default()),
        );

        // Add contacts capabilities
        let address_book = bp.setting_infallible::<AddressBook>().await;
        self.capabilities.session.append(
            Capability::Contacts,
            Capabilities::Empty(EmptyCapabilities::default()),
        );
        self.capabilities.account.insert(
            Capability::Contacts,
            Capabilities::Contacts(ContactsCapabilities {
                max_address_books_per_card: address_book.max_address_books_per_card.into(),
                may_create_address_book: true,
            }),
        );
        self.capabilities.session.append(
            Capability::ContactsParse,
            Capabilities::Empty(EmptyCapabilities::default()),
        );
        self.capabilities.account.insert(
            Capability::ContactsParse,
            Capabilities::Empty(EmptyCapabilities::default()),
        );

        // Add file node capabilities
        self.capabilities.session.append(
            Capability::FileNode,
            Capabilities::Empty(EmptyCapabilities::default()),
        );
        self.capabilities.account.insert(
            Capability::FileNode,
            Capabilities::FileNode(FileNodeCapabilities {
                max_file_node_depth: Some(MAX_FILE_NODE_DEPTH as u64),
                max_size_file_node_name: MAX_DAV_FILE_NAME_LEN as u64,
                forbidden_name_chars: Some(FORBIDDEN_FILE_NAME_CHARS.to_string()),
                forbidden_node_names: Some(
                    FORBIDDEN_FILE_NODE_NAMES
                        .iter()
                        .map(|name| name.to_string())
                        .collect(),
                ),
                file_node_query_sort_options: vec![
                    FileNodeComparator::Name,
                    FileNodeComparator::Size,
                    FileNodeComparator::Created,
                    FileNodeComparator::Modified,
                    FileNodeComparator::MediaType,
                    FileNodeComparator::NodeType,
                    FileNodeComparator::Tree,
                ],
                supported_node_types: &[
                    FileNodeNodeType::Directory,
                    FileNodeNodeType::File,
                    FileNodeNodeType::SymLink,
                ],
                may_create_top_level_file_node: true,
                case_insensitive_names: false,
                web_trash_url: None,
                web_url_template: None,
                web_write_url_template: None,
            }),
        );

        // Add principal capabilities
        self.capabilities.session.append(
            Capability::Principals,
            Capabilities::Empty(EmptyCapabilities::default()),
        );
        self.capabilities.account.insert(
            Capability::Principals,
            Capabilities::Principals(PrincipalCapabilities {
                current_user_principal_id: None,
            }),
        );
        self.capabilities.session.append(
            Capability::PrincipalsAvailability,
            Capabilities::Empty(EmptyCapabilities::default()),
        );
        self.capabilities.account.insert(
            Capability::PrincipalsAvailability,
            Capabilities::PrincipalsAvailability(PrincipalAvailabilityCapabilities {
                max_availability_duration: ICalendarDuration::from_seconds(
                    calendar.max_availability_duration.into_inner().as_secs() as i64,
                )
                .to_string(),
            }),
        );

        // Add submission capabilities
        self.capabilities.session.append(
            Capability::Submission,
            Capabilities::Empty(EmptyCapabilities::default()),
        );
        self.capabilities.account.insert(
            Capability::Submission,
            Capabilities::Submission(SubmissionCapabilities {
                max_delayed_send: 86400 * 30,
                submission_extensions: VecMap::from_iter([
                    ("FUTURERELEASE".to_string(), Vec::new()),
                    ("SIZE".to_string(), Vec::new()),
                    ("DSN".to_string(), Vec::new()),
                    ("DELIVERYBY".to_string(), Vec::new()),
                    ("MT-PRIORITY".to_string(), vec!["MIXER".to_string()]),
                    ("REQUIRETLS".to_string(), vec![]),
                ]),
            }),
        );

        self.capabilities.session.append(
            Capability::Mdn,
            Capabilities::Empty(EmptyCapabilities::default()),
        );
        self.capabilities.account.insert(
            Capability::Mdn,
            Capabilities::Empty(EmptyCapabilities::default()),
        );

        // Add vacation response capabilities
        self.capabilities.session.append(
            Capability::VacationResponse,
            Capabilities::Empty(EmptyCapabilities::default()),
        );
        self.capabilities.account.insert(
            Capability::VacationResponse,
            Capabilities::Empty(EmptyCapabilities::default()),
        );

        // Add Sieve capabilities
        let sieve = bp.setting_infallible::<SieveUserInterpreter>().await;
        let disabled_capabilities = sieve
            .disable_capabilities
            .into_iter()
            .map(|v| v.as_str())
            .collect::<AHashSet<&str>>();
        let mut extensions = sieve::compiler::grammar::Capability::all()
            .iter()
            .filter(|c| !matches!(c, sieve::compiler::grammar::Capability::ImapSieve))
            .map(|c| c.to_string())
            .filter(|c| !disabled_capabilities.contains(c.as_str()))
            .collect::<Vec<String>>();
        extensions.sort_unstable();

        self.capabilities.session.append(
            Capability::Sieve,
            Capabilities::SieveSession(SieveSessionCapabilities::default()),
        );
        self.capabilities.account.insert(
            Capability::Sieve,
            Capabilities::SieveAccount(SieveAccountCapabilities {
                max_script_name: sieve.max_script_name_length as u64,
                max_script_size: sieve.max_script_size,
                max_scripts: sieve.max_scripts.unwrap_or(u32::MAX as u64),
                max_redirects: sieve.max_redirects,
                extensions,
                notification_methods: if !sieve.allowed_notify_uris.is_empty() {
                    sieve.allowed_notify_uris.into_inner().into()
                } else {
                    None
                },
                ext_lists: None,
            }),
        );

        // Add Blob capabilities
        self.capabilities.session.append(
            Capability::Blob,
            Capabilities::Empty(EmptyCapabilities::default()),
        );
        self.capabilities.account.insert(
            Capability::Blob,
            Capabilities::Blob(BlobCapabilities {
                max_size_blob_set: self.upload_max_size as u64,
                max_data_sources: BLOB_MAX_DATA_SOURCES as u64,
                supported_type_names: vec![
                    DataType::Email,
                    DataType::Thread,
                    DataType::SieveScript,
                    DataType::CalendarEvent,
                    DataType::ContactCard,
                ],
                supported_digest_algorithms: vec!["sha", "sha-256", "sha-512"],
            }),
        );

        // Add Quota capabilities
        self.capabilities.session.append(
            Capability::Quota,
            Capabilities::Empty(EmptyCapabilities::default()),
        );
        self.capabilities.account.insert(
            Capability::Quota,
            Capabilities::Empty(EmptyCapabilities::default()),
        );

        // Add Email Delivery Push capabilities
        self.capabilities.session.append(
            Capability::EmailPush,
            Capabilities::Empty(EmptyCapabilities::default()),
        );
        self.capabilities.account.insert(
            Capability::EmailPush,
            Capabilities::Empty(EmptyCapabilities::default()),
        );

        let mut data_types = metadata
            .data_types
            .map(|data_type| {
                (
                    data_type,
                    DataTypeMetadataInfo {
                        namespaces: REGISTERED_NAMESPACES
                            .iter()
                            .filter(|namespace| {
                                namespace.is_advertised()
                                    && namespace.data_types.contains(&data_type)
                                    && (metadata.private_metadata
                                        || namespace.scope != NamespaceScope::PrivateMetadata)
                            })
                            .map(|namespace| namespace.name)
                            .collect(),
                        supports_vendor_namespaces: metadata.vendor_namespaces,
                        supports_private: metadata.private_metadata,
                        max_depth: metadata.max_depth,
                    },
                )
            })
            .filter(|(_, info)| info.supports_vendor_namespaces || !info.namespaces.is_empty())
            .collect::<VecMap<_, _>>();
        if !data_types.is_empty() {
            data_types.sort_unstable_by_key();
            self.capabilities.session.append(
                Capability::Metadata,
                Capabilities::Empty(EmptyCapabilities::default()),
            );
            self.capabilities.account.insert(
                Capability::Metadata,
                Capabilities::Metadata(MetadataCapabilities { data_types }),
            );
        }

        // Add Web Push VAPID capabilities
        if let Some(application_server_key) = self
            .vapid
            .as_ref()
            .map(|vapid| vapid.public_key().to_string())
        {
            self.capabilities.session.append(
                Capability::WebPushVapid,
                Capabilities::WebPush(WebPushCapabilities {
                    application_server_key,
                }),
            );
        }
    }
}
