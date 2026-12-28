/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::changes::{page::UpdatedProperties, target::LoggedObject};
use jmap_proto::{
    method::{PropertyWrapper, changes::ChangesResponse},
    object::{
        JmapObject, NullObject,
        addressbook::AddressBook,
        calendar::Calendar,
        calendar_event::CalendarEvent,
        calendar_event_notification::CalendarEventNotification,
        contact::ContactCard,
        email::Email,
        email_submission::EmailSubmission,
        file_node::{FileNode, FileNodeProperty},
        identity::Identity,
        mailbox::{Mailbox, MailboxProperty},
        metadata::{MetadataProperty, MetadataRoot},
        share_notification::ShareNotification,
        thread::Thread,
    },
    response::ResponseMethod,
};

pub struct LoggedChanges {
    pub response: ChangesResponse<NullObject>,
    pub object: LoggedObject,
    pub updated_properties: Option<UpdatedProperties>,
}

impl LoggedChanges {
    fn typed<T: JmapObject>(self) -> ChangesResponse<T> {
        self.response.into_typed(None)
    }

    fn typed_with_properties<T>(self, counts: &[T::Property]) -> ChangesResponse<T>
    where
        T: JmapObject,
        T::Property: MetadataProperty,
    {
        let updated_properties = self.updated_properties.map(|updated| {
            let mut names = Vec::with_capacity(counts.len() + 2);
            if updated.has_counts() {
                names.extend(counts.iter().cloned().map(PropertyWrapper::from));
            }
            if updated.has_metadata() {
                names.push(T::Property::from_metadata_root(MetadataRoot::Shared).into());
            }
            if updated.has_private_metadata() {
                names.push(T::Property::from_metadata_root(MetadataRoot::Private).into());
            }
            names
        });
        self.response.into_typed(updated_properties)
    }

    fn typed_file_nodes(self) -> ChangesResponse<FileNode> {
        let has_changed = self
            .updated_properties
            .is_some_and(|updated| updated.has_metadata());
        let mut response = self.typed_with_properties::<FileNode>(&[]);
        if has_changed && let Some(names) = &mut response.updated_properties {
            names.push(FileNodeProperty::Changed.into());
        }
        response
    }
}

impl From<LoggedChanges> for ResponseMethod<'static> {
    fn from(changes: LoggedChanges) -> Self {
        match changes.object {
            LoggedObject::Email => changes.typed_with_properties::<Email>(&[]).into(),
            LoggedObject::Mailbox => changes
                .typed_with_properties::<Mailbox>(&[
                    MailboxProperty::TotalEmails,
                    MailboxProperty::UnreadEmails,
                    MailboxProperty::TotalThreads,
                    MailboxProperty::UnreadThreads,
                ])
                .into(),
            LoggedObject::Thread => changes.typed::<Thread>().into(),
            LoggedObject::Identity => changes.typed::<Identity>().into(),
            LoggedObject::EmailSubmission => changes.typed::<EmailSubmission>().into(),
            LoggedObject::AddressBook => changes.typed_with_properties::<AddressBook>(&[]).into(),
            LoggedObject::ContactCard => changes.typed_with_properties::<ContactCard>(&[]).into(),
            LoggedObject::FileNode => changes.typed_file_nodes().into(),
            LoggedObject::Calendar => changes.typed_with_properties::<Calendar>(&[]).into(),
            LoggedObject::CalendarEvent => {
                changes.typed_with_properties::<CalendarEvent>(&[]).into()
            }
            LoggedObject::CalendarEventNotification => {
                changes.typed::<CalendarEventNotification>().into()
            }
            LoggedObject::ShareNotification => changes.typed::<ShareNotification>().into(),
        }
    }
}
