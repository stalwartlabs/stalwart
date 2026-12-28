/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::file::get::{date_value, my_rights};
use common::storage::dav::FILE_DEFAULT_MEDIA_TYPE;
use groupware::file::FileNode;
use jmap_proto::object::file_node::{FileNodeProperty, FileNodeValue};
use jmap_tools::{Key, Map, Value};
use std::borrow::Cow;
use types::{acl::Acl, media_type::media_type_essence};
use utils::map::bitmap::Bitmap;

type NodeValues = Map<'static, FileNodeProperty, FileNodeValue>;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct ServerSetProperties {
    pub(super) media_type: bool,
    pub(super) executable: bool,
    pub(super) created: bool,
    pub(super) modified: bool,
    pub(super) accessed: bool,
    pub(super) subscribed: bool,
    pub(super) role: bool,
    pub(super) shares: bool,
}

impl ServerSetProperties {
    pub(super) fn for_created(
        self,
        node: &FileNode,
        rights: Option<Bitmap<Acl>>,
        renamed: bool,
    ) -> NodeValues {
        let mut values = Map::with_capacity(12);
        if renamed {
            Self::insert_name(node, &mut values);
        }
        Self::insert_size(node, &mut values);
        self.insert_into(node, &mut values);
        values.insert_unchecked(
            Key::Property(FileNodeProperty::Changed),
            date_value(Some(node.changed)),
        );
        if node.is_directory() {
            values.insert_unchecked(Key::Property(FileNodeProperty::MyRights), my_rights(rights));
        }
        values
    }

    pub(super) fn for_updated(
        self,
        node: &FileNode,
        is_readable: bool,
        renamed: bool,
        reports_size: bool,
    ) -> NodeValues {
        let mut values = Map::with_capacity(3);
        if is_readable {
            values.insert_unchecked(
                Key::Property(FileNodeProperty::Changed),
                date_value(Some(node.changed)),
            );
        }
        if renamed {
            Self::insert_name(node, &mut values);
        }
        if reports_size {
            Self::insert_size(node, &mut values);
        }
        self.insert_into(node, &mut values);
        values
    }

    pub(super) fn for_unchanged(
        self,
        node: &FileNode,
    ) -> Option<Value<'static, FileNodeProperty, FileNodeValue>> {
        (self != Self::default()).then(|| {
            let mut values = Map::with_capacity(2);
            self.insert_into(node, &mut values);
            Value::Object(values)
        })
    }

    fn insert_into(self, node: &FileNode, values: &mut NodeValues) {
        if let Some(file) = node.file() {
            if self.media_type {
                let media_type = file
                    .media_type
                    .as_deref()
                    .and_then(media_type_essence)
                    .map_or(Cow::Borrowed(FILE_DEFAULT_MEDIA_TYPE), |essence| {
                        Cow::Owned(essence.into_owned())
                    });
                values.insert_unchecked(
                    Key::Property(FileNodeProperty::MediaType),
                    Value::Str(media_type),
                );
            }
            if self.executable {
                values.insert_unchecked(
                    Key::Property(FileNodeProperty::Executable),
                    Value::Bool(file.executable),
                );
            }
        }
        for (is_server_set, property, timestamp) in [
            (self.created, FileNodeProperty::Created, node.created),
            (self.modified, FileNodeProperty::Modified, node.modified),
            (self.accessed, FileNodeProperty::Accessed, node.accessed),
        ] {
            if is_server_set {
                values.insert_unchecked(Key::Property(property), date_value(Some(timestamp)));
            }
        }
        if self.subscribed {
            values.insert_unchecked(
                Key::Property(FileNodeProperty::IsSubscribed),
                Value::Bool(true),
            );
        }
        for (is_server_set, property) in [
            (self.role, FileNodeProperty::Role),
            (self.shares, FileNodeProperty::ShareWith),
        ] {
            if is_server_set {
                values.insert_unchecked(Key::Property(property), Value::Null);
            }
        }
    }

    fn insert_name(node: &FileNode, values: &mut NodeValues) {
        values.insert_unchecked(
            Key::Property(FileNodeProperty::Name),
            Value::Str(Cow::Owned(node.name.clone())),
        );
    }

    fn insert_size(node: &FileNode, values: &mut NodeValues) {
        if let Some(file) = node.file() {
            values.insert_unchecked(
                Key::Property(FileNodeProperty::Size),
                Value::Number(file.size.into()),
            );
        }
    }
}
