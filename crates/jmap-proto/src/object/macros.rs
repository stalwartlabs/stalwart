/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

macro_rules! static_names {
    ($type:ident { $($names:tt)+ }) => {
        static_names!(@impl fnc_map, $type { $($names)+ });
    };
    ($type:ident ignoring case { $($names:tt)+ }) => {
        static_names!(@impl fnc_map_ignore_case, $type { $($names)+ });
    };
    (@impl $map:ident, $type:ident { $($name:literal => $variant:ident $(($inner:path))?,)+ }) => {
        impl $type {
            pub fn parse(value: &str) -> Option<Self> {
                hashify::$map!(value.as_bytes(),
                    $($name => Some($type::$variant $(($inner))?),)+
                    _ => None,
                )
            }

            pub fn as_str(&self) -> &'static str {
                match self {
                    $($type::$variant $(($inner))? => $name,)+
                }
            }
        }
    };
}

macro_rules! static_property {
    ($property:ident { $($names:tt)+ }) => {
        static_names!($property { $($names)+ });

        impl Property for $property {
            fn try_parse(_: Option<&Key<'_, Self>>, value: &str) -> Option<Self> {
                $property::parse(value)
            }

            fn to_cow(&self) -> Cow<'static, str> {
                Cow::Borrowed(self.as_str())
            }

            fn key_eq(&self, other: &Self) -> bool {
                self == other
            }
        }

        impl FromStr for $property {
            type Err = ();

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                $property::parse(s).ok_or(())
            }
        }
    };
}

macro_rules! property_names {
    ($property:ident {
        $($name:literal => $variant:ident,)+
        $(rights $right:ident { $($right_name:literal => $right_variant:ident,)+ })?
        dynamic { $($dynamic:ident($value:ident) => $text:expr,)+ }
    }) => {
        impl $property {
            pub fn text(&self) -> Text<'_> {
                Text::Static(match self {
                    $($property::$variant => $name,)+
                    $($property::Rights(right) => $right::as_str(right),)?
                    $($property::$dynamic($value) => return $text,)+
                })
            }

            fn has_dynamic_text(&self) -> bool {
                matches!(self, $($property::$dynamic(_))|+)
            }

            fn parse_name(value: &str) -> Option<Self> {
                hashify::fnc_map!(value.as_bytes(),
                    $($name => Some($property::$variant),)+
                    $($($right_name => Some($property::Rights($right::$right_variant)),)+)?
                    _ => None,
                )
            }
        }

        $(impl $right {
            pub const ALL: &'static [Self] = &[$($right::$right_variant,)+];

            pub fn as_str(&self) -> &'static str {
                match self {
                    $($right::$right_variant => $right_name,)+
                }
            }
        })?
    };
}

macro_rules! property_text {
    () => {
        fn to_cow(&self) -> Cow<'static, str> {
            self.text().to_cow()
        }

        fn key_eq(&self, other: &Self) -> bool {
            if self.has_dynamic_text() || other.has_dynamic_text() {
                self.text().eq_text(other.text())
            } else {
                self == other
            }
        }

        fn key_eq_str(&self, other: &str) -> bool {
            self.text().eq_str(other)
        }

        fn serialize_text<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            self.text().serialize(serializer)
        }
    };
}

macro_rules! value_text {
    () => {
        fn to_cow(&self) -> Cow<'static, str> {
            self.text().to_cow()
        }

        fn serialize_text<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            self.text().serialize(serializer)
        }
    };
    ($date:ident) => {
        fn to_cow(&self) -> Cow<'static, str> {
            self.text().to_cow()
        }

        fn serialize_text<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            if let Self::$date(date) = self {
                date.serialize(serializer)
            } else {
                self.text().serialize(serializer)
            }
        }
    };
}

macro_rules! pointer_property {
    ($property:ty) => {
        impl PointerProperty for $property {
            fn as_pointer(&self) -> Option<&JsonPointer<Self>> {
                if let Self::Pointer(pointer) = self {
                    Some(pointer)
                } else {
                    None
                }
            }

            fn from_pointer(pointer: JsonPointer<Self>) -> Self {
                Self::Pointer(pointer)
            }
        }
    };
}

macro_rules! patch_property {
    ($property:ident) => {
        pointer_property!($property);

        impl Property for $property {
            fn try_parse(key: Option<&Key<'_, Self>>, value: &str) -> Option<Self> {
                Self::try_parse_nested(key, value, PointerDepth::default())
            }

            fn try_parse_nested(
                key: Option<&Key<'_, Self>>,
                value: &str,
                depth: PointerDepth,
            ) -> Option<Self> {
                $property::parse_name(value).or_else(|| {
                    key.is_none()
                        .then(|| $property::parse_pointer(value, depth))
                        .flatten()
                })
            }

            property_text!();
        }

        impl FromStr for $property {
            type Err = ();

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                $property::parse_name(s).ok_or(())
            }
        }
    };
}

macro_rules! metadata_property {
    ($property:ty) => {
        pointer_property!($property);

        impl MetadataProperty for $property {
            fn as_metadata_root(&self) -> Option<MetadataRoot> {
                match self {
                    Self::Metadata => Some(MetadataRoot::Shared),
                    Self::PrivateMetadata => Some(MetadataRoot::Private),
                    _ => None,
                }
            }

            fn from_metadata_root(root: MetadataRoot) -> Self {
                match root {
                    MetadataRoot::Shared => Self::Metadata,
                    MetadataRoot::Private => Self::PrivateMetadata,
                }
            }
        }
    };
}

macro_rules! shared_property {
    ($property:ident, $right:ident) => {
        metadata_property!($property);

        impl Property for $property {
            fn try_parse(key: Option<&Key<'_, Self>>, value: &str) -> Option<Self> {
                Self::try_parse_nested(key, value, PointerDepth::default())
            }

            fn try_parse_nested(
                key: Option<&Key<'_, Self>>,
                value: &str,
                depth: PointerDepth,
            ) -> Option<Self> {
                match key {
                    Some(Key::Property(key))
                        if matches!(key.patch_or_prop(), $property::ShareWith) =>
                    {
                        Id::from_str(value).ok().map($property::IdValue)
                    }
                    Some(_) => $property::parse_name(value)
                        .filter(|property| property.as_metadata_root().is_none()),
                    None => $property::parse_name(value)
                        .or_else(|| $property::parse_pointer(value, depth)),
                }
            }

            fn is_opaque(&self) -> bool {
                self.metadata_root().is_some()
            }

            property_text!();
        }

        impl FromStr for $property {
            type Err = ();

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                $property::parse_name(s)
                    .or_else(|| $property::from_metadata_selector(s))
                    .ok_or(())
            }
        }

        jmap_object_ids!($property { id IdValue });

        impl From<Id> for $property {
            fn from(id: Id) -> Self {
                $property::IdValue(id)
            }
        }

        impl From<$right> for $property {
            fn from(right: $right) -> Self {
                $property::Rights(right)
            }
        }

        impl TryFrom<$property> for Id {
            type Error = ();

            fn try_from(value: $property) -> Result<Self, Self::Error> {
                if let $property::IdValue(id) = value {
                    Ok(id)
                } else {
                    Err(())
                }
            }
        }

        impl TryFrom<$property> for $right {
            type Error = ();

            fn try_from(value: $property) -> Result<Self, Self::Error> {
                if let $property::Rights(right) = value {
                    Ok(right)
                } else {
                    Err(())
                }
            }
        }
    };
}

macro_rules! jmap_object_ids {
    ($type:ty { $(id $id:ident)? $(blob $blob:ident)? $(reference $reference:ident)? }) => {
        impl JmapObjectId for $type {
            $(fn as_id(&self) -> Option<Id> {
                #[allow(irrefutable_let_patterns)]
                if let Self::$id(id) = self {
                    Some(*id)
                } else {
                    None
                }
            })?

            $(fn as_any_id(&self) -> Option<AnyId> {
                if let Self::$blob(id) = self {
                    Some(AnyId::BlobId(BlobId::clone(id)))
                } else {
                    self.as_id().map(AnyId::Id)
                }
            })?

            $(fn as_id_ref(&self) -> Option<&str> {
                if let Self::$reference(reference) = self {
                    Some(reference)
                } else {
                    None
                }
            })?

            fn try_set_id(&mut self, new_id: AnyId) -> bool {
                #[allow(unreachable_patterns)]
                match new_id {
                    $(AnyId::Id(id) => *self = Self::$id(id),)?
                    $(AnyId::BlobId(id) => *self = Self::$blob(id.into()),)?
                    _ => return false,
                }
                true
            }
        }
    };
}

macro_rules! jmap_pointer_ids {
    ($property:ty, $container:ident) => {
        impl JmapObjectId for $property {
            fn as_id(&self) -> Option<Id> {
                if let Self::IdValue(id) = self {
                    Some(*id)
                } else {
                    None
                }
            }

            fn as_id_ref(&self) -> Option<&str> {
                match self {
                    Self::IdReference(reference) => Some(reference),
                    Self::Pointer(pointer) => {
                        if let [
                            JsonPointerItem::Key(Key::Property(Self::$container)),
                            JsonPointerItem::Key(Key::Property(Self::IdReference(reference))),
                            ..,
                        ] = pointer.as_slice()
                        {
                            Some(reference)
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            }

            fn try_set_id(&mut self, new_id: AnyId) -> bool {
                let AnyId::Id(id) = new_id else {
                    return false;
                };
                if let Self::Pointer(pointer) = self {
                    let [_, item, ..] = pointer.as_mut_slice() else {
                        return false;
                    };
                    *item = JsonPointerItem::Key(Key::Property(Self::IdValue(id)));
                } else {
                    *self = Self::IdValue(id);
                }
                true
            }
        }
    };
}
