/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

const ARCHIVE_FIELD: u8 = 50;

pub trait FieldType: Into<u8> + Copy + std::fmt::Debug + PartialEq + Eq {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct Field(u8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ContactField {
    Email,
    Archive,
    Content,
    UidClaim,
    NameClaim,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CalendarEventField {
    Uid,
    Archive,
    Content,
    UidClaim,
    NameClaim,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CalendarNotificationField {
    Created,
    Archive,
    Content,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EmailField {
    Archive,
    Metadata,
    SortKeys,
    Threading,
    DeletedAt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MailboxField {
    Name = 1,
    NameClaim = 2,
    UidCounter = 84,
    Archive = ARCHIVE_FIELD,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FileNodeField {
    NameClaim,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SieveField {
    Name,
    Archive,
    SeenId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EmailSubmissionField {
    Archive,
    Metadata,
    DeliveryResult,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IdentityField {
    Archive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PrincipalField {
    Archive = ARCHIVE_FIELD,
    ParticipantIdentities = 45,
    IdentityAddresses = 110,
    DefaultCalendarId = 47,
    DefaultAddressBookId = 48,
    ActiveScriptId = 49,
    PushSubscriptions = 44,
}

impl ContactField {
    pub const fn as_u8(self) -> u8 {
        match self {
            ContactField::Email => 1,
            ContactField::Archive => ARCHIVE_FIELD,
            ContactField::Content => 2,
            ContactField::UidClaim => 3,
            ContactField::NameClaim => 4,
        }
    }

    pub const fn field(self) -> Field {
        Field(self.as_u8())
    }
}

impl CalendarEventField {
    pub const fn as_u8(self) -> u8 {
        match self {
            CalendarEventField::Uid => 0,
            CalendarEventField::Archive => ARCHIVE_FIELD,
            CalendarEventField::Content => 1,
            CalendarEventField::UidClaim => 2,
            CalendarEventField::NameClaim => 3,
        }
    }

    pub const fn field(self) -> Field {
        Field(self.as_u8())
    }
}

impl CalendarNotificationField {
    pub const fn as_u8(self) -> u8 {
        match self {
            CalendarNotificationField::Created => 0,
            CalendarNotificationField::Archive => ARCHIVE_FIELD,
            CalendarNotificationField::Content => 1,
        }
    }

    pub const fn field(self) -> Field {
        Field(self.as_u8())
    }
}

impl From<ContactField> for u8 {
    fn from(value: ContactField) -> Self {
        value.as_u8()
    }
}

impl From<CalendarEventField> for u8 {
    fn from(value: CalendarEventField) -> Self {
        value.as_u8()
    }
}

impl From<CalendarNotificationField> for u8 {
    fn from(value: CalendarNotificationField) -> Self {
        value.as_u8()
    }
}

impl From<EmailField> for u8 {
    fn from(value: EmailField) -> Self {
        match value {
            EmailField::Metadata => 71,
            EmailField::SortKeys => 72,
            EmailField::Threading => 90,
            EmailField::DeletedAt => 91,
            EmailField::Archive => ARCHIVE_FIELD,
        }
    }
}

impl From<MailboxField> for u8 {
    fn from(value: MailboxField) -> Self {
        match value {
            MailboxField::Name => 1,
            MailboxField::NameClaim => 2,
            MailboxField::UidCounter => 84,
            MailboxField::Archive => ARCHIVE_FIELD,
        }
    }
}

impl From<FileNodeField> for u8 {
    fn from(value: FileNodeField) -> Self {
        match value {
            FileNodeField::NameClaim => 1,
        }
    }
}

impl From<SieveField> for u8 {
    fn from(value: SieveField) -> Self {
        match value {
            SieveField::Name => 13,
            SieveField::SeenId => 14,
            SieveField::Archive => ARCHIVE_FIELD,
        }
    }
}

impl From<EmailSubmissionField> for u8 {
    fn from(value: EmailSubmissionField) -> Self {
        match value {
            EmailSubmissionField::Metadata => 49,
            EmailSubmissionField::DeliveryResult => 50,
            EmailSubmissionField::Archive => ARCHIVE_FIELD,
        }
    }
}

impl From<PrincipalField> for u8 {
    fn from(value: PrincipalField) -> Self {
        match value {
            PrincipalField::ParticipantIdentities => 45,
            PrincipalField::IdentityAddresses => 110,
            PrincipalField::DefaultCalendarId => 47,
            PrincipalField::DefaultAddressBookId => 48,
            PrincipalField::ActiveScriptId => 49,
            PrincipalField::PushSubscriptions => 44,
            PrincipalField::Archive => ARCHIVE_FIELD,
        }
    }
}

impl From<IdentityField> for u8 {
    fn from(value: IdentityField) -> Self {
        match value {
            IdentityField::Archive => ARCHIVE_FIELD,
        }
    }
}

impl From<Field> for u8 {
    fn from(value: Field) -> Self {
        value.0
    }
}

impl From<ContactField> for Field {
    fn from(value: ContactField) -> Self {
        Field(u8::from(value))
    }
}

impl From<CalendarEventField> for Field {
    fn from(value: CalendarEventField) -> Self {
        Field(u8::from(value))
    }
}

impl From<CalendarNotificationField> for Field {
    fn from(value: CalendarNotificationField) -> Self {
        Field(u8::from(value))
    }
}

impl From<EmailField> for Field {
    fn from(value: EmailField) -> Self {
        Field(u8::from(value))
    }
}

impl From<MailboxField> for Field {
    fn from(value: MailboxField) -> Self {
        Field(u8::from(value))
    }
}

impl From<PrincipalField> for Field {
    fn from(value: PrincipalField) -> Self {
        Field(u8::from(value))
    }
}

impl From<SieveField> for Field {
    fn from(value: SieveField) -> Self {
        Field(u8::from(value))
    }
}

impl From<EmailSubmissionField> for Field {
    fn from(value: EmailSubmissionField) -> Self {
        Field(u8::from(value))
    }
}

impl From<IdentityField> for Field {
    fn from(value: IdentityField) -> Self {
        Field(u8::from(value))
    }
}

impl Field {
    pub const ARCHIVE: Field = Field(ARCHIVE_FIELD);

    pub const fn new(value: u8) -> Self {
        Field(value)
    }

    pub fn inner(&self) -> u8 {
        self.0
    }
}

impl FieldType for Field {}
impl FieldType for ContactField {}
impl FieldType for CalendarEventField {}
impl FieldType for CalendarNotificationField {}
impl FieldType for EmailField {}
impl FieldType for MailboxField {}
impl FieldType for PrincipalField {}
impl FieldType for SieveField {}
impl FieldType for EmailSubmissionField {}
impl FieldType for IdentityField {}
