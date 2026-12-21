/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    address::EmailAddress,
    availability::SerializableTimeZone,
    ids::{FolderId, ItemId},
    mailtip::MailTipSet,
    oof::ReplyBody,
    recurrence::DaysOfWeek,
    response_extra::{AttendeeConflicts, SmtpDomains},
    rule::Addresses,
    value::{Attributions, DateTime, List, ListItem, StringValues, ews_struct},
    xprop::ExtendedProperty,
};
use crate::ews::schema;
use std::borrow::Cow;

ews_struct! {
    pub struct BodyContent<'x> {
        value: req "Value" => Cow<'x, str>,
        body_type: req "BodyType" => schema::BodyType,
    }
}

ews_struct! {
    pub struct BodyContentAttributedValue<'x> {
        value: req "Value" => BodyContent<'x>,
        attributions: req "Attributions" => Attributions<'x>,
    }
}

ews_struct! {
    pub struct PersonaPhoneNumber<'x> {
        number: req "Number" => Cow<'x, str>,
        kind: req "Type" => Cow<'x, str>,
    }
}

ews_struct! {
    pub struct PersonaAttribution<'x> {
        id: req "Id" => Cow<'x, str>,
        source_id: req "SourceId" => ItemId<'x>,
        display_name: req "DisplayName" => Cow<'x, str>,
        is_writable: opt "IsWritable" => bool,
        is_quick_contact: opt "IsQuickContact" => bool,
        is_hidden: opt "IsHidden" => bool,
        folder_id: opt "FolderId" => FolderId<'x>,
    }
}

ews_struct! {
    pub struct StringAttributedValue<'x> {
        value: req "Value" => Cow<'x, str>,
        attributions: req "Attributions" => Attributions<'x>,
    }
}

ews_struct! {
    pub struct PhoneNumberAttributedValue<'x> {
        value: req "Value" => PersonaPhoneNumber<'x>,
        attributions: req "Attributions" => Attributions<'x>,
    }
}

ews_struct! {
    pub struct EmailAddressAttributedValue<'x> {
        value: req "Value" => EmailAddress<'x>,
        attributions: req "Attributions" => Attributions<'x>,
    }
}

ews_struct! {
    pub struct PersonaPostalAddress<'x> {
        street: opt "Street" => Cow<'x, str>,
        city: opt "City" => Cow<'x, str>,
        state: opt "State" => Cow<'x, str>,
        country: opt "Country" => Cow<'x, str>,
        postal_code: opt "PostalCode" => Cow<'x, str>,
        post_office_box: opt "PostOfficeBox" => Cow<'x, str>,
        kind: opt "Type" => Cow<'x, str>,
        latitude: opt "Latitude" => f64,
        longitude: opt "Longitude" => f64,
        accuracy: opt "Accuracy" => f64,
        altitude: opt "Altitude" => f64,
        altitude_accuracy: opt "AltitudeAccuracy" => f64,
        formatted_address: opt "FormattedAddress" => Cow<'x, str>,
        location_uri: opt "LocationUri" => Cow<'x, str>,
        location_source: opt "LocationSource" => schema::LocationSource,
    }
}

ews_struct! {
    pub struct PostalAddressAttributedValue<'x> {
        value: req "Value" => PersonaPostalAddress<'x>,
        attributions: req "Attributions" => Attributions<'x>,
    }
}

ews_struct! {
    pub struct StringArrayAttributedValue<'x> {
        values: req "Values" => StringValues<'x>,
        attributions: req "Attributions" => Attributions<'x>,
    }
}

ews_struct! {
    pub struct ExtendedPropertyAttributedValue<'x> {
        value: req "Value" => ExtendedProperty<'x>,
        attributions: req "Attributions" => Attributions<'x>,
    }
}

ews_struct! {
    pub struct Persona<'x> {
        persona_id: req "PersonaId" => ItemId<'x>,
        persona_type: opt "PersonaType" => Cow<'x, str>,
        persona_object_status: opt "PersonaObjectStatus" => Cow<'x, str>,
        creation_time: opt "CreationTime" => DateTime,
        bodies: opt "Bodies" => List<BodyContentAttributedValue<'x>>,
        display_name_first_last_sort_key: opt "DisplayNameFirstLastSortKey" => Cow<'x, str>,
        display_name_last_first_sort_key: opt "DisplayNameLastFirstSortKey" => Cow<'x, str>,
        company_name_sort_key: opt "CompanyNameSortKey" => Cow<'x, str>,
        home_city_sort_key: opt "HomeCitySortKey" => Cow<'x, str>,
        work_city_sort_key: opt "WorkCitySortKey" => Cow<'x, str>,
        display_name_first_last_header: opt "DisplayNameFirstLastHeader" => Cow<'x, str>,
        display_name_last_first_header: opt "DisplayNameLastFirstHeader" => Cow<'x, str>,
        file_as_header: opt "FileAsHeader" => Cow<'x, str>,
        display_name: opt "DisplayName" => Cow<'x, str>,
        display_name_first_last: opt "DisplayNameFirstLast" => Cow<'x, str>,
        display_name_last_first: opt "DisplayNameLastFirst" => Cow<'x, str>,
        file_as: opt "FileAs" => Cow<'x, str>,
        file_as_id: opt "FileAsId" => Cow<'x, str>,
        display_name_prefix: opt "DisplayNamePrefix" => Cow<'x, str>,
        given_name: opt "GivenName" => Cow<'x, str>,
        middle_name: opt "MiddleName" => Cow<'x, str>,
        surname: opt "Surname" => Cow<'x, str>,
        generation: opt "Generation" => Cow<'x, str>,
        nickname: opt "Nickname" => Cow<'x, str>,
        yomi_company_name: opt "YomiCompanyName" => Cow<'x, str>,
        yomi_first_name: opt "YomiFirstName" => Cow<'x, str>,
        yomi_last_name: opt "YomiLastName" => Cow<'x, str>,
        title: opt "Title" => Cow<'x, str>,
        department: opt "Department" => Cow<'x, str>,
        company_name: opt "CompanyName" => Cow<'x, str>,
        location: opt "Location" => Cow<'x, str>,
        email_address: opt "EmailAddress" => EmailAddress<'x>,
        email_addresses: opt "EmailAddresses" => Addresses<'x>,
        phone_number: opt "PhoneNumber" => PersonaPhoneNumber<'x>,
        im_address: opt "ImAddress" => Cow<'x, str>,
        home_city: opt "HomeCity" => Cow<'x, str>,
        work_city: opt "WorkCity" => Cow<'x, str>,
        relevance_score: opt "RelevanceScore" => i32,
        folder_ids: opt "FolderIds" => List<FolderId<'x>>,
        attributions: opt "Attributions" => List<PersonaAttribution<'x>>,
        display_names: opt "DisplayNames" => List<StringAttributedValue<'x>>,
        file_ases: opt "FileAses" => List<StringAttributedValue<'x>>,
        file_as_ids: opt "FileAsIds" => List<StringAttributedValue<'x>>,
        display_name_prefixes: opt "DisplayNamePrefixes" => List<StringAttributedValue<'x>>,
        given_names: opt "GivenNames" => List<StringAttributedValue<'x>>,
        middle_names: opt "MiddleNames" => List<StringAttributedValue<'x>>,
        surnames: opt "Surnames" => List<StringAttributedValue<'x>>,
        generations: opt "Generations" => List<StringAttributedValue<'x>>,
        nicknames: opt "Nicknames" => List<StringAttributedValue<'x>>,
        initials: opt "Initials" => List<StringAttributedValue<'x>>,
        yomi_company_names: opt "YomiCompanyNames" => List<StringAttributedValue<'x>>,
        yomi_first_names: opt "YomiFirstNames" => List<StringAttributedValue<'x>>,
        yomi_last_names: opt "YomiLastNames" => List<StringAttributedValue<'x>>,
        business_phone_numbers: opt "BusinessPhoneNumbers" => List<PhoneNumberAttributedValue<'x>>,
        business_phone_numbers2: opt "BusinessPhoneNumbers2" => List<PhoneNumberAttributedValue<'x>>,
        home_phones: opt "HomePhones" => List<PhoneNumberAttributedValue<'x>>,
        home_phones2: opt "HomePhones2" => List<PhoneNumberAttributedValue<'x>>,
        mobile_phones: opt "MobilePhones" => List<PhoneNumberAttributedValue<'x>>,
        mobile_phones2: opt "MobilePhones2" => List<PhoneNumberAttributedValue<'x>>,
        assistant_phone_numbers: opt "AssistantPhoneNumbers" => List<PhoneNumberAttributedValue<'x>>,
        callback_phones: opt "CallbackPhones" => List<PhoneNumberAttributedValue<'x>>,
        car_phones: opt "CarPhones" => List<PhoneNumberAttributedValue<'x>>,
        home_faxes: opt "HomeFaxes" => List<PhoneNumberAttributedValue<'x>>,
        organization_main_phones: opt "OrganizationMainPhones" => List<PhoneNumberAttributedValue<'x>>,
        other_faxes: opt "OtherFaxes" => List<PhoneNumberAttributedValue<'x>>,
        other_telephones: opt "OtherTelephones" => List<PhoneNumberAttributedValue<'x>>,
        other_phones2: opt "OtherPhones2" => List<PhoneNumberAttributedValue<'x>>,
        pagers: opt "Pagers" => List<PhoneNumberAttributedValue<'x>>,
        radio_phones: opt "RadioPhones" => List<PhoneNumberAttributedValue<'x>>,
        telex_numbers: opt "TelexNumbers" => List<PhoneNumberAttributedValue<'x>>,
        ttytdd_phone_numbers: opt "TTYTDDPhoneNumbers" => List<PhoneNumberAttributedValue<'x>>,
        work_faxes: opt "WorkFaxes" => List<PhoneNumberAttributedValue<'x>>,
        emails1: opt "Emails1" => List<EmailAddressAttributedValue<'x>>,
        emails2: opt "Emails2" => List<EmailAddressAttributedValue<'x>>,
        emails3: opt "Emails3" => List<EmailAddressAttributedValue<'x>>,
        business_home_pages: opt "BusinessHomePages" => List<StringAttributedValue<'x>>,
        personal_home_pages: opt "PersonalHomePages" => List<StringAttributedValue<'x>>,
        office_locations: opt "OfficeLocations" => List<StringAttributedValue<'x>>,
        im_addresses: opt "ImAddresses" => List<StringAttributedValue<'x>>,
        im_addresses2: opt "ImAddresses2" => List<StringAttributedValue<'x>>,
        im_addresses3: opt "ImAddresses3" => List<StringAttributedValue<'x>>,
        business_addresses: opt "BusinessAddresses" => List<PostalAddressAttributedValue<'x>>,
        home_addresses: opt "HomeAddresses" => List<PostalAddressAttributedValue<'x>>,
        other_addresses: opt "OtherAddresses" => List<PostalAddressAttributedValue<'x>>,
        titles: opt "Titles" => List<StringAttributedValue<'x>>,
        departments: opt "Departments" => List<StringAttributedValue<'x>>,
        company_names: opt "CompanyNames" => List<StringAttributedValue<'x>>,
        managers: opt "Managers" => List<StringAttributedValue<'x>>,
        assistant_names: opt "AssistantNames" => List<StringAttributedValue<'x>>,
        professions: opt "Professions" => List<StringAttributedValue<'x>>,
        spouse_names: opt "SpouseNames" => List<StringAttributedValue<'x>>,
        children: opt "Children" => List<StringArrayAttributedValue<'x>>,
        schools: opt "Schools" => List<StringAttributedValue<'x>>,
        hobbies: opt "Hobbies" => List<StringAttributedValue<'x>>,
        wedding_anniversaries: opt "WeddingAnniversaries" => List<StringAttributedValue<'x>>,
        birthdays: opt "Birthdays" => List<StringAttributedValue<'x>>,
        locations: opt "Locations" => List<StringAttributedValue<'x>>,
        extended_properties: opt "ExtendedProperties" => List<ExtendedPropertyAttributedValue<'x>>,
    }
}

ews_struct! {
    pub struct Duration {
        start_time: req "StartTime" => DateTime,
        end_time: req "EndTime" => DateTime,
    }
}

ews_struct! {
    pub struct OutOfOfficeMailTip<'x> {
        reply_body: req "ReplyBody" => ReplyBody<'x>,
        duration: opt "Duration" => Duration,
    }
}

ews_struct! {
    pub struct MailTips<'x> {
        recipient_address: req "RecipientAddress" => EmailAddress<'x>,
        pending_mail_tips: req "PendingMailTips" => MailTipSet,
        out_of_office: opt "OutOfOffice" => OutOfOfficeMailTip<'x>,
        mailbox_full: opt "MailboxFull" => bool,
        custom_mail_tip: opt "CustomMailTip" => Cow<'x, str>,
        total_member_count: opt "TotalMemberCount" => i32,
        external_member_count: opt "ExternalMemberCount" => i32,
        max_message_size: opt "MaxMessageSize" => i32,
        delivery_restricted: opt "DeliveryRestricted" => bool,
        is_moderated: opt "IsModerated" => bool,
        invalid_recipient: opt "InvalidRecipient" => bool,
        scope: opt "Scope" => i32,
    }
}

ews_struct! {
    pub struct CalendarEventDetails<'x> {
        id: opt "ID" => Cow<'x, str>,
        subject: opt "Subject" => Cow<'x, str>,
        location: opt "Location" => Cow<'x, str>,
        is_meeting: req "IsMeeting" => bool,
        is_recurring: req "IsRecurring" => bool,
        is_exception: req "IsException" => bool,
        is_reminder_set: req "IsReminderSet" => bool,
        is_private: req "IsPrivate" => bool,
    }
}

ews_struct! {
    pub struct CalendarEvent<'x> {
        start_time: req "StartTime" => DateTime,
        end_time: req "EndTime" => DateTime,
        busy_type: req "BusyType" => schema::LegacyFreeBusy,
        calendar_event_details: opt "CalendarEventDetails" => CalendarEventDetails<'x>,
    }
}

ews_struct! {
    pub struct WorkingPeriod {
        day_of_week: req "DayOfWeek" => DaysOfWeek,
        start_time_in_minutes: req "StartTimeInMinutes" => i32,
        end_time_in_minutes: req "EndTimeInMinutes" => i32,
    }
}

ews_struct! {
    pub struct WorkingHours<'x> {
        time_zone: req "TimeZone" => SerializableTimeZone<'x>,
        working_period_array: req "WorkingPeriodArray" => List<WorkingPeriod>,
    }
}

ews_struct! {
    pub struct FreeBusyView<'x> {
        free_busy_view_type: req "FreeBusyViewType" => schema::FreeBusyViewKind,
        merged_free_busy: opt "MergedFreeBusy" => Cow<'x, str>,
        calendar_event_array: opt "CalendarEventArray" => List<CalendarEvent<'x>>,
        working_hours: opt "WorkingHours" => WorkingHours<'x>,
    }
}

ews_struct! {
    pub struct Suggestion {
        meeting_time: req "MeetingTime" => DateTime,
        is_work_time: req "IsWorkTime" => bool,
        suggestion_quality: req "SuggestionQuality" => schema::SuggestionQuality,
        attendee_conflict_data_array: opt "AttendeeConflictDataArray" => AttendeeConflicts,
    }
}

ews_struct! {
    pub struct SuggestionDayResult {
        date: req "Date" => DateTime,
        day_quality: req "DayQuality" => schema::SuggestionQuality,
        suggestion_array: opt "SuggestionArray" => List<Suggestion>,
    }
}

ews_struct! {
    pub struct RuleValidationError<'x> {
        field_uri: req "FieldURI" => schema::RuleField,
        error_code: req "ErrorCode" => schema::RuleValidationErrorCode,
        error_message: req "ErrorMessage" => Cow<'x, str>,
        field_value: req "FieldValue" => Cow<'x, str>,
    }
}

ews_struct! {
    pub struct RuleOperationError<'x> {
        operation_index: req "OperationIndex" => i32,
        validation_errors: req "ValidationErrors" => List<RuleValidationError<'x>>,
    }
}

ews_struct! {
    pub struct MailTipsServiceConfiguration<'x> {
        mail_tips_enabled: req "MailTipsEnabled" => bool,
        max_recipients_per_get_mail_tips_request: req "MaxRecipientsPerGetMailTipsRequest" => i32,
        max_message_size: req "MaxMessageSize" => i32,
        large_audience_threshold: req "LargeAudienceThreshold" => i32,
        show_external_recipient_count: req "ShowExternalRecipientCount" => bool,
        internal_domains: req "InternalDomains" => SmtpDomains<'x>,
        policy_tips_enabled: req "PolicyTipsEnabled" => bool,
        large_audience_cap: req "LargeAudienceCap" => i32,
    }
}

impl ListItem for BodyContentAttributedValue<'_> {
    const ITEM: &'static str = "BodyContentAttributedValue";
}

impl ListItem for CalendarEvent<'_> {
    const ITEM: &'static str = "CalendarEvent";
}

impl ListItem for EmailAddressAttributedValue<'_> {
    const ITEM: &'static str = "EmailAddressAttributedValue";
}

impl ListItem for ExtendedPropertyAttributedValue<'_> {
    const ITEM: &'static str = "ExtendedPropertyAttributedValue";
}

impl ListItem for PersonaAttribution<'_> {
    const ITEM: &'static str = "Attribution";
}

impl ListItem for PhoneNumberAttributedValue<'_> {
    const ITEM: &'static str = "PhoneNumberAttributedValue";
}

impl ListItem for PostalAddressAttributedValue<'_> {
    const ITEM: &'static str = "PostalAddressAttributedValue";
}

impl ListItem for RuleValidationError<'_> {
    const ITEM: &'static str = "Error";
}

impl ListItem for StringArrayAttributedValue<'_> {
    const ITEM: &'static str = "StringArrayAttributedValue";
}

impl ListItem for StringAttributedValue<'_> {
    const ITEM: &'static str = "StringAttributedValue";
}

impl ListItem for Suggestion {
    const ITEM: &'static str = "Suggestion";
}

impl ListItem for WorkingPeriod {
    const ITEM: &'static str = "WorkingPeriod";
}
