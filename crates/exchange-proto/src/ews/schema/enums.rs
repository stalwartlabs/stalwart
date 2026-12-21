/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

name_enum!(ResponseClass {
    Success = "Success",
    Warning = "Warning",
    Error = "Error",
});

name_enum!(BaseShape {
    IdOnly = "IdOnly",
    Default = "Default",
    AllProperties = "AllProperties",
});

name_enum!(BodyTypeResponse {
    Best = "Best",
    Html = "HTML",
    Text = "Text",
});

name_enum!(BodyType {
    Html = "HTML",
    Text = "Text",
});

name_enum!(ContainmentMode {
    FullString = "FullString",
    Prefixed = "Prefixed",
    Substring = "Substring",
    PrefixOnWords = "PrefixOnWords",
    ExactPhrase = "ExactPhrase",
});

name_enum!(ContainmentComparison {
    Exact = "Exact",
    IgnoreCase = "IgnoreCase",
    IgnoreNonSpacingCharacters = "IgnoreNonSpacingCharacters",
    Loose = "Loose",
    IgnoreCaseAndNonSpacingCharacters = "IgnoreCaseAndNonSpacingCharacters",
    LooseAndIgnoreCase = "LooseAndIgnoreCase",
    LooseAndIgnoreNonSpace = "LooseAndIgnoreNonSpace",
    LooseAndIgnoreCaseAndIgnoreNonSpace = "LooseAndIgnoreCaseAndIgnoreNonSpace",
});

name_enum!(SortDirection {
    Ascending = "Ascending",
    Descending = "Descending",
});

name_enum!(IndexBasePoint {
    Beginning = "Beginning",
    End = "End",
});

name_enum!(ItemQueryTraversal {
    Shallow = "Shallow",
    SoftDeleted = "SoftDeleted",
    Associated = "Associated",
});

name_enum!(FolderQueryTraversal {
    Shallow = "Shallow",
    Deep = "Deep",
    SoftDeleted = "SoftDeleted",
});

name_enum!(SearchFolderTraversal {
    Shallow = "Shallow",
    Deep = "Deep",
});

name_enum!(DisposalType {
    HardDelete = "HardDelete",
    SoftDelete = "SoftDelete",
    MoveToDeletedItems = "MoveToDeletedItems",
});

name_enum!(ConflictResolution {
    NeverOverwrite = "NeverOverwrite",
    AutoResolve = "AutoResolve",
    AlwaysOverwrite = "AlwaysOverwrite",
});

name_enum!(MessageDisposition {
    SaveOnly = "SaveOnly",
    SendOnly = "SendOnly",
    SendAndSaveCopy = "SendAndSaveCopy",
});

name_enum!(SendMeetingInvitations {
    SendToNone = "SendToNone",
    SendOnlyToAll = "SendOnlyToAll",
    SendToAllAndSaveCopy = "SendToAllAndSaveCopy",
});

name_enum!(SendMeetingInvitationsOrCancellations {
    SendToNone = "SendToNone",
    SendOnlyToAll = "SendOnlyToAll",
    SendOnlyToChanged = "SendOnlyToChanged",
    SendToAllAndSaveCopy = "SendToAllAndSaveCopy",
    SendToChangedAndSaveCopy = "SendToChangedAndSaveCopy",
});

name_enum!(AffectedTaskOccurrences {
    AllOccurrences = "AllOccurrences",
    SpecifiedOccurrenceOnly = "SpecifiedOccurrenceOnly",
});

name_enum!(SyncFolderItemsScope {
    NormalItems = "NormalItems",
    NormalAndAssociatedItems = "NormalAndAssociatedItems",
});

name_enum!(Sensitivity {
    Normal = "Normal",
    Personal = "Personal",
    Private = "Private",
    Confidential = "Confidential",
});

name_enum!(Importance {
    Low = "Low",
    Normal = "Normal",
    High = "High",
});

name_enum!(ResolveNamesSearchScope {
    ActiveDirectory = "ActiveDirectory",
    ActiveDirectoryContacts = "ActiveDirectoryContacts",
    Contacts = "Contacts",
    ContactsActiveDirectory = "ContactsActiveDirectory",
});

name_enum!(MailboxType {
    Unknown = "Unknown",
    OneOff = "OneOff",
    Mailbox = "Mailbox",
    PublicDL = "PublicDL",
    PrivateDL = "PrivateDL",
    Contact = "Contact",
    PublicFolder = "PublicFolder",
    GroupMailbox = "GroupMailbox",
});

name_enum!(FlagStatus {
    NotFlagged = "NotFlagged",
    Flagged = "Flagged",
    Complete = "Complete",
});

name_enum!(DateTimePrecision {
    Seconds = "Seconds",
    Milliseconds = "Milliseconds",
});

name_enum!(NotificationEventType {
    CopiedEvent = "CopiedEvent",
    CreatedEvent = "CreatedEvent",
    DeletedEvent = "DeletedEvent",
    ModifiedEvent = "ModifiedEvent",
    MovedEvent = "MovedEvent",
    NewMailEvent = "NewMailEvent",
    FreeBusyChangedEvent = "FreeBusyChangedEvent",
});

name_enum!(ConnectionStatus {
    Ok = "OK",
    Closed = "Closed",
});

name_enum!(SubscriptionStatus {
    Ok = "OK",
    Unsubscribe = "Unsubscribe",
});

name_enum!(OofState {
    Disabled = "Disabled",
    Enabled = "Enabled",
    Scheduled = "Scheduled",
});

name_enum!(ExternalAudience {
    None = "None",
    Known = "Known",
    All = "All",
});

name_enum!(LegacyFreeBusy {
    Free = "Free",
    Tentative = "Tentative",
    Busy = "Busy",
    Oof = "OOF",
    WorkingElsewhere = "WorkingElsewhere",
    NoData = "NoData",
});

name_enum!(CalendarItemType {
    Single = "Single",
    Occurrence = "Occurrence",
    Exception = "Exception",
    RecurringMaster = "RecurringMaster",
});

name_enum!(ResponseType {
    Unknown = "Unknown",
    Organizer = "Organizer",
    Tentative = "Tentative",
    Accept = "Accept",
    Decline = "Decline",
    NoResponseReceived = "NoResponseReceived",
});

name_enum!(MeetingRequestType {
    None = "None",
    FullUpdate = "FullUpdate",
    InformationalUpdate = "InformationalUpdate",
    NewMeetingRequest = "NewMeetingRequest",
    Outdated = "Outdated",
    SilentUpdate = "SilentUpdate",
    PrincipalWantsCopy = "PrincipalWantsCopy",
});

name_enum!(DayOfWeek {
    Sunday = "Sunday",
    Monday = "Monday",
    Tuesday = "Tuesday",
    Wednesday = "Wednesday",
    Thursday = "Thursday",
    Friday = "Friday",
    Saturday = "Saturday",
    Day = "Day",
    Weekday = "Weekday",
    WeekendDay = "WeekendDay",
});

name_enum!(DayOfWeekIndex {
    First = "First",
    Second = "Second",
    Third = "Third",
    Fourth = "Fourth",
    Last = "Last",
});

name_enum!(MonthName {
    January = "January",
    February = "February",
    March = "March",
    April = "April",
    May = "May",
    June = "June",
    July = "July",
    August = "August",
    September = "September",
    October = "October",
    November = "November",
    December = "December",
});

name_enum!(TaskStatus {
    NotStarted = "NotStarted",
    InProgress = "InProgress",
    Completed = "Completed",
    WaitingOnOthers = "WaitingOnOthers",
    Deferred = "Deferred",
});

name_enum!(TaskDelegateState {
    NoMatch = "NoMatch",
    OwnNew = "OwnNew",
    Owned = "Owned",
    Accepted = "Accepted",
    Declined = "Declined",
    Max = "Max",
});

name_enum!(MeetingAttendeeType {
    Organizer = "Organizer",
    Required = "Required",
    Optional = "Optional",
    Room = "Room",
    Resource = "Resource",
});

name_enum!(FreeBusyViewKind {
    None = "None",
    MergedOnly = "MergedOnly",
    FreeBusy = "FreeBusy",
    FreeBusyMerged = "FreeBusyMerged",
    Detailed = "Detailed",
    DetailedMerged = "DetailedMerged",
});

name_enum!(SuggestionQuality {
    Excellent = "Excellent",
    Good = "Good",
    Fair = "Fair",
    Poor = "Poor",
});

name_enum!(IdFormat {
    EwsLegacyId = "EwsLegacyId",
    EwsId = "EwsId",
    EntryId = "EntryId",
    HexEntryId = "HexEntryId",
    StoreId = "StoreId",
    OwaId = "OwaId",
});

name_enum!(DistinguishedUser {
    Default = "Default",
    Anonymous = "Anonymous",
});

name_enum!(PermissionReadAccess {
    None = "None",
    FullDetails = "FullDetails",
});

name_enum!(CalendarPermissionReadAccess {
    None = "None",
    TimeOnly = "TimeOnly",
    TimeAndSubjectAndLocation = "TimeAndSubjectAndLocation",
    FullDetails = "FullDetails",
});

name_enum!(PermissionAction {
    None = "None",
    Owned = "Owned",
    All = "All",
});

name_enum!(PermissionLevel {
    None = "None",
    Owner = "Owner",
    PublishingEditor = "PublishingEditor",
    Editor = "Editor",
    PublishingAuthor = "PublishingAuthor",
    Author = "Author",
    NoneditingAuthor = "NoneditingAuthor",
    Reviewer = "Reviewer",
    Contributor = "Contributor",
    Custom = "Custom",
});

name_enum!(CalendarPermissionLevel {
    None = "None",
    Owner = "Owner",
    PublishingEditor = "PublishingEditor",
    Editor = "Editor",
    PublishingAuthor = "PublishingAuthor",
    Author = "Author",
    NoneditingAuthor = "NoneditingAuthor",
    Reviewer = "Reviewer",
    Contributor = "Contributor",
    FreeBusyTimeOnly = "FreeBusyTimeOnly",
    FreeBusyTimeAndSubjectAndLocation = "FreeBusyTimeAndSubjectAndLocation",
    Custom = "Custom",
});

name_enum!(DeliverMeetingRequests {
    DelegatesOnly = "DelegatesOnly",
    DelegatesAndMe = "DelegatesAndMe",
    DelegatesAndSendInformationToMe = "DelegatesAndSendInformationToMe",
    NoForward = "NoForward",
});

name_enum!(DelegateFolderPermissionLevel {
    None = "None",
    Editor = "Editor",
    Reviewer = "Reviewer",
    Author = "Author",
    Custom = "Custom",
});

name_enum!(MailTipType {
    All = "All",
    OutOfOfficeMessage = "OutOfOfficeMessage",
    MailboxFullStatus = "MailboxFullStatus",
    CustomMailTip = "CustomMailTip",
    ExternalMemberCount = "ExternalMemberCount",
    TotalMemberCount = "TotalMemberCount",
    MaxMessageSize = "MaxMessageSize",
    DeliveryRestriction = "DeliveryRestriction",
    ModerationStatus = "ModerationStatus",
    InvalidRecipient = "InvalidRecipient",
    Scope = "Scope",
    PreferAccessibleContent = "PreferAccessibleContent",
});

name_enum!(ServiceConfigurationName {
    MailTips = "MailTips",
    UnifiedMessagingConfiguration = "UnifiedMessagingConfiguration",
    ProtectionRules = "ProtectionRules",
    PolicyNudges = "PolicyNudges",
    SharePointURLs = "SharePointURLs",
});

name_enum!(UserConfigurationProperty {
    Id = "Id",
    Dictionary = "Dictionary",
    XmlData = "XmlData",
    BinaryData = "BinaryData",
    All = "All",
});

name_enum!(UserConfigurationDictionaryObjectType {
    DateTime = "DateTime",
    Boolean = "Boolean",
    Byte = "Byte",
    String = "String",
    Integer32 = "Integer32",
    UnsignedInteger32 = "UnsignedInteger32",
    Integer64 = "Integer64",
    UnsignedInteger64 = "UnsignedInteger64",
    StringArray = "StringArray",
    ByteArray = "ByteArray",
});

name_enum!(UserPhotoSize {
    HR48x48 = "HR48x48",
    HR64x64 = "HR64x64",
    HR96x96 = "HR96x96",
    HR120x120 = "HR120x120",
    HR240x240 = "HR240x240",
    HR360x360 = "HR360x360",
    HR432x432 = "HR432x432",
    HR504x504 = "HR504x504",
    HR648x648 = "HR648x648",
});

name_enum!(ImAddressKey {
    ImAddress1 = "ImAddress1",
    ImAddress2 = "ImAddress2",
    ImAddress3 = "ImAddress3",
});

name_enum!(EmailAddressKey {
    EmailAddress1 = "EmailAddress1",
    EmailAddress2 = "EmailAddress2",
    EmailAddress3 = "EmailAddress3",
});

name_enum!(PhoneNumberKey {
    AssistantPhone = "AssistantPhone",
    BusinessFax = "BusinessFax",
    BusinessPhone = "BusinessPhone",
    BusinessPhone2 = "BusinessPhone2",
    Callback = "Callback",
    CarPhone = "CarPhone",
    CompanyMainPhone = "CompanyMainPhone",
    HomeFax = "HomeFax",
    HomePhone = "HomePhone",
    HomePhone2 = "HomePhone2",
    Isdn = "Isdn",
    MobilePhone = "MobilePhone",
    OtherFax = "OtherFax",
    OtherTelephone = "OtherTelephone",
    Pager = "Pager",
    PrimaryPhone = "PrimaryPhone",
    RadioPhone = "RadioPhone",
    Telex = "Telex",
    TtyTddPhone = "TtyTddPhone",
    BusinessMobile = "BusinessMobile",
    IPPhone = "IPPhone",
    Mms = "Mms",
    Msn = "Msn",
});

name_enum!(PhysicalAddressKey {
    Business = "Business",
    Home = "Home",
    Other = "Other",
});

name_enum!(PhysicalAddressIndex {
    None = "None",
    Business = "Business",
    Home = "Home",
    Other = "Other",
});

name_enum!(FileAsMapping {
    None = "None",
    LastCommaFirst = "LastCommaFirst",
    FirstSpaceLast = "FirstSpaceLast",
    Company = "Company",
    LastCommaFirstCompany = "LastCommaFirstCompany",
    CompanyLastFirst = "CompanyLastFirst",
    LastFirst = "LastFirst",
    LastFirstCompany = "LastFirstCompany",
    CompanyLastCommaFirst = "CompanyLastCommaFirst",
    LastFirstSuffix = "LastFirstSuffix",
    LastSpaceFirstCompany = "LastSpaceFirstCompany",
    CompanyLastSpaceFirst = "CompanyLastSpaceFirst",
    LastSpaceFirst = "LastSpaceFirst",
    DisplayName = "DisplayName",
    FirstName = "FirstName",
    LastFirstMiddleSuffix = "LastFirstMiddleSuffix",
    LastName = "LastName",
    Empty = "Empty",
});

name_enum!(ContactSource {
    ActiveDirectory = "ActiveDirectory",
    Store = "Store",
});

name_enum!(MemberStatus {
    Unrecognized = "Unrecognized",
    Normal = "Normal",
    Demoted = "Demoted",
});

name_enum!(LocationSource {
    None = "None",
    LocationServices = "LocationServices",
    PhonebookServices = "PhonebookServices",
    Device = "Device",
    Contact = "Contact",
    Resource = "Resource",
});

name_enum!(ContactUrlKey {
    Personal = "Personal",
    Business = "Business",
    Attachment = "Attachment",
    EbcDisplayDefinition = "EbcDisplayDefinition",
    EbcFinalImage = "EbcFinalImage",
    EbcLogo = "EbcLogo",
    Feed = "Feed",
    Image = "Image",
    InternalMarker = "InternalMarker",
    Other = "Other",
});

name_enum!(TransitionTargetKind {
    Period = "Period",
    Group = "Group",
});

name_enum!(IconIndex {
    Default = "Default",
    PostItem = "PostItem",
    MailRead = "MailRead",
    MailUnread = "MailUnread",
    MailReplied = "MailReplied",
    MailForwarded = "MailForwarded",
    MailEncrypted = "MailEncrypted",
    MailSmimeSigned = "MailSmimeSigned",
    MailEncryptedReplied = "MailEncryptedReplied",
    MailSmimeSignedReplied = "MailSmimeSignedReplied",
    MailEncryptedForwarded = "MailEncryptedForwarded",
    MailSmimeSignedForwarded = "MailSmimeSignedForwarded",
    MailEncryptedRead = "MailEncryptedRead",
    MailSmimeSignedRead = "MailSmimeSignedRead",
    MailIrm = "MailIrm",
    MailIrmForwarded = "MailIrmForwarded",
    MailIrmReplied = "MailIrmReplied",
    SmsSubmitted = "SmsSubmitted",
    SmsRoutedToDeliveryPoint = "SmsRoutedToDeliveryPoint",
    SmsRoutedToExternalMessagingSystem = "SmsRoutedToExternalMessagingSystem",
    SmsDelivered = "SmsDelivered",
    OutlookDefaultForContacts = "OutlookDefaultForContacts",
    AppointmentItem = "AppointmentItem",
    AppointmentRecur = "AppointmentRecur",
    AppointmentMeet = "AppointmentMeet",
    AppointmentMeetRecur = "AppointmentMeetRecur",
    AppointmentMeetNY = "AppointmentMeetNY",
    AppointmentMeetYes = "AppointmentMeetYes",
    AppointmentMeetNo = "AppointmentMeetNo",
    AppointmentMeetMaybe = "AppointmentMeetMaybe",
    AppointmentMeetCancel = "AppointmentMeetCancel",
    AppointmentMeetInfo = "AppointmentMeetInfo",
    TaskItem = "TaskItem",
    TaskRecur = "TaskRecur",
    TaskOwned = "TaskOwned",
    TaskDelegated = "TaskDelegated",
});

name_enum!(Aggregate {
    Minimum = "Minimum",
    Maximum = "Maximum",
});

name_enum!(StandardGroupBy {
    ConversationTopic = "ConversationTopic",
});

name_enum!(SendPrompt {
    None = "None",
    Send = "Send",
    VotingOption = "VotingOption",
});

name_enum!(RuleField {
    RuleId = "RuleId",
    DisplayName = "DisplayName",
    Priority = "Priority",
    IsNotSupported = "IsNotSupported",
    Actions = "Actions",
    ConditionCategories = "Condition:Categories",
    ConditionContainsBodyStrings = "Condition:ContainsBodyStrings",
    ConditionContainsHeaderStrings = "Condition:ContainsHeaderStrings",
    ConditionContainsRecipientStrings = "Condition:ContainsRecipientStrings",
    ConditionContainsSenderStrings = "Condition:ContainsSenderStrings",
    ConditionContainsSubjectOrBodyStrings = "Condition:ContainsSubjectOrBodyStrings",
    ConditionContainsSubjectStrings = "Condition:ContainsSubjectStrings",
    ConditionFlaggedForAction = "Condition:FlaggedForAction",
    ConditionFromAddresses = "Condition:FromAddresses",
    ConditionFromConnectedAccounts = "Condition:FromConnectedAccounts",
    ConditionHasAttachments = "Condition:HasAttachments",
    ConditionImportance = "Condition:Importance",
    ConditionIsApprovalRequest = "Condition:IsApprovalRequest",
    ConditionIsAutomaticForward = "Condition:IsAutomaticForward",
    ConditionIsAutomaticReply = "Condition:IsAutomaticReply",
    ConditionIsEncrypted = "Condition:IsEncrypted",
    ConditionIsMeetingRequest = "Condition:IsMeetingRequest",
    ConditionIsMeetingResponse = "Condition:IsMeetingResponse",
    ConditionIsNDR = "Condition:IsNDR",
    ConditionIsPermissionControlled = "Condition:IsPermissionControlled",
    ConditionIsReadReceipt = "Condition:IsReadReceipt",
    ConditionIsSigned = "Condition:IsSigned",
    ConditionIsVoicemail = "Condition:IsVoicemail",
    ConditionItemClasses = "Condition:ItemClasses",
    ConditionMessageClassifications = "Condition:MessageClassifications",
    ConditionNotSentToMe = "Condition:NotSentToMe",
    ConditionSentCcMe = "Condition:SentCcMe",
    ConditionSentOnlyToMe = "Condition:SentOnlyToMe",
    ConditionSentToAddresses = "Condition:SentToAddresses",
    ConditionSentToMe = "Condition:SentToMe",
    ConditionSentToOrCcMe = "Condition:SentToOrCcMe",
    ConditionSensitivity = "Condition:Sensitivity",
    ConditionWithinDateRange = "Condition:WithinDateRange",
    ConditionWithinSizeRange = "Condition:WithinSizeRange",
    ExceptionCategories = "Exception:Categories",
    ExceptionContainsBodyStrings = "Exception:ContainsBodyStrings",
    ExceptionContainsHeaderStrings = "Exception:ContainsHeaderStrings",
    ExceptionContainsRecipientStrings = "Exception:ContainsRecipientStrings",
    ExceptionContainsSenderStrings = "Exception:ContainsSenderStrings",
    ExceptionContainsSubjectOrBodyStrings = "Exception:ContainsSubjectOrBodyStrings",
    ExceptionContainsSubjectStrings = "Exception:ContainsSubjectStrings",
    ExceptionFlaggedForAction = "Exception:FlaggedForAction",
    ExceptionFromAddresses = "Exception:FromAddresses",
    ExceptionFromConnectedAccounts = "Exception:FromConnectedAccounts",
    ExceptionHasAttachments = "Exception:HasAttachments",
    ExceptionImportance = "Exception:Importance",
    ExceptionIsApprovalRequest = "Exception:IsApprovalRequest",
    ExceptionIsAutomaticForward = "Exception:IsAutomaticForward",
    ExceptionIsAutomaticReply = "Exception:IsAutomaticReply",
    ExceptionIsEncrypted = "Exception:IsEncrypted",
    ExceptionIsMeetingRequest = "Exception:IsMeetingRequest",
    ExceptionIsMeetingResponse = "Exception:IsMeetingResponse",
    ExceptionIsNDR = "Exception:IsNDR",
    ExceptionIsPermissionControlled = "Exception:IsPermissionControlled",
    ExceptionIsReadReceipt = "Exception:IsReadReceipt",
    ExceptionIsSigned = "Exception:IsSigned",
    ExceptionIsVoicemail = "Exception:IsVoicemail",
    ExceptionItemClasses = "Exception:ItemClasses",
    ExceptionMessageClassifications = "Exception:MessageClassifications",
    ExceptionNotSentToMe = "Exception:NotSentToMe",
    ExceptionSentCcMe = "Exception:SentCcMe",
    ExceptionSentOnlyToMe = "Exception:SentOnlyToMe",
    ExceptionSentToAddresses = "Exception:SentToAddresses",
    ExceptionSentToMe = "Exception:SentToMe",
    ExceptionSentToOrCcMe = "Exception:SentToOrCcMe",
    ExceptionSensitivity = "Exception:Sensitivity",
    ExceptionWithinDateRange = "Exception:WithinDateRange",
    ExceptionWithinSizeRange = "Exception:WithinSizeRange",
    ActionAssignCategories = "Action:AssignCategories",
    ActionCopyToFolder = "Action:CopyToFolder",
    ActionDelete = "Action:Delete",
    ActionForwardAsAttachmentToRecipients = "Action:ForwardAsAttachmentToRecipients",
    ActionForwardToRecipients = "Action:ForwardToRecipients",
    ActionMarkImportance = "Action:MarkImportance",
    ActionMarkAsRead = "Action:MarkAsRead",
    ActionMoveToFolder = "Action:MoveToFolder",
    ActionPermanentDelete = "Action:PermanentDelete",
    ActionRedirectToRecipients = "Action:RedirectToRecipients",
    ActionSendSMSAlertToRecipients = "Action:SendSMSAlertToRecipients",
    ActionServerReplyWithMessage = "Action:ServerReplyWithMessage",
    ActionStopProcessingRules = "Action:StopProcessingRules",
    IsEnabled = "IsEnabled",
    IsInError = "IsInError",
    Conditions = "Conditions",
    Exceptions = "Exceptions",
});

name_enum!(RuleValidationErrorCode {
    ADOperationFailure = "ADOperationFailure",
    ConnectedAccountNotFound = "ConnectedAccountNotFound",
    CreateWithRuleId = "CreateWithRuleId",
    EmptyValueFound = "EmptyValueFound",
    DuplicatedPriority = "DuplicatedPriority",
    DuplicatedOperationOnTheSameRule = "DuplicatedOperationOnTheSameRule",
    FolderDoesNotExist = "FolderDoesNotExist",
    InvalidAddress = "InvalidAddress",
    InvalidDateRange = "InvalidDateRange",
    InvalidFolderId = "InvalidFolderId",
    InvalidSizeRange = "InvalidSizeRange",
    InvalidValue = "InvalidValue",
    MessageClassificationNotFound = "MessageClassificationNotFound",
    MissingAction = "MissingAction",
    MissingParameter = "MissingParameter",
    MissingRangeValue = "MissingRangeValue",
    NotSettable = "NotSettable",
    RecipientDoesNotExist = "RecipientDoesNotExist",
    RuleNotFound = "RuleNotFound",
    SizeLessThanZero = "SizeLessThanZero",
    StringValueTooBig = "StringValueTooBig",
    UnsupportedAddress = "UnsupportedAddress",
    UnexpectedError = "UnexpectedError",
    UnsupportedRule = "UnsupportedRule",
});

name_enum!(FlaggedForAction {
    Any = "Any",
    Call = "Call",
    DoNotForward = "DoNotForward",
    FollowUp = "FollowUp",
    Fyi = "FYI",
    Forward = "Forward",
    NoResponseNecessary = "NoResponseNecessary",
    Read = "Read",
    Reply = "Reply",
    ReplyToAll = "ReplyToAll",
    Review = "Review",
});

name_enum!(ViewFilter {
    All = "All",
    Flagged = "Flagged",
    HasAttachment = "HasAttachment",
    ToOrCcMe = "ToOrCcMe",
    Unread = "Unread",
    TaskActive = "TaskActive",
    TaskOverdue = "TaskOverdue",
    TaskCompleted = "TaskCompleted",
    Suggestions = "Suggestions",
    SuggestionsRespond = "SuggestionsRespond",
    SuggestionsDelete = "SuggestionsDelete",
    NoClutter = "NoClutter",
    Clutter = "Clutter",
});

name_enum!(ConversationQueryTraversal {
    Shallow = "Shallow",
    Deep = "Deep",
});

name_enum!(MailboxSearchLocation {
    PrimaryOnly = "PrimaryOnly",
    ArchiveOnly = "ArchiveOnly",
    All = "All",
});

name_enum!(ConversationNodeSortOrder {
    TreeOrderAscending = "TreeOrderAscending",
    TreeOrderDescending = "TreeOrderDescending",
    DateOrderAscending = "DateOrderAscending",
    DateOrderDescending = "DateOrderDescending",
});

name_enum!(ReminderActionType {
    Dismiss = "Dismiss",
    Snooze = "Snooze",
});

name_enum!(CreateAction {
    CreateNew = "CreateNew",
    Update = "Update",
    UpdateOrCreate = "UpdateOrCreate",
});

name_enum!(ReminderGroup {
    Calendar = "Calendar",
    Task = "Task",
});

name_enum!(ReminderKind {
    All = "All",
    Current = "Current",
    Old = "Old",
});
