/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

macro_rules! reports {
    ($($name:literal),+ $(,)?) => {
        concat!($(
            "<D:supported-report><D:report><", $name, "/></D:report></D:supported-report>"
        ),+)
    };
}

macro_rules! lock_entries {
    ($($scope:literal),+) => {
        concat!($(
            "<D:lockentry><D:lockscope><", $scope, "/></D:lockscope>",
            "<D:locktype><D:write/></D:locktype></D:lockentry>"
        ),+)
    };
}

macro_rules! privileges {
    ($($name:literal),+ $(,)?) => {
        concat!($("<D:privilege><", $name, "/></D:privilege>"),+)
    };
}

macro_rules! supported {
    ($name:literal, $description:literal $(, $inner:expr)* $(,)?) => {
        concat!(
            "<D:supported-privilege>", privileges!($name),
            "<D:description>", $description, "</D:description>",
            $($inner,)*
            "</D:supported-privilege>"
        )
    };
}

macro_rules! supported_all {
    ($($inner:expr),+ $(,)?) => {
        concat!(
            "<D:supported-privilege>", privileges!("D:all"),
            "<D:abstract/><D:description>Any operation</D:description>",
            supported!(
                "D:read", "Read objects",
                supported!("D:read-current-user-privilege-set", "Read current user privileges"),
            ),
            $($inner,)+
            "</D:supported-privilege>"
        )
    };
}

macro_rules! supported_items {
    ($($inner:expr),*) => {
        supported_all!(
            supported!(
                "D:write", "Write objects",
                supported!("D:write-properties", "Write properties"),
                supported!("D:write-content", "Write object contents"),
                supported!("D:bind", "Add resources to a collection"),
                supported!("D:unbind", "Remove resources from a collection"),
                supported!("D:unlock", "Unlock resources"),
            ),
            supported!("D:read-acl", "Read ACL"),
            supported!("D:write-acl", "Write ACL"),
            $($inner,)*
        )
    };
}

macro_rules! components {
    ($($name:literal),+ $(,)?) => {
        concat!($("<A:comp name=\"", $name, "\"/>"),+)
    };
}

macro_rules! collations {
    ($tag:literal) => {
        concat!(
            "<",
            $tag,
            ">i;ascii-casemap</",
            $tag,
            ">",
            "<",
            $tag,
            ">i;octet</",
            $tag,
            ">",
            "<",
            $tag,
            ">i;unicode-casemap</",
            $tag,
            ">"
        )
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Constant(pub(super) &'static str);

impl Constant {
    pub const CALENDAR_TYPE: Self = Constant("<D:collection/><A:calendar/>");
    pub const ADDRESS_BOOK_TYPE: Self = Constant("<D:collection/><B:addressbook/>");
    pub const FOLDER_TYPE: Self = Constant("<D:collection/>");
    pub const INBOX_TYPE: Self = Constant("<D:collection/><A:schedule-inbox/>");
    pub const OUTBOX_TYPE: Self = Constant("<D:collection/><A:schedule-outbox/>");

    pub const CALENDAR_REPORTS: Self = Constant(reports!(
        "D:sync-collection",
        "D:acl-principal-prop-set",
        "D:principal-match",
        "D:expand-property",
        "A:calendar-query",
        "A:calendar-multiget",
        "A:free-busy-query",
    ));
    pub const ADDRESS_BOOK_REPORTS: Self = Constant(reports!(
        "D:sync-collection",
        "D:acl-principal-prop-set",
        "D:principal-match",
        "D:expand-property",
        "B:addressbook-query",
        "B:addressbook-multiget",
    ));
    pub const FOLDER_REPORTS: Self = Constant(reports!(
        "D:sync-collection",
        "D:acl-principal-prop-set",
        "D:principal-match",
    ));
    pub const SCHEDULING_REPORTS: Self = Constant(reports!(
        "D:sync-collection",
        "A:calendar-query",
        "A:calendar-multiget",
    ));

    pub const SUPPORTED_LOCK: Self = Constant(lock_entries!("D:exclusive", "D:shared"));

    pub const SUPPORTED_PRIVILEGES: Self = Constant(supported_items!());
    pub const CALENDAR_SUPPORTED_PRIVILEGES: Self = Constant(supported_items!(supported!(
        "A:read-free-busy",
        "Read free/busy information"
    )));
    pub const INBOX_SUPPORTED_PRIVILEGES: Self = Constant(supported_all!(supported!(
        "A:schedule-deliver",
        "Deliver calendar scheduling messages",
        supported!(
            "A:schedule-deliver-invite",
            "Deliver calendar scheduling invites"
        ),
        supported!(
            "A:schedule-deliver-reply",
            "Deliver calendar scheduling replies"
        ),
        supported!("A:schedule-query-freebusy", "Query free/busy information"),
    )));
    pub const OUTBOX_SUPPORTED_PRIVILEGES: Self = Constant(supported_all!(supported!(
        "A:schedule-send",
        "Send calendar scheduling messages",
        supported!("A:schedule-send-invite", "Send calendar scheduling invites"),
        supported!("A:schedule-send-reply", "Send calendar scheduling replies"),
        supported!("A:schedule-send-freebusy", "Send free/busy information"),
    )));

    pub const MEMBER_PRIVILEGES: Self = Constant(privileges!(
        "D:all",
        "D:read",
        "D:write",
        "D:write-properties",
        "D:write-content",
        "D:unlock",
        "D:read-acl",
        "D:read-current-user-privilege-set",
        "D:write-acl",
        "D:bind",
        "D:unbind",
    ));
    pub const CALENDAR_MEMBER_PRIVILEGES: Self = Constant(privileges!(
        "D:all",
        "D:read",
        "D:write",
        "D:write-properties",
        "D:write-content",
        "D:unlock",
        "D:read-acl",
        "D:read-current-user-privilege-set",
        "D:write-acl",
        "D:bind",
        "D:unbind",
        "A:read-free-busy",
    ));

    pub const CALENDAR_COMPONENTS: Self = Constant(components!(
        "VEVENT",
        "VTODO",
        "VJOURNAL",
        "VFREEBUSY",
        "VTIMEZONE",
        "VALARM",
        "STANDARD",
        "DAYLIGHT",
        "PARTICIPANT",
        "VLOCATION",
        "VRESOURCE",
    ));
    pub const CALENDAR_COLLATIONS: Self = Constant(collations!("A:supported-collation"));
    pub const ADDRESS_BOOK_COLLATIONS: Self = Constant(collations!("B:supported-collation"));
}
