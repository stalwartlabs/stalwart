/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    responses::{WriteXml, XmlEscape},
    schema::{
        Namespace, Namespaces,
        property::{DavProperty, Privilege},
        response::{
            Ace, AclRestrictions, GrantDeny, Href, List, Principal, PrincipalSearchProperty,
            PrincipalSearchPropertySet, RequiredPrincipal, Resource, SupportedPrivilege,
        },
    },
};

impl WriteXml for SupportedPrivilege {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:supported-privilege>");
        self.privilege.write_xml(out);
        if self.abstract_ {
            out.push_str("<D:abstract/>");
        }
        out.push_str("<D:description>");
        self.description.write_escaped_to(out);
        out.push_str("</D:description>");
        self.supported_privilege.write_xml(out);
        out.push_str("</D:supported-privilege>");
    }
}

impl SupportedPrivilege {
    pub fn new(privilege: Privilege, description: impl Into<String>) -> Self {
        SupportedPrivilege {
            privilege,
            abstract_: false,
            description: description.into(),
            supported_privilege: List(vec![]),
        }
    }

    pub fn with_abstract(mut self) -> Self {
        self.abstract_ = true;
        self
    }

    pub fn with_supported_privilege(mut self, supported_privilege: SupportedPrivilege) -> Self {
        self.supported_privilege.0.push(supported_privilege);
        self
    }
}

impl WriteXml for Ace {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:ace>");
        if self.invert {
            out.push_str("<D:invert>");
        }
        self.principal.write_xml(out);
        if self.invert {
            out.push_str("</D:invert>");
        }
        self.grant_deny.write_xml(out);
        if self.protected {
            out.push_str("<D:protected/>");
        }
        if let Some(inherited) = &self.inherited {
            out.push_str("<D:inherited>");
            inherited.write_xml(out);
            out.push_str("</D:inherited>");
        }
        out.push_str("</D:ace>");
    }
}

impl WriteXml for Principal {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:principal>");
        match self {
            Principal::Href(href) => href.write_xml(out),
            Principal::Response(response) => response.write_xml(out),
            Principal::All => out.push_str("<D:all/>"),
            Principal::Authenticated => out.push_str("<D:authenticated/>"),
            Principal::Unauthenticated => out.push_str("<D:unauthenticated/>"),
            Principal::Property(property) => {
                out.push_str("<D:property>");
                property.write_xml(out);
                out.push_str("</D:property>");
            }
            Principal::Self_ => out.push_str("<D:self/>"),
        }
        out.push_str("</D:principal>");
    }
}

impl WriteXml for GrantDeny {
    fn write_xml(&self, out: &mut String) {
        match self {
            GrantDeny::Grant(privileges) => {
                out.push_str("<D:grant>");
                privileges.write_xml(out);
                out.push_str("</D:grant>")
            }
            GrantDeny::Deny(privileges) => {
                out.push_str("<D:deny>");
                privileges.write_xml(out);
                out.push_str("</D:deny>")
            }
        }
    }
}

impl WriteXml for AclRestrictions {
    fn write_xml(&self, out: &mut String) {
        if self.grant_only {
            out.push_str("<D:grant-only/>");
        }
        if self.no_invert {
            out.push_str("<D:no-invert/>");
        }
        if self.deny_before_grant {
            out.push_str("<D:deny-before-grant/>");
        }
        if let Some(required_principal) = &self.required_principal {
            required_principal.write_xml(out);
        }
    }
}

impl WriteXml for RequiredPrincipal {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:required-principal>");
        match self {
            RequiredPrincipal::All => out.push_str("<D:all/>"),
            RequiredPrincipal::Authenticated => out.push_str("<D:authenticated/>"),
            RequiredPrincipal::Unauthenticated => out.push_str("<D:unauthenticated/>"),
            RequiredPrincipal::Self_ => out.push_str("<D:self/>"),
            RequiredPrincipal::Href(hrefs) => hrefs.write_xml(out),
            RequiredPrincipal::Property(properties) => {
                for property in properties {
                    out.push_str("<D:property>");
                    property.write_xml(out);
                    out.push_str("</D:property>");
                }
            }
        }
        out.push_str("</D:required-principal>");
    }
}

impl WriteXml for Privilege {
    fn write_xml(&self, out: &mut String) {
        match self {
            Privilege::Read => out.push_str("<D:privilege><D:read/></D:privilege>"),
            Privilege::Write => out.push_str("<D:privilege><D:write/></D:privilege>"),
            Privilege::WriteProperties => {
                out.push_str("<D:privilege><D:write-properties/></D:privilege>")
            }
            Privilege::WriteContent => {
                out.push_str("<D:privilege><D:write-content/></D:privilege>")
            }
            Privilege::Unlock => out.push_str("<D:privilege><D:unlock/></D:privilege>"),
            Privilege::ReadAcl => out.push_str("<D:privilege><D:read-acl/></D:privilege>"),
            Privilege::ReadCurrentUserPrivilegeSet => {
                out.push_str("<D:privilege><D:read-current-user-privilege-set/></D:privilege>")
            }
            Privilege::WriteAcl => out.push_str("<D:privilege><D:write-acl/></D:privilege>"),
            Privilege::Bind => out.push_str("<D:privilege><D:bind/></D:privilege>"),
            Privilege::Unbind => out.push_str("<D:privilege><D:unbind/></D:privilege>"),
            Privilege::All => out.push_str("<D:privilege><D:all/></D:privilege>"),
            Privilege::ReadFreeBusy => {
                out.push_str("<D:privilege><A:read-free-busy/></D:privilege>")
            }
            Privilege::ScheduleDeliver => {
                out.push_str("<D:privilege><A:schedule-deliver/></D:privilege>")
            }
            Privilege::ScheduleDeliverInvite => {
                out.push_str("<D:privilege><A:schedule-deliver-invite/></D:privilege>")
            }
            Privilege::ScheduleDeliverReply => {
                out.push_str("<D:privilege><A:schedule-deliver-reply/></D:privilege>")
            }
            Privilege::ScheduleQueryFreeBusy => {
                out.push_str("<D:privilege><A:schedule-query-freebusy/></D:privilege>")
            }
            Privilege::ScheduleSend => {
                out.push_str("<D:privilege><A:schedule-send/></D:privilege>")
            }
            Privilege::ScheduleSendInvite => {
                out.push_str("<D:privilege><A:schedule-send-invite/></D:privilege>")
            }
            Privilege::ScheduleSendReply => {
                out.push_str("<D:privilege><A:schedule-send-reply/></D:privilege>")
            }
            Privilege::ScheduleSendFreeBusy => {
                out.push_str("<D:privilege><A:schedule-send-freebusy/></D:privilege>")
            }
        }
    }
}

impl WriteXml for Resource {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:resource>");
        self.href.write_xml(out);
        self.privilege.write_xml(out);
        out.push_str("</D:resource>");
    }
}

impl WriteXml for PrincipalSearchPropertySet {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:principal-search-property-set ");
        self.namespaces.write_xml(out);
        out.push('>');
        self.properties.write_xml(out);
        out.push_str("</D:principal-search-property-set>");
    }
}

impl WriteXml for PrincipalSearchProperty {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:principal-search-property><D:prop>");
        self.name.write_xml(out);
        out.push_str("</D:prop>");
        out.push_str("<D:description>");
        self.description.write_escaped_to(out);
        out.push_str("</D:description></D:principal-search-property>");
    }
}

impl Resource {
    pub fn new(href: impl Into<String>, privilege: Privilege) -> Self {
        Resource {
            href: Href(href.into()),
            privilege,
        }
    }
}

impl PrincipalSearchPropertySet {
    pub fn to_xml(&self) -> String {
        self.to_document()
    }

    pub fn new(properties: Vec<PrincipalSearchProperty>) -> Self {
        PrincipalSearchPropertySet {
            namespaces: Namespaces::default(),
            properties: List(properties),
        }
    }

    pub fn with_namespace(mut self, namespace: Namespace) -> Self {
        self.namespaces.set(namespace);
        self
    }
}

impl PrincipalSearchProperty {
    pub fn new(name: impl Into<DavProperty>, description: impl Into<String>) -> Self {
        PrincipalSearchProperty {
            name: name.into(),
            description: description.into(),
        }
    }
}

impl Ace {
    pub fn new(principal: Principal, grant_deny: GrantDeny) -> Self {
        Ace {
            principal,
            invert: false,
            grant_deny,
            protected: false,
            inherited: None,
        }
    }

    pub fn with_invert(mut self) -> Self {
        self.invert = true;
        self
    }

    pub fn with_protected(mut self) -> Self {
        self.protected = true;
        self
    }

    pub fn with_inherited(mut self, inherited: impl Into<String>) -> Self {
        self.inherited = Some(Href(inherited.into()));
        self
    }
}

impl GrantDeny {
    pub fn grant(privileges: Vec<Privilege>) -> Self {
        GrantDeny::Grant(List(privileges))
    }

    pub fn deny(privileges: Vec<Privilege>) -> Self {
        GrantDeny::Deny(List(privileges))
    }
}

impl AclRestrictions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_grant_only(mut self) -> Self {
        self.grant_only = true;
        self
    }

    pub fn with_no_invert(mut self) -> Self {
        self.no_invert = true;
        self
    }

    pub fn with_deny_before_grant(mut self) -> Self {
        self.deny_before_grant = true;
        self
    }

    pub fn with_required_principal(mut self, required_principal: RequiredPrincipal) -> Self {
        self.required_principal = Some(required_principal);
        self
    }
}
