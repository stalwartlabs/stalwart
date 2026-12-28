/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Depth, Timeout,
    responses::WriteXml,
    schema::{
        Namespace,
        property::{ActiveLock, LockEntry, LockScope, LockType, SupportedLock},
        response::{Href, List},
    },
};
use types::metadata::{EncodedDavValue, XmlName};

const OWNER: XmlName<'static> = XmlName::borrowed(Some("DAV:"), "owner");

impl ActiveLock {
    fn write_owner(&self, out: &mut String) {
        let start = out.len();
        if let Some(owner) = &self.owner
            && owner
                .view()
                .write_property_prefixed(&OWNER, Namespace::Dav.prefix(), out)
                .is_err()
        {
            out.truncate(start);
        }
    }
}

impl WriteXml for ActiveLock {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:activelock>");
        self.lock_scope.write_xml(out);
        self.lock_type.write_xml(out);
        self.depth.write_xml(out);
        self.write_owner(out);
        self.timeout.write_xml(out);

        if let Some(lock_token) = &self.lock_token {
            out.push_str("<D:locktoken>");
            lock_token.write_xml(out);
            out.push_str("</D:locktoken>");
        }

        out.push_str("<D:lockroot>");
        self.lock_root.write_xml(out);
        out.push_str("</D:lockroot></D:activelock>");
    }
}

impl WriteXml for Depth {
    fn write_xml(&self, out: &mut String) {
        match self {
            Depth::Zero => out.push_str("<D:depth>0</D:depth>"),
            Depth::One => out.push_str("<D:depth>1</D:depth>"),
            Depth::Infinity => out.push_str("<D:depth>infinity</D:depth>"),
            Depth::None => out.push_str("<D:depth/>"),
        }
    }
}

impl WriteXml for Timeout {
    fn write_xml(&self, out: &mut String) {
        match self {
            Timeout::Infinite => out.push_str("<D:timeout>Infinite</D:timeout>"),
            Timeout::Second(s) => {
                out.push_str("<D:timeout>Second-");
                s.write_xml(out);
                out.push_str("</D:timeout>");
            }
            Timeout::None => {}
        }
    }
}

impl WriteXml for LockEntry {
    fn write_xml(&self, out: &mut String) {
        out.push_str("<D:lockentry>");
        self.lock_scope.write_xml(out);
        self.lock_type.write_xml(out);
        out.push_str("</D:lockentry>");
    }
}

impl WriteXml for LockScope {
    fn write_xml(&self, out: &mut String) {
        match self {
            LockScope::Exclusive => out.push_str("<D:lockscope><D:exclusive/></D:lockscope>"),
            LockScope::Shared => out.push_str("<D:lockscope><D:shared/></D:lockscope>"),
        }
    }
}

impl WriteXml for LockType {
    fn write_xml(&self, out: &mut String) {
        match self {
            LockType::Write => out.push_str("<D:locktype><D:write/></D:locktype>"),
            LockType::Other => out.push_str("<D:locktype><D:other/></D:locktype>"),
        }
    }
}

impl ActiveLock {
    pub fn new(href: impl Into<String>, lock_scope: LockScope) -> Self {
        Self {
            lock_scope,
            lock_type: LockType::Write,
            depth: Depth::Infinity,
            owner: None,
            timeout: Timeout::Infinite,
            lock_token: None,
            lock_root: Href(href.into()),
        }
    }

    pub fn with_depth(mut self, depth: Depth) -> Self {
        self.depth = depth;
        self
    }

    pub fn with_timeout(mut self, timeout: u64) -> Self {
        self.timeout = Timeout::Second(timeout);
        self
    }

    pub fn with_owner_opt(mut self, owner: Option<EncodedDavValue>) -> Self {
        self.owner = owner;
        self
    }

    pub fn with_owner(mut self, owner: EncodedDavValue) -> Self {
        self.owner = Some(owner);
        self
    }

    pub fn with_lock_token(mut self, token: impl Into<String>) -> Self {
        self.lock_token = Some(Href(token.into()));
        self
    }
}

impl Default for SupportedLock {
    fn default() -> Self {
        Self(List(vec![
            LockEntry {
                lock_scope: LockScope::Exclusive,
                lock_type: LockType::Write,
            },
            LockEntry {
                lock_scope: LockScope::Shared,
                lock_type: LockType::Write,
            },
        ]))
    }
}
