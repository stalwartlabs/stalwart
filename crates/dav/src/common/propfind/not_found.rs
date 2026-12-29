/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use dav_proto::schema::{property::DavProperty, response::ResponseWriter};
use hyper::StatusCode;
use std::{ops::Range, ptr};

#[derive(Default)]
pub(crate) struct NotFoundNames<'x> {
    names: Vec<&'x DavProperty>,
    found_again: usize,
    written: Range<usize>,
}

impl<'x> NotFoundNames<'x> {
    pub fn start_item(&mut self) {
        self.found_again = 0;
        if self.written.is_empty() {
            self.names.clear();
        }
    }

    pub fn push(&mut self, property: &'x DavProperty) {
        if !self.written.is_empty() {
            let last = self.names.get(self.found_again);
            if last.is_some_and(|last| ptr::eq(*last, property)) {
                self.found_again += 1;
                return;
            }
            self.forget_written();
        }
        self.names.push(property);
    }

    pub fn write(&mut self, writer: &mut ResponseWriter<'_>) {
        if !self.written.is_empty() {
            if self.found_again == 0
                || (self.found_again == self.names.len()
                    && writer.repeat_names(self.written.clone()))
            {
                return;
            }
            self.forget_written();
        }
        if !self.names.is_empty() {
            self.written = writer.names(self.names.iter().copied(), StatusCode::NOT_FOUND);
        }
    }

    fn forget_written(&mut self) {
        self.names.truncate(self.found_again);
        self.written = 0..0;
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/dav/src/common/propfind/not_found/tests.rs"]
mod tests;
