/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jmap_proto::{
    method::query::{QueryRequest, QueryResponse},
    object::JmapObject,
    types::state::State,
};
use std::cmp;
use types::id::Id;

pub struct QueryResponseBuilder {
    requested_position: i32,
    position: i32,
    pub limit: usize,
    anchor: u64,
    anchor_offset: i32,
    pub has_anchor: bool,
    pub anchor_found: bool,
    index: i32,
    position_override: Option<usize>,

    pub response: QueryResponse,
}

impl QueryResponseBuilder {
    pub fn new<T: JmapObject + Sync + Send>(
        total_results: usize,
        max_results: usize,
        query_state: State,
        request: &QueryRequest<T>,
    ) -> Self {
        let limit_total = match request.limit {
            Some(limit) => limit.min(max_results).min(total_results),
            None => max_results.min(total_results),
        };

        QueryResponseBuilder {
            requested_position: request.position.unwrap_or(0),
            position: request.position.unwrap_or(0),
            limit: limit_total,
            has_anchor: request.anchor.is_some(),
            anchor: request.anchor.map(|anchor| anchor.id()).unwrap_or(0),
            anchor_offset: request.anchor_offset.unwrap_or(0),
            anchor_found: false,
            index: 0,
            position_override: None,
            response: QueryResponse {
                account_id: request.account_id,
                query_state,
                can_calculate_changes: true,
                position: 0,
                ids: vec![],
                total: if request.calculate_total.unwrap_or(false) {
                    Some(total_results)
                } else {
                    None
                },
                limit: request
                    .limit
                    .is_none_or(|limit| limit > max_results)
                    .then_some(max_results),
            },
        }
    }

    #[inline(always)]
    pub fn add(&mut self, prefix_id: u32, document_id: u32) -> bool {
        self.add_id(Id::from_parts(prefix_id, document_id))
    }

    pub fn add_id(&mut self, id: Id) -> bool {
        let id_u64 = id.id();

        if !self.has_anchor {
            if self.position >= 0 {
                if self.position > 0 {
                    self.position -= 1;
                } else if self.response.ids.len() < self.limit {
                    self.response.ids.push(id);
                    if self.response.ids.len() == self.limit {
                        return false;
                    }
                } else {
                    return false;
                }
            } else {
                self.response.ids.push(id);
            }
        } else {
            let current_index = self.index;
            self.index += 1;

            if id_u64 == self.anchor {
                self.anchor_found = true;
                self.position = current_index.saturating_add(self.anchor_offset).max(0);
            }

            if self.anchor_offset >= 0 {
                if self.anchor_found && current_index >= self.position {
                    if self.response.ids.len() >= self.limit {
                        return false;
                    }
                    self.response.ids.push(id);
                    if self.response.ids.len() == self.limit {
                        return false;
                    }
                }
            } else {
                self.response.ids.push(id);
                if self.anchor_found
                    && self.response.ids.len() >= self.position as usize + self.limit
                {
                    return false;
                }
            }
        }

        true
    }

    pub fn add_counted(&mut self, id: Id) -> bool {
        match &mut self.response.total {
            Some(total) => {
                *total += 1;
                self.add_id(id);
                true
            }
            None => self.add_id(id),
        }
    }

    pub fn build(mut self) -> trc::Result<QueryResponse> {
        if let Some(position) = self.position_override {
            self.response.position = i32::try_from(position).unwrap_or(i32::MAX);
            return Ok(self.response);
        }

        if self.has_anchor {
            if !self.anchor_found {
                return Err(trc::JmapEvent::AnchorNotFound.into_err());
            }

            let start = self.position.max(0) as usize;
            if self.anchor_offset < 0 {
                let start = start.min(self.response.ids.len());
                let end = cmp::min(start + self.limit, self.response.ids.len());
                self.response.ids = self.response.ids[start..end].to_vec();
            }
            self.response.position = start as i32;

            return Ok(self.response);
        }

        if self.requested_position >= 0 {
            self.response.position = if self.position == 0 {
                self.requested_position
            } else {
                0
            };
        } else {
            let position = self.position.unsigned_abs() as usize;
            let start_offset = if position < self.response.ids.len() {
                self.response.ids.len() - position
            } else {
                0
            };
            self.response.position = start_offset as i32;
            let end_offset = cmp::min(start_offset + self.limit, self.response.ids.len());

            self.response.ids = self.response.ids[start_offset..end_offset].to_vec();
        }

        Ok(self.response)
    }
}

impl QueryResponseBuilder {
    pub fn with_position(mut self, position: usize) -> Self {
        self.position_override = Some(position);
        self
    }
}

impl QueryResponseBuilder {
    pub fn new_streaming<T: JmapObject + Sync + Send>(
        max_results: usize,
        query_state: State,
        request: &QueryRequest<T>,
    ) -> Self {
        let limit = request
            .limit
            .map_or(max_results, |limit| limit.min(max_results));

        QueryResponseBuilder {
            requested_position: request.position.unwrap_or(0),
            position: request.position.unwrap_or(0),
            limit,
            has_anchor: request.anchor.is_some(),
            anchor: request.anchor.map(|anchor| anchor.id()).unwrap_or(0),
            anchor_offset: request.anchor_offset.unwrap_or(0),
            anchor_found: false,
            index: 0,
            position_override: None,
            response: QueryResponse {
                account_id: request.account_id,
                query_state,
                can_calculate_changes: true,
                position: 0,
                ids: vec![],
                total: request.calculate_total.unwrap_or(false).then_some(0),
                limit: request
                    .limit
                    .is_none_or(|limit| limit > max_results)
                    .then_some(max_results),
            },
        }
    }

    pub fn page_limit(&self) -> Option<usize> {
        if self.limit == 0 {
            None
        } else if self.has_anchor {
            usize::try_from(self.anchor_offset.max(0))
                .ok()
                .map(|offset| offset + self.limit + 1)
        } else {
            usize::try_from(self.requested_position)
                .ok()
                .map(|position| position + self.limit)
        }
    }

    pub fn wants_total(&self) -> bool {
        self.response.total.is_some()
    }

    pub fn finish(mut self, total: Option<usize>) -> trc::Result<QueryResponse> {
        debug_assert_eq!(self.response.total.is_some(), total.is_some());
        self.response.total = self.response.total.and(total);
        self.build()
    }
}
