/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{GroupwareResources, MessageStoreCache, Server, storage::metadata::MetadataViewer};
use jmap_proto::types::state::State;
use std::future::Future;
use trc::AddContext;
use types::{
    ChangeId,
    collection::{Collection, SyncCollection},
};

pub trait StateManager: Sync + Send {
    fn get_state(
        &self,
        account_id: u32,
        collection: SyncCollection,
    ) -> impl Future<Output = trc::Result<State>> + Send;

    fn assert_state(
        &self,
        account_id: u32,
        collection: SyncCollection,
        if_in_state: &Option<State>,
    ) -> impl Future<Output = trc::Result<State>> + Send;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ViewerChangeId(ChangeId);

pub trait MetadataStateManager: Sync + Send {
    fn viewer_change_id(
        &self,
        viewer: Option<MetadataViewer>,
        account_id: u32,
        collection: Collection,
    ) -> impl Future<Output = trc::Result<ViewerChangeId>> + Send;
}

pub trait JmapCacheState: Sync + Send {
    fn get_state(&self, is_container: bool) -> State;

    fn assert_state(&self, is_container: bool, if_in_state: &Option<State>) -> trc::Result<State> {
        self.get_state(is_container).assert_matches(if_in_state)
    }
}

impl StateManager for Server {
    async fn get_state(&self, account_id: u32, collection: SyncCollection) -> trc::Result<State> {
        self.core
            .storage
            .data
            .get_last_change_id(account_id, collection.into())
            .await
            .caused_by(trc::location!())
            .map(State::from)
    }

    async fn assert_state(
        &self,
        account_id: u32,
        collection: SyncCollection,
        if_in_state: &Option<State>,
    ) -> trc::Result<State> {
        self.get_state(account_id, collection)
            .await?
            .assert_matches(if_in_state)
    }
}

impl ViewerChangeId {
    pub fn state(self, shared: State) -> State {
        shared.at_least(self.0)
    }

    pub fn assert_state(self, shared: State, if_in_state: &Option<State>) -> trc::Result<State> {
        self.state(shared).assert_matches(if_in_state)
    }
}

impl MetadataStateManager for Server {
    async fn viewer_change_id(
        &self,
        viewer: Option<MetadataViewer>,
        account_id: u32,
        collection: Collection,
    ) -> trc::Result<ViewerChangeId> {
        match viewer {
            Some(viewer) => self
                .metadata_viewer_state(viewer, account_id, collection)
                .await
                .caused_by(trc::location!())
                .map(|state| ViewerChangeId(state.change_id)),
            None => Ok(ViewerChangeId::default()),
        }
    }
}

impl JmapCacheState for MessageStoreCache {
    fn get_state(&self, is_container: bool) -> State {
        State::from_change_id(if is_container {
            self.mailboxes.change_id
        } else {
            self.emails.change_id
        })
    }
}

impl JmapCacheState for GroupwareResources {
    fn get_state(&self, is_container: bool) -> State {
        State::from_change_id(if is_container {
            self.container_change_id
        } else {
            self.item_change_id
        })
    }
}
