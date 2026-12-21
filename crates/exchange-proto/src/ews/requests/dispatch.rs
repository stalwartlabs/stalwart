/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    attachment::*, availability::*, bulk::*, config::*, conversation::*, delegate::*, find::*,
    folder::*, item::*, mailtips::*, notification::*, oof::*, people::*, reminder::*, resolve::*,
    rules::*, search::*, sync::*,
};
use crate::{
    ews::{
        operation::Operation,
        parser::{Parser, Result},
    },
    xml::Attrs,
};

#[derive(Debug, Clone, PartialEq)]
pub enum EwsRequest<'a> {
    GetFolder(GetFolder<'a>),
    FindFolder(FindFolder<'a>),
    CreateFolder(CreateFolder<'a>),
    UpdateFolder(UpdateFolder<'a>),
    DeleteFolder(DeleteFolder<'a>),
    EmptyFolder(EmptyFolder<'a>),
    MoveFolder(MoveCopyFolder<'a>),
    CopyFolder(MoveCopyFolder<'a>),
    GetItem(GetItem<'a>),
    CreateItem(CreateItem<'a>),
    UpdateItem(UpdateItem<'a>),
    DeleteItem(DeleteItem<'a>),
    MoveItem(MoveCopyItem<'a>),
    CopyItem(MoveCopyItem<'a>),
    SendItem(SendItem<'a>),
    MarkAllItemsAsRead(MarkAllItemsAsRead<'a>),
    MarkAsJunk(MarkAsJunk<'a>),
    ArchiveItem(ArchiveItem<'a>),
    FindItem(FindItem<'a>),
    SyncFolderHierarchy(SyncFolderHierarchy<'a>),
    SyncFolderItems(SyncFolderItems<'a>),
    GetAttachment(GetAttachment<'a>),
    CreateAttachment(CreateAttachment<'a>),
    DeleteAttachment(DeleteAttachment<'a>),
    ResolveNames(ResolveNames<'a>),
    ExpandDl(ExpandDl<'a>),
    ConvertId(ConvertId<'a>),
    Subscribe(Subscribe<'a>),
    Unsubscribe(Unsubscribe<'a>),
    GetEvents(GetEvents<'a>),
    GetStreamingEvents(GetStreamingEvents<'a>),
    GetUserAvailability(GetUserAvailability<'a>),
    GetRooms(GetRooms<'a>),
    GetRoomLists,
    GetServerTimeZones(GetServerTimeZones<'a>),
    GetUserOofSettings(GetUserOofSettings<'a>),
    SetUserOofSettings(SetUserOofSettings<'a>),
    GetDelegate(GetDelegate<'a>),
    AddDelegate(AddDelegate<'a>),
    RemoveDelegate(RemoveDelegate<'a>),
    UpdateDelegate(UpdateDelegate<'a>),
    GetUserConfiguration(GetUserConfiguration<'a>),
    CreateUserConfiguration(UserConfigurationWrite<'a>),
    UpdateUserConfiguration(UserConfigurationWrite<'a>),
    DeleteUserConfiguration(DeleteUserConfiguration<'a>),
    GetInboxRules(GetInboxRules<'a>),
    UpdateInboxRules(UpdateInboxRules<'a>),
    GetMailTips(GetMailTips<'a>),
    GetServiceConfiguration(GetServiceConfiguration<'a>),
    GetPasswordExpirationDate(GetPasswordExpirationDate<'a>),
    FindPeople(FindPeople<'a>),
    GetPersona(GetPersona<'a>),
    GetUserPhoto(GetUserPhoto<'a>),
    FindConversation(FindConversation<'a>),
    GetConversationItems(GetConversationItems<'a>),
    ExportItems(ExportItems<'a>),
    UploadItems(UploadItems<'a>),
    GetAppManifests(GetAppManifests<'a>),
    GetAppMarketplaceUrl,
    AddEntityFeedback,
    StartSearchSession(StartSearchSession<'a>),
    GetSearchSuggestions(GetSearchSuggestions<'a>),
    ExecuteSearch(ExecuteSearch<'a>),
    EndSearchSession(EndSearchSession<'a>),
    GetReminders(GetReminders),
    PerformReminderAction(PerformReminderAction<'a>),
    Unsupported(Operation),
}

impl<'a> EwsRequest<'a> {
    pub fn parse(p: &mut Parser<'a>, op: Operation, attrs: &Attrs<'a>) -> Result<Self> {
        Ok(match op {
            Operation::GetFolder => EwsRequest::GetFolder(GetFolder::parse(p, attrs)?),
            Operation::FindFolder => EwsRequest::FindFolder(FindFolder::parse(p, attrs)?),
            Operation::CreateFolder => EwsRequest::CreateFolder(CreateFolder::parse(p, attrs)?),
            Operation::UpdateFolder => EwsRequest::UpdateFolder(UpdateFolder::parse(p, attrs)?),
            Operation::DeleteFolder => EwsRequest::DeleteFolder(DeleteFolder::parse(p, attrs)?),
            Operation::EmptyFolder => EwsRequest::EmptyFolder(EmptyFolder::parse(p, attrs)?),
            Operation::MoveFolder => EwsRequest::MoveFolder(MoveCopyFolder::parse(p, attrs)?),
            Operation::CopyFolder => EwsRequest::CopyFolder(MoveCopyFolder::parse(p, attrs)?),
            Operation::GetItem => EwsRequest::GetItem(GetItem::parse(p, attrs)?),
            Operation::CreateItem => EwsRequest::CreateItem(CreateItem::parse(p, attrs)?),
            Operation::UpdateItem => EwsRequest::UpdateItem(UpdateItem::parse(p, attrs)?),
            Operation::DeleteItem => EwsRequest::DeleteItem(DeleteItem::parse(p, attrs)?),
            Operation::MoveItem => EwsRequest::MoveItem(MoveCopyItem::parse(p, attrs)?),
            Operation::CopyItem => EwsRequest::CopyItem(MoveCopyItem::parse(p, attrs)?),
            Operation::SendItem => EwsRequest::SendItem(SendItem::parse(p, attrs)?),
            Operation::MarkAllItemsAsRead => {
                EwsRequest::MarkAllItemsAsRead(MarkAllItemsAsRead::parse(p, attrs)?)
            }
            Operation::MarkAsJunk => EwsRequest::MarkAsJunk(MarkAsJunk::parse(p, attrs)?),
            Operation::ArchiveItem => EwsRequest::ArchiveItem(ArchiveItem::parse(p, attrs)?),
            Operation::FindItem => EwsRequest::FindItem(FindItem::parse(p, attrs)?),
            Operation::SyncFolderHierarchy => {
                EwsRequest::SyncFolderHierarchy(SyncFolderHierarchy::parse(p, attrs)?)
            }
            Operation::SyncFolderItems => {
                EwsRequest::SyncFolderItems(SyncFolderItems::parse(p, attrs)?)
            }
            Operation::GetAttachment => EwsRequest::GetAttachment(GetAttachment::parse(p, attrs)?),
            Operation::CreateAttachment => {
                EwsRequest::CreateAttachment(CreateAttachment::parse(p, attrs)?)
            }
            Operation::DeleteAttachment => {
                EwsRequest::DeleteAttachment(DeleteAttachment::parse(p, attrs)?)
            }
            Operation::ResolveNames => EwsRequest::ResolveNames(ResolveNames::parse(p, attrs)?),
            Operation::ExpandDL => EwsRequest::ExpandDl(ExpandDl::parse(p, attrs)?),
            Operation::ConvertId => EwsRequest::ConvertId(ConvertId::parse(p, attrs)?),
            Operation::Subscribe => EwsRequest::Subscribe(Subscribe::parse(p, attrs)?),
            Operation::Unsubscribe => EwsRequest::Unsubscribe(Unsubscribe::parse(p, attrs)?),
            Operation::GetEvents => EwsRequest::GetEvents(GetEvents::parse(p, attrs)?),
            Operation::GetStreamingEvents => {
                EwsRequest::GetStreamingEvents(GetStreamingEvents::parse(p, attrs)?)
            }
            Operation::GetUserAvailability => {
                EwsRequest::GetUserAvailability(GetUserAvailability::parse(p, attrs)?)
            }
            Operation::GetRooms => EwsRequest::GetRooms(GetRooms::parse(p, attrs)?),
            Operation::GetRoomLists => {
                p.skip_rest()?;
                EwsRequest::GetRoomLists
            }
            Operation::GetServerTimeZones => {
                EwsRequest::GetServerTimeZones(GetServerTimeZones::parse(p, attrs)?)
            }
            Operation::GetUserOofSettings => {
                EwsRequest::GetUserOofSettings(GetUserOofSettings::parse(p, attrs)?)
            }
            Operation::SetUserOofSettings => {
                EwsRequest::SetUserOofSettings(SetUserOofSettings::parse(p, attrs)?)
            }
            Operation::GetDelegate => EwsRequest::GetDelegate(GetDelegate::parse(p, attrs)?),
            Operation::AddDelegate => EwsRequest::AddDelegate(AddDelegate::parse(p, attrs)?),
            Operation::RemoveDelegate => {
                EwsRequest::RemoveDelegate(RemoveDelegate::parse(p, attrs)?)
            }
            Operation::UpdateDelegate => {
                EwsRequest::UpdateDelegate(UpdateDelegate::parse(p, attrs)?)
            }
            Operation::GetUserConfiguration => {
                EwsRequest::GetUserConfiguration(GetUserConfiguration::parse(p, attrs)?)
            }
            Operation::CreateUserConfiguration => {
                EwsRequest::CreateUserConfiguration(UserConfigurationWrite::parse(p, attrs)?)
            }
            Operation::UpdateUserConfiguration => {
                EwsRequest::UpdateUserConfiguration(UserConfigurationWrite::parse(p, attrs)?)
            }
            Operation::DeleteUserConfiguration => {
                EwsRequest::DeleteUserConfiguration(DeleteUserConfiguration::parse(p, attrs)?)
            }
            Operation::GetInboxRules => EwsRequest::GetInboxRules(GetInboxRules::parse(p, attrs)?),
            Operation::UpdateInboxRules => {
                EwsRequest::UpdateInboxRules(UpdateInboxRules::parse(p, attrs)?)
            }
            Operation::GetMailTips => EwsRequest::GetMailTips(GetMailTips::parse(p, attrs)?),
            Operation::GetServiceConfiguration => {
                EwsRequest::GetServiceConfiguration(GetServiceConfiguration::parse(p, attrs)?)
            }
            Operation::GetPasswordExpirationDate => {
                EwsRequest::GetPasswordExpirationDate(GetPasswordExpirationDate::parse(p, attrs)?)
            }
            Operation::FindPeople => EwsRequest::FindPeople(FindPeople::parse(p, attrs)?),
            Operation::GetPersona => EwsRequest::GetPersona(GetPersona::parse(p, attrs)?),
            Operation::GetUserPhoto => EwsRequest::GetUserPhoto(GetUserPhoto::parse(p, attrs)?),
            Operation::FindConversation => {
                EwsRequest::FindConversation(FindConversation::parse(p, attrs)?)
            }
            Operation::GetConversationItems => {
                EwsRequest::GetConversationItems(GetConversationItems::parse(p, attrs)?)
            }
            Operation::ExportItems => EwsRequest::ExportItems(ExportItems::parse(p, attrs)?),
            Operation::UploadItems => EwsRequest::UploadItems(UploadItems::parse(p, attrs)?),
            Operation::GetAppManifests => {
                EwsRequest::GetAppManifests(GetAppManifests::parse(p, attrs)?)
            }
            Operation::GetAppMarketplaceUrl => {
                p.skip_rest()?;
                EwsRequest::GetAppMarketplaceUrl
            }
            Operation::AddEntityFeedback => {
                p.skip_rest()?;
                EwsRequest::AddEntityFeedback
            }
            Operation::StartSearchSession => {
                EwsRequest::StartSearchSession(StartSearchSession::parse(p, attrs)?)
            }
            Operation::GetSearchSuggestions => {
                EwsRequest::GetSearchSuggestions(GetSearchSuggestions::parse(p, attrs)?)
            }
            Operation::ExecuteSearch => EwsRequest::ExecuteSearch(ExecuteSearch::parse(p, attrs)?),
            Operation::EndSearchSession => {
                EwsRequest::EndSearchSession(EndSearchSession::parse(p, attrs)?)
            }
            Operation::GetReminders => EwsRequest::GetReminders(GetReminders::parse(p, attrs)?),
            Operation::PerformReminderAction => {
                EwsRequest::PerformReminderAction(PerformReminderAction::parse(p, attrs)?)
            }
            other => {
                p.skip_rest()?;
                EwsRequest::Unsupported(other)
            }
        })
    }

    pub fn operation(&self) -> Operation {
        match self {
            EwsRequest::GetFolder(_) => Operation::GetFolder,
            EwsRequest::FindFolder(_) => Operation::FindFolder,
            EwsRequest::CreateFolder(_) => Operation::CreateFolder,
            EwsRequest::UpdateFolder(_) => Operation::UpdateFolder,
            EwsRequest::DeleteFolder(_) => Operation::DeleteFolder,
            EwsRequest::EmptyFolder(_) => Operation::EmptyFolder,
            EwsRequest::MoveFolder(_) => Operation::MoveFolder,
            EwsRequest::CopyFolder(_) => Operation::CopyFolder,
            EwsRequest::GetItem(_) => Operation::GetItem,
            EwsRequest::CreateItem(_) => Operation::CreateItem,
            EwsRequest::UpdateItem(_) => Operation::UpdateItem,
            EwsRequest::DeleteItem(_) => Operation::DeleteItem,
            EwsRequest::MoveItem(_) => Operation::MoveItem,
            EwsRequest::CopyItem(_) => Operation::CopyItem,
            EwsRequest::SendItem(_) => Operation::SendItem,
            EwsRequest::MarkAllItemsAsRead(_) => Operation::MarkAllItemsAsRead,
            EwsRequest::MarkAsJunk(_) => Operation::MarkAsJunk,
            EwsRequest::ArchiveItem(_) => Operation::ArchiveItem,
            EwsRequest::FindItem(_) => Operation::FindItem,
            EwsRequest::SyncFolderHierarchy(_) => Operation::SyncFolderHierarchy,
            EwsRequest::SyncFolderItems(_) => Operation::SyncFolderItems,
            EwsRequest::GetAttachment(_) => Operation::GetAttachment,
            EwsRequest::CreateAttachment(_) => Operation::CreateAttachment,
            EwsRequest::DeleteAttachment(_) => Operation::DeleteAttachment,
            EwsRequest::ResolveNames(_) => Operation::ResolveNames,
            EwsRequest::ExpandDl(_) => Operation::ExpandDL,
            EwsRequest::ConvertId(_) => Operation::ConvertId,
            EwsRequest::Subscribe(_) => Operation::Subscribe,
            EwsRequest::Unsubscribe(_) => Operation::Unsubscribe,
            EwsRequest::GetEvents(_) => Operation::GetEvents,
            EwsRequest::GetStreamingEvents(_) => Operation::GetStreamingEvents,
            EwsRequest::GetUserAvailability(_) => Operation::GetUserAvailability,
            EwsRequest::GetRooms(_) => Operation::GetRooms,
            EwsRequest::GetRoomLists => Operation::GetRoomLists,
            EwsRequest::GetServerTimeZones(_) => Operation::GetServerTimeZones,
            EwsRequest::GetUserOofSettings(_) => Operation::GetUserOofSettings,
            EwsRequest::SetUserOofSettings(_) => Operation::SetUserOofSettings,
            EwsRequest::GetDelegate(_) => Operation::GetDelegate,
            EwsRequest::AddDelegate(_) => Operation::AddDelegate,
            EwsRequest::RemoveDelegate(_) => Operation::RemoveDelegate,
            EwsRequest::UpdateDelegate(_) => Operation::UpdateDelegate,
            EwsRequest::GetUserConfiguration(_) => Operation::GetUserConfiguration,
            EwsRequest::CreateUserConfiguration(_) => Operation::CreateUserConfiguration,
            EwsRequest::UpdateUserConfiguration(_) => Operation::UpdateUserConfiguration,
            EwsRequest::DeleteUserConfiguration(_) => Operation::DeleteUserConfiguration,
            EwsRequest::GetInboxRules(_) => Operation::GetInboxRules,
            EwsRequest::UpdateInboxRules(_) => Operation::UpdateInboxRules,
            EwsRequest::GetMailTips(_) => Operation::GetMailTips,
            EwsRequest::GetServiceConfiguration(_) => Operation::GetServiceConfiguration,
            EwsRequest::GetPasswordExpirationDate(_) => Operation::GetPasswordExpirationDate,
            EwsRequest::FindPeople(_) => Operation::FindPeople,
            EwsRequest::GetPersona(_) => Operation::GetPersona,
            EwsRequest::GetUserPhoto(_) => Operation::GetUserPhoto,
            EwsRequest::FindConversation(_) => Operation::FindConversation,
            EwsRequest::GetConversationItems(_) => Operation::GetConversationItems,
            EwsRequest::ExportItems(_) => Operation::ExportItems,
            EwsRequest::UploadItems(_) => Operation::UploadItems,
            EwsRequest::GetAppManifests(_) => Operation::GetAppManifests,
            EwsRequest::GetAppMarketplaceUrl => Operation::GetAppMarketplaceUrl,
            EwsRequest::AddEntityFeedback => Operation::AddEntityFeedback,
            EwsRequest::StartSearchSession(_) => Operation::StartSearchSession,
            EwsRequest::GetSearchSuggestions(_) => Operation::GetSearchSuggestions,
            EwsRequest::ExecuteSearch(_) => Operation::ExecuteSearch,
            EwsRequest::EndSearchSession(_) => Operation::EndSearchSession,
            EwsRequest::GetReminders(_) => Operation::GetReminders,
            EwsRequest::PerformReminderAction(_) => Operation::PerformReminderAction,
            EwsRequest::Unsupported(op) => *op,
        }
    }
}
