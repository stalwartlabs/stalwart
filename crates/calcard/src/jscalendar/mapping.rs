/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    icalendar::{
        ICalendarAction, ICalendarClassification, ICalendarDisplayType, ICalendarFeatureType,
        ICalendarParticipationRole, ICalendarParticipationStatus, ICalendarRelated,
        ICalendarRelationshipType, ICalendarStatus, ICalendarTransparency, ICalendarUserTypes,
    },
    jscalendar::{
        JSCalendarAlertAction, JSCalendarEventStatus, JSCalendarFreeBusyStatus,
        JSCalendarLinkDisplay, JSCalendarParticipantKind, JSCalendarParticipantRole,
        JSCalendarParticipationStatus, JSCalendarPrivacy, JSCalendarProgress, JSCalendarRelation,
        JSCalendarRelativeTo, JSCalendarVirtualLocationFeature,
    },
};

impl From<JSCalendarAlertAction> for ICalendarAction {
    fn from(action: JSCalendarAlertAction) -> Self {
        match action {
            JSCalendarAlertAction::Display => ICalendarAction::Display,
            JSCalendarAlertAction::Email => ICalendarAction::Email,
        }
    }
}

impl From<JSCalendarRelativeTo> for ICalendarRelated {
    fn from(relative_to: JSCalendarRelativeTo) -> Self {
        match relative_to {
            JSCalendarRelativeTo::Start => ICalendarRelated::Start,
            JSCalendarRelativeTo::End => ICalendarRelated::End,
        }
    }
}

impl From<JSCalendarParticipantKind> for ICalendarUserTypes {
    fn from(kind: JSCalendarParticipantKind) -> Self {
        match kind {
            JSCalendarParticipantKind::Individual => ICalendarUserTypes::Individual,
            JSCalendarParticipantKind::Group => ICalendarUserTypes::Group,
            JSCalendarParticipantKind::Resource => ICalendarUserTypes::Resource,
            JSCalendarParticipantKind::Location => ICalendarUserTypes::Room,
        }
    }
}

impl From<JSCalendarParticipantRole> for ICalendarParticipationRole {
    fn from(role: JSCalendarParticipantRole) -> Self {
        match role {
            JSCalendarParticipantRole::Chair => ICalendarParticipationRole::Chair,
            JSCalendarParticipantRole::Required => ICalendarParticipationRole::ReqParticipant,
            JSCalendarParticipantRole::Optional => ICalendarParticipationRole::OptParticipant,
            JSCalendarParticipantRole::Informational => ICalendarParticipationRole::NonParticipant,
        }
    }
}

impl From<JSCalendarParticipationStatus> for ICalendarParticipationStatus {
    fn from(status: JSCalendarParticipationStatus) -> Self {
        match status {
            JSCalendarParticipationStatus::NeedsAction => ICalendarParticipationStatus::NeedsAction,
            JSCalendarParticipationStatus::Accepted => ICalendarParticipationStatus::Accepted,
            JSCalendarParticipationStatus::Declined => ICalendarParticipationStatus::Declined,
            JSCalendarParticipationStatus::Tentative => ICalendarParticipationStatus::Tentative,
            JSCalendarParticipationStatus::Delegated => ICalendarParticipationStatus::Delegated,
        }
    }
}

impl From<JSCalendarLinkDisplay> for ICalendarDisplayType {
    fn from(display: JSCalendarLinkDisplay) -> Self {
        match display {
            JSCalendarLinkDisplay::Badge => ICalendarDisplayType::Badge,
            JSCalendarLinkDisplay::Graphic => ICalendarDisplayType::Graphic,
            JSCalendarLinkDisplay::Fullsize => ICalendarDisplayType::Fullsize,
            JSCalendarLinkDisplay::Thumbnail => ICalendarDisplayType::Thumbnail,
        }
    }
}

impl From<JSCalendarRelation> for ICalendarRelationshipType {
    fn from(relation: JSCalendarRelation) -> Self {
        match relation {
            JSCalendarRelation::First => ICalendarRelationshipType::First,
            JSCalendarRelation::Next => ICalendarRelationshipType::Next,
            JSCalendarRelation::Child => ICalendarRelationshipType::Child,
            JSCalendarRelation::Parent => ICalendarRelationshipType::Parent,
            JSCalendarRelation::Snooze => ICalendarRelationshipType::Snooze,
        }
    }
}

impl From<JSCalendarVirtualLocationFeature> for ICalendarFeatureType {
    fn from(feature: JSCalendarVirtualLocationFeature) -> Self {
        match feature {
            JSCalendarVirtualLocationFeature::Audio => ICalendarFeatureType::Audio,
            JSCalendarVirtualLocationFeature::Chat => ICalendarFeatureType::Chat,
            JSCalendarVirtualLocationFeature::Feed => ICalendarFeatureType::Feed,
            JSCalendarVirtualLocationFeature::Moderator => ICalendarFeatureType::Moderator,
            JSCalendarVirtualLocationFeature::Phone => ICalendarFeatureType::Phone,
            JSCalendarVirtualLocationFeature::Screen => ICalendarFeatureType::Screen,
            JSCalendarVirtualLocationFeature::Video => ICalendarFeatureType::Video,
        }
    }
}

impl From<JSCalendarProgress> for ICalendarStatus {
    fn from(progress: JSCalendarProgress) -> Self {
        match progress {
            JSCalendarProgress::NeedsAction => ICalendarStatus::NeedsAction,
            JSCalendarProgress::InProcess => ICalendarStatus::InProcess,
            JSCalendarProgress::Completed => ICalendarStatus::Completed,
            JSCalendarProgress::Failed => ICalendarStatus::Failed,
            JSCalendarProgress::Cancelled => ICalendarStatus::Cancelled,
        }
    }
}

impl From<JSCalendarEventStatus> for ICalendarStatus {
    fn from(status: JSCalendarEventStatus) -> Self {
        match status {
            JSCalendarEventStatus::Confirmed => ICalendarStatus::Confirmed,
            JSCalendarEventStatus::Cancelled => ICalendarStatus::Cancelled,
            JSCalendarEventStatus::Tentative => ICalendarStatus::Tentative,
        }
    }
}

impl From<JSCalendarFreeBusyStatus> for ICalendarTransparency {
    fn from(status: JSCalendarFreeBusyStatus) -> Self {
        match status {
            JSCalendarFreeBusyStatus::Free => ICalendarTransparency::Transparent,
            JSCalendarFreeBusyStatus::Busy => ICalendarTransparency::Opaque,
        }
    }
}

impl From<JSCalendarPrivacy> for ICalendarClassification {
    fn from(privacy: JSCalendarPrivacy) -> Self {
        match privacy {
            JSCalendarPrivacy::Public => ICalendarClassification::Public,
            JSCalendarPrivacy::Private => ICalendarClassification::Private,
            JSCalendarPrivacy::Secret => ICalendarClassification::Confidential,
        }
    }
}

impl TryFrom<ICalendarAction> for JSCalendarAlertAction {
    type Error = ICalendarAction;

    fn try_from(action: ICalendarAction) -> Result<Self, Self::Error> {
        match action {
            ICalendarAction::Display => Ok(JSCalendarAlertAction::Display),
            ICalendarAction::Email => Ok(JSCalendarAlertAction::Email),
            other => Err(other),
        }
    }
}

impl From<ICalendarRelated> for JSCalendarRelativeTo {
    fn from(related: ICalendarRelated) -> Self {
        match related {
            ICalendarRelated::Start => JSCalendarRelativeTo::Start,
            ICalendarRelated::End => JSCalendarRelativeTo::End,
        }
    }
}

impl TryFrom<ICalendarUserTypes> for JSCalendarParticipantKind {
    type Error = ICalendarUserTypes;

    fn try_from(user_type: ICalendarUserTypes) -> Result<Self, Self::Error> {
        match user_type {
            ICalendarUserTypes::Individual => Ok(JSCalendarParticipantKind::Individual),
            ICalendarUserTypes::Group => Ok(JSCalendarParticipantKind::Group),
            ICalendarUserTypes::Resource => Ok(JSCalendarParticipantKind::Resource),
            ICalendarUserTypes::Room => Ok(JSCalendarParticipantKind::Location),
            ICalendarUserTypes::Unknown => Err(user_type),
        }
    }
}

impl TryFrom<ICalendarParticipationRole> for JSCalendarParticipantRole {
    type Error = ICalendarParticipationRole;

    fn try_from(role: ICalendarParticipationRole) -> Result<Self, Self::Error> {
        match role {
            ICalendarParticipationRole::Chair => Ok(JSCalendarParticipantRole::Chair),
            ICalendarParticipationRole::ReqParticipant => Ok(JSCalendarParticipantRole::Required),
            ICalendarParticipationRole::OptParticipant => Ok(JSCalendarParticipantRole::Optional),
            ICalendarParticipationRole::NonParticipant => {
                Ok(JSCalendarParticipantRole::Informational)
            }
            ICalendarParticipationRole::Owner => Err(role),
        }
    }
}

impl From<ICalendarParticipationStatus> for JSCalendarParticipationStatus {
    fn from(status: ICalendarParticipationStatus) -> Self {
        match status {
            ICalendarParticipationStatus::NeedsAction => JSCalendarParticipationStatus::NeedsAction,
            ICalendarParticipationStatus::Declined => JSCalendarParticipationStatus::Declined,
            ICalendarParticipationStatus::Tentative => JSCalendarParticipationStatus::Tentative,
            ICalendarParticipationStatus::Delegated => JSCalendarParticipationStatus::Delegated,
            ICalendarParticipationStatus::Accepted
            | ICalendarParticipationStatus::Completed
            | ICalendarParticipationStatus::InProcess
            | ICalendarParticipationStatus::Failed => JSCalendarParticipationStatus::Accepted,
        }
    }
}

impl From<ICalendarDisplayType> for JSCalendarLinkDisplay {
    fn from(display: ICalendarDisplayType) -> Self {
        match display {
            ICalendarDisplayType::Badge => JSCalendarLinkDisplay::Badge,
            ICalendarDisplayType::Graphic => JSCalendarLinkDisplay::Graphic,
            ICalendarDisplayType::Fullsize => JSCalendarLinkDisplay::Fullsize,
            ICalendarDisplayType::Thumbnail => JSCalendarLinkDisplay::Thumbnail,
        }
    }
}

impl TryFrom<ICalendarRelationshipType> for JSCalendarRelation {
    type Error = ICalendarRelationshipType;

    fn try_from(relation: ICalendarRelationshipType) -> Result<Self, Self::Error> {
        match relation {
            ICalendarRelationshipType::First => Ok(JSCalendarRelation::First),
            ICalendarRelationshipType::Next => Ok(JSCalendarRelation::Next),
            ICalendarRelationshipType::Child => Ok(JSCalendarRelation::Child),
            ICalendarRelationshipType::Parent => Ok(JSCalendarRelation::Parent),
            ICalendarRelationshipType::Snooze => Ok(JSCalendarRelation::Snooze),
            other => Err(other),
        }
    }
}

impl From<ICalendarFeatureType> for JSCalendarVirtualLocationFeature {
    fn from(feature: ICalendarFeatureType) -> Self {
        match feature {
            ICalendarFeatureType::Audio => JSCalendarVirtualLocationFeature::Audio,
            ICalendarFeatureType::Chat => JSCalendarVirtualLocationFeature::Chat,
            ICalendarFeatureType::Feed => JSCalendarVirtualLocationFeature::Feed,
            ICalendarFeatureType::Moderator => JSCalendarVirtualLocationFeature::Moderator,
            ICalendarFeatureType::Phone => JSCalendarVirtualLocationFeature::Phone,
            ICalendarFeatureType::Screen => JSCalendarVirtualLocationFeature::Screen,
            ICalendarFeatureType::Video => JSCalendarVirtualLocationFeature::Video,
        }
    }
}

impl TryFrom<ICalendarStatus> for JSCalendarProgress {
    type Error = ICalendarStatus;

    fn try_from(status: ICalendarStatus) -> Result<Self, Self::Error> {
        match status {
            ICalendarStatus::NeedsAction => Ok(JSCalendarProgress::NeedsAction),
            ICalendarStatus::InProcess => Ok(JSCalendarProgress::InProcess),
            ICalendarStatus::Completed => Ok(JSCalendarProgress::Completed),
            ICalendarStatus::Failed => Ok(JSCalendarProgress::Failed),
            ICalendarStatus::Cancelled => Ok(JSCalendarProgress::Cancelled),
            other => Err(other),
        }
    }
}

impl TryFrom<ICalendarStatus> for JSCalendarEventStatus {
    type Error = ICalendarStatus;

    fn try_from(status: ICalendarStatus) -> Result<Self, Self::Error> {
        match status {
            ICalendarStatus::Confirmed => Ok(JSCalendarEventStatus::Confirmed),
            ICalendarStatus::Cancelled => Ok(JSCalendarEventStatus::Cancelled),
            ICalendarStatus::Tentative => Ok(JSCalendarEventStatus::Tentative),
            other => Err(other),
        }
    }
}

impl From<ICalendarTransparency> for JSCalendarFreeBusyStatus {
    fn from(transparency: ICalendarTransparency) -> Self {
        match transparency {
            ICalendarTransparency::Transparent => JSCalendarFreeBusyStatus::Free,
            ICalendarTransparency::Opaque => JSCalendarFreeBusyStatus::Busy,
        }
    }
}

impl From<ICalendarClassification> for JSCalendarPrivacy {
    fn from(classification: ICalendarClassification) -> Self {
        match classification {
            ICalendarClassification::Public => JSCalendarPrivacy::Public,
            ICalendarClassification::Private => JSCalendarPrivacy::Private,
            ICalendarClassification::Confidential => JSCalendarPrivacy::Secret,
        }
    }
}

impl JSCalendarProgress {
    pub(super) fn to_partstat(self) -> Option<ICalendarParticipationStatus> {
        match self {
            JSCalendarProgress::NeedsAction => Some(ICalendarParticipationStatus::NeedsAction),
            JSCalendarProgress::InProcess => Some(ICalendarParticipationStatus::InProcess),
            JSCalendarProgress::Completed => Some(ICalendarParticipationStatus::Completed),
            JSCalendarProgress::Failed => Some(ICalendarParticipationStatus::Failed),
            JSCalendarProgress::Cancelled => None,
        }
    }

    pub(super) fn from_partstat(status: &ICalendarParticipationStatus) -> Option<Self> {
        match status {
            ICalendarParticipationStatus::Completed => Some(JSCalendarProgress::Completed),
            ICalendarParticipationStatus::InProcess => Some(JSCalendarProgress::InProcess),
            ICalendarParticipationStatus::Failed => Some(JSCalendarProgress::Failed),
            ICalendarParticipationStatus::NeedsAction
            | ICalendarParticipationStatus::Accepted
            | ICalendarParticipationStatus::Declined
            | ICalendarParticipationStatus::Tentative
            | ICalendarParticipationStatus::Delegated => None,
        }
    }
}
