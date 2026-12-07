/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use super::{ObjectResponse, ValidationResult};
use common::{Server, enterprise::alerts::channel::GatewayChannelKind};
use jmap_proto::error::set::SetError;
use registry::{
    schema::{
        prelude::{ObjectType, Property},
        structs::{Alert, MessagingGateway},
    },
    types::id::ObjectId,
};
use trc::AddContext;
use types::id::Id;

pub(crate) async fn validate_alert(server: &Server, alert: &Alert) -> ValidationResult {
    if let Some((kind, gateway_id)) = GatewayChannelKind::of(&alert.channel)
        && let Some(gateway) = server
            .registry()
            .object::<MessagingGateway>(gateway_id)
            .await
            .caused_by(trc::location!())?
        && !kind.supported_by(&gateway)
    {
        return Ok(Err(SetError::invalid_properties()
            .with_property(Property::Channel)
            .with_description(
                "The messaging gateway cannot send this kind of message",
            )));
    }

    Ok(Ok(ObjectResponse::default()))
}

pub(crate) async fn validate_messaging_gateway(
    server: &Server,
    id: Id,
    gateway: &MessagingGateway,
    old: &MessagingGateway,
) -> ValidationResult {
    if !GatewayChannelKind::ALL
        .iter()
        .any(|kind| kind.supported_by(old) && !kind.supported_by(gateway))
    {
        return Ok(Ok(ObjectResponse::default()));
    }

    let registry = server.registry();
    let mut broken = Vec::new();
    for linked in registry
        .linked_objects(ObjectId::new(ObjectType::MessagingGateway, id))
        .await
        .caused_by(trc::location!())?
    {
        if linked.object() == ObjectType::Alert
            && let Some(alert) = registry
                .object::<Alert>(linked.id())
                .await
                .caused_by(trc::location!())?
            && GatewayChannelKind::of(&alert.channel)
                .is_some_and(|(kind, _)| !kind.supported_by(gateway))
        {
            broken.push(linked);
        }
    }

    if broken.is_empty() {
        Ok(Ok(ObjectResponse::default()))
    } else {
        Ok(Err(SetError::invalid_properties()
            .with_description(
                "Alerts using this messaging gateway need the kind of message it would no longer send",
            )
            .with_linked_objects(broken)))
    }
}
