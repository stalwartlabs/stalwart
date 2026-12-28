/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use crate::registry::{
    mapping::ObjectResponse,
    prepare::{PrepareContext, PrepareObject, PrepareResult},
};
use common::enterprise::alerts::channel::GatewayChannelKind;
use jmap_proto::error::set::SetError;
use registry::{
    schema::{
        prelude::{ObjectType, Property},
        structs::{Alert, MessagingGateway},
    },
    types::id::ObjectId,
};
use trc::AddContext;

impl PrepareObject for Alert {
    async fn prepare(&mut self, _old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        if let Some((kind, gateway_id)) = GatewayChannelKind::of(&self.channel)
            && let Some(gateway) = cx
                .server
                .registry()
                .object::<MessagingGateway>(gateway_id)
                .await
                .caused_by(trc::location!())?
            && !kind.supported_by(&gateway)
        {
            return Err(SetError::invalid_property(
                Property::Channel,
                "The messaging gateway cannot send this kind of message",
            )
            .into());
        }
        Ok(ObjectResponse::default())
    }
}

impl PrepareObject for MessagingGateway {
    async fn prepare(&mut self, old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        let (Some(id), Some(old)) = (cx.target.id(), old) else {
            return Ok(ObjectResponse::default());
        };
        if !GatewayChannelKind::ALL
            .iter()
            .any(|kind| kind.supported_by(old) && !kind.supported_by(self))
        {
            return Ok(ObjectResponse::default());
        }

        let registry = cx.server.registry();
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
                    .is_some_and(|(kind, _)| !kind.supported_by(self))
            {
                broken.push(linked);
            }
        }

        if broken.is_empty() {
            Ok(ObjectResponse::default())
        } else {
            Err(SetError::invalid_properties()
                .with_description(concat!(
                    "Alerts using this messaging gateway need the kind of message ",
                    "it would no longer send"
                ))
                .with_linked_objects(broken)
                .into())
        }
    }
}
