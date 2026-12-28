/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::writer::MdnWriter;
use crate::api::set::SetFailure;
use common::{Server, network::ServerInstance};
use compact_str::format_compact;
use email::{cache::MessageCacheFetch, identity::Identity};
use jmap_proto::{
    method::mdn::{MdnSendRequest, MdnSendResponse},
    object::email::{EmailProperty, EmailValue},
    request::{Call, MaybeInvalid, RequestMethod, reference::MaybeIdReference},
};
use jmap_tools::{JsonPointerItem, Key, Value};
use smtp::reporting::mdn::MdnSender;
use std::{future::Future, sync::Arc};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{collection::Collection, keyword::Keyword};
use utils::map::vec_map::VecMap;

pub trait JmapMdnSend: Sync + Send {
    fn mdn_send<'x>(
        &self,
        request: MdnSendRequest<'x>,
        instance: &Arc<ServerInstance>,
        session_id: u64,
        next_call: &mut Option<Call<RequestMethod<'x>>>,
    ) -> impl Future<Output = trc::Result<MdnSendResponse>> + Send;
}

trait SetsKeyword {
    fn sets_keyword(&self, keyword: &Keyword) -> bool;
}

impl JmapMdnSend for Server {
    async fn mdn_send<'x>(
        &self,
        request: MdnSendRequest<'x>,
        instance: &Arc<ServerInstance>,
        session_id: u64,
        next_call: &mut Option<Call<RequestMethod<'x>>>,
    ) -> trc::Result<MdnSendResponse> {
        if request.send.len() > self.core.jmap.set_max_objects {
            return Err(trc::JmapEvent::RequestTooLarge.into_err());
        }
        let account_id = request.account_id.document_id();

        let Some(MaybeInvalid::Value(identity_id)) = request.identity_id else {
            return Err(trc::JmapEvent::InvalidArguments
                .into_err()
                .details("Missing or invalid identityId."));
        };
        let Some(identity) = self
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                Collection::Identity,
                identity_id.document_id(),
            ))
            .await?
        else {
            return Err(trc::JmapEvent::InvalidArguments
                .into_err()
                .details("Identity not found."));
        };
        let identity = identity
            .unarchive::<Identity>()
            .caused_by(trc::location!())?;
        let from_address = identity.email.as_str();

        let updates = request.on_success_update_email.unwrap_or_default();
        if let Some((create_id, _)) = request.send.iter().find(|(create_id, mdn)| {
            !updates.iter().any(|(id, patch)| {
                let is_match = match id {
                    MaybeIdReference::Reference(reference) => reference == *create_id,
                    MaybeIdReference::Id(id) => {
                        matches!(&mdn.for_email_id, Some(MaybeIdReference::Id(email_id)) if email_id == id)
                    }
                    MaybeIdReference::Invalid(_) => false,
                };
                is_match && patch.sets_keyword(&Keyword::MdnSent)
            })
        }) {
            return Err(trc::JmapEvent::InvalidArguments
                .into_err()
                .details(format_compact!(
                    "onSuccessUpdateEmail must set the $mdnsent keyword for {create_id}."
                )));
        }

        let cache = self
            .get_cached_messages(account_id)
            .await
            .caused_by(trc::location!())?;
        let sender = MdnSender::new(
            self.clone(),
            instance.clone(),
            self.account_info(account_id)
                .await
                .caused_by(trc::location!())?,
            from_address,
            session_id,
        );
        let mut writer = MdnWriter {
            server: self,
            account_id,
            cache,
            is_own_address: sender.owns_address(from_address),
            sender,
            from_name: Some(identity.name.as_str()).filter(|name| !name.is_empty()),
            from_address,
            sent_email_ids: Vec::with_capacity(request.send.len()),
        };
        let mut response = MdnSendResponse {
            account_id: request.account_id,
            sent: VecMap::with_capacity(request.send.len()),
            not_sent: VecMap::new(),
        };
        let mut result = Ok(());
        for (create_id, mdn) in request.send {
            match writer.send(mdn).await {
                Ok(mdn) => response.sent.append(create_id, mdn),
                Err(SetFailure::Rejected(err)) => response.not_sent.append(create_id, err),
                Err(SetFailure::Internal(err)) => {
                    result = Err(err);
                    break;
                }
            }
        }

        let sent_email_ids = writer.sent_email_ids;
        let update = updates
            .into_iter()
            .filter_map(|(id, patch)| {
                let email_id = match id {
                    MaybeIdReference::Reference(reference) => response
                        .sent
                        .keys()
                        .zip(&sent_email_ids)
                        .find_map(|(create_id, id)| (*create_id == reference).then_some(*id)),
                    MaybeIdReference::Id(id) => sent_email_ids.contains(&id).then_some(id),
                    MaybeIdReference::Invalid(_) => None,
                }?;
                Some((MaybeInvalid::Value(email_id), patch))
            })
            .collect();
        if let Some(call) = Call::implicit_email_set(request.account_id, update, Vec::new()) {
            *next_call = Some(call);
        }

        result.map(|()| response)
    }
}

impl SetsKeyword for Value<'_, EmailProperty, EmailValue> {
    fn sets_keyword(&self, keyword: &Keyword) -> bool {
        let Value::Object(patch) = self else {
            return false;
        };
        patch.iter().any(|(key, value)| match (key, value) {
            (Key::Property(EmailProperty::Pointer(pointer)), Value::Bool(true)) => {
                let mut items = pointer.iter();
                matches!(
                    (items.next(), items.next(), items.next()),
                    (
                        Some(JsonPointerItem::Key(Key::Property(EmailProperty::Keywords))),
                        Some(JsonPointerItem::Key(Key::Property(EmailProperty::Keyword(set)))),
                        None
                    ) if set == keyword
                )
            }
            (Key::Property(EmailProperty::Keywords), Value::Object(keywords)) => {
                keywords.iter().any(|(set, value)| {
                    matches!(
                        (set, value),
                        (Key::Property(EmailProperty::Keyword(set)), Value::Bool(true))
                            if set == keyword
                    )
                })
            }
            _ => false,
        })
    }
}
