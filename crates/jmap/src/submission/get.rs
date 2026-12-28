/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::changes::state::StateManager;
use common::Server;
use email::submission::{
    ArchivedAddress, ArchivedEnvelope, ArchivedUndoStatus, Delivered, DeliveryResults,
    DeliveryStatus, EmailSubmission,
};
use jmap_proto::{
    method::get::{GetRequest, GetResponse},
    object::email_submission::{self, Displayed, EmailSubmissionProperty, EmailSubmissionValue},
    types::date::UTCDate,
};
use jmap_tools::{Key, Map, Value};
use smtp::queue::{Message, spool::SmtpSpool};
use std::{future::Future, mem};
use store::{
    IterateParams, U32_LEN, ValueKey,
    rkyv::option::ArchivedOption,
    write::{Archive, ArchiveBytes, IndexPropertyClass, ValueClass, key::DeserializeBigEndian},
};
use trc::AddContext;
use types::{
    collection::{Collection, SyncCollection},
    field::EmailSubmissionField,
    id::Id,
};
use utils::map::vec_map::VecMap;

pub trait EmailSubmissionGet: Sync + Send {
    fn email_submission_get(
        &self,
        request: GetRequest<email_submission::EmailSubmission>,
    ) -> impl Future<Output = trc::Result<GetResponse<email_submission::EmailSubmission>>> + Send;

    fn email_submission_delivery_results(
        &self,
        account_id: u32,
        queue_id: u64,
        delivery_status: &mut VecMap<String, DeliveryStatus>,
    ) -> impl Future<Output = trc::Result<bool>> + Send;
}

impl EmailSubmissionGet for Server {
    async fn email_submission_get(
        &self,
        mut request: GetRequest<email_submission::EmailSubmission>,
    ) -> trc::Result<GetResponse<email_submission::EmailSubmission>> {
        let (ids, not_found_ids) = request.unwrap_ids(self.core.jmap.get_max_objects)?;
        let properties = request.unwrap_properties(&[
            EmailSubmissionProperty::Id,
            EmailSubmissionProperty::EmailId,
            EmailSubmissionProperty::IdentityId,
            EmailSubmissionProperty::ThreadId,
            EmailSubmissionProperty::Envelope,
            EmailSubmissionProperty::SendAt,
            EmailSubmissionProperty::UndoStatus,
            EmailSubmissionProperty::DeliveryStatus,
            EmailSubmissionProperty::DsnBlobIds,
            EmailSubmissionProperty::MdnBlobIds,
        ]);
        let account_id = request.account_id.document_id();
        let state = self
            .get_state(account_id, SyncCollection::EmailSubmission)
            .await?;
        let ids = if let Some(ids) = ids {
            ids
        } else {
            let mut ids = Vec::with_capacity(16);

            self.store()
                .iterate(
                    IterateParams::new(
                        ValueKey {
                            account_id,
                            collection: Collection::EmailSubmission.into(),
                            document_id: 0,
                            class: ValueClass::IndexProperty(IndexPropertyClass::Integer {
                                property: EmailSubmissionField::Metadata.into(),
                                value: 0,
                            }),
                        },
                        ValueKey {
                            account_id,
                            collection: Collection::EmailSubmission.into(),
                            document_id: 0,
                            class: ValueClass::IndexProperty(IndexPropertyClass::Integer {
                                property: EmailSubmissionField::Metadata.into(),
                                value: u64::MAX,
                            }),
                        },
                    )
                    .ascending()
                    .no_values()
                    .limit(self.core.jmap.get_max_objects.saturating_add(1)),
                    |key, _| {
                        ids.push(Id::from(key.deserialize_be_u32(key.len() - U32_LEN)?));

                        Ok(ids.len() <= self.core.jmap.get_max_objects)
                    },
                )
                .await
                .caused_by(trc::location!())?;
            if ids.len() > self.core.jmap.get_max_objects {
                return Err(trc::JmapEvent::RequestTooLarge.into_err());
            }

            ids
        };
        let mut response = GetResponse {
            account_id: request.account_id.into(),
            state: state.into(),
            list: Vec::with_capacity(ids.len()),
            not_found: not_found_ids,
        };

        for id in ids {
            // Obtain the email_submission object
            let document_id = id.document_id();
            let submission_ = if let Some(submission) = self
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                    account_id,
                    Collection::EmailSubmission,
                    document_id,
                ))
                .await?
            {
                submission
            } else {
                response.push_not_found(id);
                continue;
            };
            let submission = submission_
                .unarchive::<EmailSubmission>()
                .caused_by(trc::location!())?;

            // Obtain queueId
            let mut delivery_status = submission
                .delivery_status
                .iter()
                .map(|(k, v)| (k.to_string(), DeliveryStatus::from(v)))
                .collect::<VecMap<_, _>>();
            let mut queued_status = None;
            if let Some(queue_id) = submission
                .queue_id
                .as_ref()
                .filter(|_| !matches!(submission.undo_status, ArchivedUndoStatus::Canceled))
                .map(u64::from)
            {
                if self
                    .email_submission_delivery_results(account_id, queue_id, &mut delivery_status)
                    .await?
                {
                    queued_status = email_submission::UndoStatus::Final.into();
                } else if let Some(queued_message_) = self
                    .read_message_archive(queue_id)
                    .await
                    .caused_by(trc::location!())?
                {
                    let queued_message = queued_message_
                        .unarchive::<Message>()
                        .caused_by(trc::location!())?;
                    for rcpt in queued_message.recipients.iter() {
                        *delivery_status.get_mut_or_insert(rcpt.address().to_string()) =
                            rcpt.delivery_status();
                    }
                    queued_status = email_submission::UndoStatus::Pending.into();
                } else {
                    self.email_submission_delivery_results(
                        account_id,
                        queue_id,
                        &mut delivery_status,
                    )
                    .await?;
                    queued_status = email_submission::UndoStatus::Final.into();
                }
            }
            let undo_status = match submission.undo_status {
                ArchivedUndoStatus::Canceled => email_submission::UndoStatus::Canceled,
                ArchivedUndoStatus::Pending => {
                    queued_status.unwrap_or(email_submission::UndoStatus::Pending)
                }
                ArchivedUndoStatus::Final => {
                    queued_status.unwrap_or(email_submission::UndoStatus::Final)
                }
            };

            let mut result = Map::with_capacity(properties.len());
            for property in &properties {
                let value = match property {
                    EmailSubmissionProperty::Id => Value::Element(id.into()),
                    EmailSubmissionProperty::DeliveryStatus => {
                        let mut status = Map::with_capacity(delivery_status.len());

                        for (rcpt, delivery_status) in mem::take(&mut delivery_status) {
                            status.insert_unchecked(
                                Key::Owned(rcpt),
                                Map::with_capacity(3)
                                    .with_key_value(
                                        EmailSubmissionProperty::Delivered,
                                        EmailSubmissionValue::Delivered(
                                            match delivery_status.delivered {
                                                Delivered::Queued => {
                                                    email_submission::Delivered::Queued
                                                }
                                                Delivered::Yes => email_submission::Delivered::Yes,
                                                Delivered::No => email_submission::Delivered::No,
                                                Delivered::Unknown => {
                                                    email_submission::Delivered::Unknown
                                                }
                                            },
                                        ),
                                    )
                                    .with_key_value(
                                        EmailSubmissionProperty::SmtpReply,
                                        delivery_status.smtp_reply,
                                    )
                                    .with_key_value(
                                        EmailSubmissionProperty::Displayed,
                                        Value::Element(EmailSubmissionValue::Displayed(
                                            Displayed::Unknown,
                                        )),
                                    ),
                            );
                        }

                        Value::Object(status)
                    }
                    EmailSubmissionProperty::UndoStatus => {
                        Value::Element(EmailSubmissionValue::UndoStatus(undo_status.clone()))
                    }
                    EmailSubmissionProperty::EmailId => Value::Element(
                        Id::from_parts(
                            u32::from(submission.thread_id),
                            u32::from(submission.email_id),
                        )
                        .into(),
                    ),
                    EmailSubmissionProperty::IdentityId => {
                        Value::Element(Id::from(u32::from(submission.identity_id)).into())
                    }
                    EmailSubmissionProperty::ThreadId => {
                        Value::Element(Id::from(u32::from(submission.thread_id)).into())
                    }
                    EmailSubmissionProperty::Envelope => submission.envelope.to_value(),
                    EmailSubmissionProperty::SendAt => Value::Element(EmailSubmissionValue::Date(
                        UTCDate::from_timestamp(u64::from(submission.send_at) as i64),
                    )),
                    EmailSubmissionProperty::MdnBlobIds | EmailSubmissionProperty::DsnBlobIds => {
                        Value::Array(vec![])
                    }
                    _ => Value::Null,
                };

                result.insert_unchecked(property.clone(), value);
            }
            response.list.push(result.into());
        }

        Ok(response)
    }

    async fn email_submission_delivery_results(
        &self,
        account_id: u32,
        queue_id: u64,
        delivery_status: &mut VecMap<String, DeliveryStatus>,
    ) -> trc::Result<bool> {
        let Some(results) = self
            .store()
            .get_value::<Archive<ArchiveBytes>>(DeliveryResults::key(account_id, queue_id))
            .await?
        else {
            return Ok(false);
        };
        for result in results
            .unarchive::<DeliveryResults>()
            .caused_by(trc::location!())?
            .0
            .iter()
        {
            *delivery_status.get_mut_or_insert(result.address.to_string()) =
                DeliveryStatus::from(result);
        }
        Ok(true)
    }
}

trait EnvelopeValue {
    fn to_value(&self) -> Value<'static, EmailSubmissionProperty, EmailSubmissionValue>;
}

impl EnvelopeValue for ArchivedEnvelope {
    fn to_value(&self) -> Value<'static, EmailSubmissionProperty, EmailSubmissionValue> {
        Map::with_capacity(2)
            .with_key_value(EmailSubmissionProperty::MailFrom, self.mail_from.to_value())
            .with_key_value(
                EmailSubmissionProperty::RcptTo,
                Value::Array(self.rcpt_to.iter().map(EnvelopeValue::to_value).collect()),
            )
            .into()
    }
}

impl EnvelopeValue for ArchivedAddress {
    fn to_value(&self) -> Value<'static, EmailSubmissionProperty, EmailSubmissionValue> {
        Map::with_capacity(2)
            .with_key_value(
                EmailSubmissionProperty::Email,
                Value::Str(self.email.to_string().into()),
            )
            .with_key_value(
                EmailSubmissionProperty::Parameters,
                if let ArchivedOption::Some(params) = &self.parameters {
                    Value::Object(Map::from_iter(
                        params
                            .iter()
                            .map(|(k, v)| (Key::Owned(k.to_string()), v.into())),
                    ))
                } else {
                    Value::Null
                },
            )
            .into()
    }
}
