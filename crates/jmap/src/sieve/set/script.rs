/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{ScriptFailure, ScriptWriter};
use crate::{api::set::PatchTarget, blob::download::BlobDownload};
use common::storage::blob::BlobHold;
use email::sieve::{ArchivedSieveScript, SieveScript, rules::is_managed_script};
use jmap_proto::{
    error::set::{SetError, SetErrorType},
    method::set::SetResponse,
    object::sieve::{Sieve, SieveProperty, SieveValue},
    references::resolve::ResolveCreatedReference,
};
use jmap_tools::{Key, Value};
use rand::distr::Alphanumeric;
use sieve::compiler::ErrorType;
use store::{
    rand::{RngExt, rng},
    write::Archive,
};
use trc::AddContext;
use types::{
    blob::{BlobClass, BlobId, BlobSection},
    blob_hash::BlobHash,
    collection::Collection,
    field::SieveField,
    id::Id,
};

const GENERATED_NAME_LEN: usize = 15;
const BLOB_HOLD_SECS: u64 = 60;

pub(super) struct ParsedScript {
    pub script: SieveScript,
    pub content: Option<Vec<u8>>,
    pub is_active: Option<bool>,
    pub name_claim: Option<String>,
}

pub(super) struct ScriptBlob {
    hash: BlobHash,
    size: usize,
}

impl ScriptBlob {
    pub fn into_blob_id(self, account_id: u32, document_id: u32) -> BlobId {
        BlobId {
            hash: self.hash,
            class: BlobClass::Linked {
                account_id,
                collection: Collection::SieveScript.into(),
                document_id,
            },
            section: BlobSection::new(0, self.size, 0).into(),
        }
    }
}

impl ScriptWriter<'_> {
    pub(super) async fn parse(
        &self,
        object: Value<'_, SieveProperty, SieveValue>,
        current: Option<(Id, &Archive<&ArchivedSieveScript>)>,
        response: &SetResponse<Sieve>,
    ) -> Result<ParsedScript, ScriptFailure> {
        let (target, mut script) = match current {
            Some((id, current)) => (
                PatchTarget::Update(id),
                current
                    .deserialize::<SieveScript>()
                    .caused_by(trc::location!())?,
            ),
            None => (PatchTarget::Create, SieveScript::default()),
        };
        let stored_name = current.map(|(_, current)| current.inner.name.as_str());
        let mut is_active = None;
        let mut blob_id = None;
        let mut name_claim = None;

        for (property, mut value) in object.into_expanded_object() {
            response.resolve_self_references(&mut value, 0, false)?;
            match (property, value) {
                (Key::Property(SieveProperty::Name), Value::Str(name)) => {
                    name_claim = self.claim_name(&name, target, stored_name).await?;
                    script.name = name.into_owned();
                }
                (Key::Property(SieveProperty::Name), Value::Null) => {}
                (
                    Key::Property(SieveProperty::BlobId),
                    Value::Element(SieveValue::BlobId(value)),
                ) => {
                    blob_id = Some(*value);
                }
                (Key::Property(SieveProperty::IsActive), Value::Bool(value)) => {
                    is_active = Some(value);
                }
                (Key::Property(SieveProperty::Id), value) => {
                    target.check_id(SieveProperty::Id, &value)?;
                }
                (property, _) => {
                    return Err(SetError::invalid_property(
                        property.into_owned(),
                        "Invalid property or value.",
                    )
                    .into());
                }
            }
        }

        if target.is_create() && script.name.is_empty() {
            script.name = rng()
                .sample_iter(Alphanumeric)
                .take(GENERATED_NAME_LEN)
                .map(char::from)
                .collect();
        }
        let content = match blob_id {
            Some(blob_id) if !self.is_stored_content(&blob_id, target) => {
                Some(self.compile(&blob_id, &mut script).await?)
            }
            _ => None,
        };

        Ok(ParsedScript {
            script,
            content,
            is_active,
            name_claim,
        })
    }

    pub(super) async fn store_content(
        &mut self,
        script: &mut SieveScript,
        content: &[u8],
    ) -> trc::Result<(ScriptBlob, BlobHold)> {
        let (hash, blob_hold) = self
            .server
            .hold_blob(
                self.account_id,
                BlobHash::generate(content),
                content,
                BLOB_HOLD_SECS,
                &self.server.core.blob.email,
            )
            .await?;
        script.blob_hash = hash.clone();
        self.disk_quota.reserve(content.len() as u64);

        Ok((
            ScriptBlob {
                hash,
                size: content.len(),
            },
            blob_hold,
        ))
    }

    async fn claim_name(
        &self,
        name: &str,
        target: PatchTarget,
        stored_name: Option<&str>,
    ) -> Result<Option<String>, ScriptFailure> {
        if name.len() > self.server.core.email.sieve_max_script_name {
            return Err(SetError::invalid_property(
                SieveProperty::Name,
                "Script name is too long.",
            )
            .into());
        }
        if is_managed_script(name) {
            return Err(SetError::forbidden()
                .with_property(SieveProperty::Name)
                .with_description("The 'managed' name is reserved, please use a different name.")
                .into());
        }

        let own_id = match target {
            PatchTarget::Create => None,
            PatchTarget::Update(_) if stored_name == Some(name) => return Ok(None),
            PatchTarget::Update(id) => Some(id.document_id()),
        };
        let folded_name = name.to_lowercase();
        let existing_id = self
            .server
            .document_ids_matching(
                self.account_id,
                Collection::SieveScript,
                SieveField::Name,
                folded_name.as_bytes(),
            )
            .await?
            .iter()
            .find(|document_id| own_id != Some(*document_id));
        let err = match (existing_id, self.claimed_names.get(&folded_name)) {
            (Some(existing_id), _) => {
                SetError::already_exists().with_existing_id(existing_id.into())
            }
            (None, Some(Some(claimed_id))) => {
                SetError::already_exists().with_existing_id((*claimed_id).into())
            }
            (None, Some(None)) => SetError::invalid_properties().with_property(SieveProperty::Name),
            (None, None) => return Ok(Some(folded_name)),
        };
        Err(err
            .with_description(format!("A sieve script with name '{name}' already exists."))
            .into())
    }

    fn is_stored_content(&self, blob_id: &BlobId, target: PatchTarget) -> bool {
        matches!(
            (&blob_id.class, target),
            (
                BlobClass::Linked { account_id, collection, document_id },
                PatchTarget::Update(id),
            ) if *account_id == self.account_id
                && *collection == u8::from(Collection::SieveScript)
                && *document_id == id.document_id()
        )
    }

    async fn compile(
        &self,
        blob_id: &BlobId,
        script: &mut SieveScript,
    ) -> Result<Vec<u8>, ScriptFailure> {
        let content = self
            .server
            .blob_download(blob_id, self.access_token)
            .await?
            .ok_or_else(|| {
                SetError::blob_not_found()
                    .with_property(SieveProperty::BlobId)
                    .with_description("Blob does not exist.")
            })?;
        if let Err(event) = self.disk_quota.check(content.len() as u64) {
            trc::error!(
                event
                    .into_err()
                    .account_id(self.account_id)
                    .span_id(self.session_id)
            );
            return Err(SetError::over_quota().into());
        }

        let compiled = self
            .server
            .core
            .sieve
            .untrusted_compiler
            .compile(&content)
            .map_err(|err| {
                SetError::new(if matches!(err.error_type(), ErrorType::ScriptTooLong) {
                    SetErrorType::TooLarge
                } else {
                    SetErrorType::InvalidSieve
                })
                .with_description(err.to_string())
            })?;
        script.size = content.len() as u32;
        script.set_script(&compiled);

        Ok(content.into_bytes())
    }
}
