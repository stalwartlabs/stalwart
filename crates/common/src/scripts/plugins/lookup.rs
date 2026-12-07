/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::PluginContext;
use crate::{auth::BuildAccessToken, scripts::into_sieve_value};
use compact_str::CompactString;
use registry::{schema::enums::Permission, types::EnumImpl};
use sieve::{FunctionMap, compiler::Number, runtime::Variable};
use store::{Deserialize, Value, dispatch::lookup::KeyValue};

pub fn register(plugin_id: u32, fnc_map: &mut FunctionMap) {
    fnc_map.set_external_function("key_exists", plugin_id, 2);
}

pub fn register_get(plugin_id: u32, fnc_map: &mut FunctionMap) {
    fnc_map.set_external_function("key_get", plugin_id, 2);
}

pub fn register_set(plugin_id: u32, fnc_map: &mut FunctionMap) {
    fnc_map.set_external_function("key_set", plugin_id, 4);
}

pub fn register_local_domain(plugin_id: u32, fnc_map: &mut FunctionMap) {
    fnc_map.set_external_function("is_local_domain", plugin_id, 1);
}

pub fn register_local_account(plugin_id: u32, fnc_map: &mut FunctionMap) {
    fnc_map.set_external_function("is_local_account", plugin_id, 1);
}

pub fn register_account_id(plugin_id: u32, fnc_map: &mut FunctionMap) {
    fnc_map.set_external_function("account_id", plugin_id, 1);
}

pub fn register_has_permission(plugin_id: u32, fnc_map: &mut FunctionMap) {
    fnc_map.set_external_function("has_permission", plugin_id, 2);
}

pub async fn exec(ctx: PluginContext<'_>) -> trc::Result<Variable<'static>> {
    let store = match &ctx.arguments[0] {
        Variable::String(v) if !v.is_empty() => ctx.server.get_lookup_store(v.as_ref()),
        _ => Some(ctx.server.core.storage.memory.clone()),
    }
    .ok_or_else(|| {
        trc::SieveEvent::RuntimeError
            .ctx(
                trc::Key::Name,
                CompactString::from(ctx.arguments[0].to_string()),
            )
            .details("Unknown store")
    })?;

    Ok(match &ctx.arguments[1] {
        Variable::Array(items) => {
            for item in items.iter() {
                if !item.is_empty() && store.key_exists(item.to_string()).await? {
                    return Ok(true.into());
                }
            }
            false
        }
        v if !v.is_empty() => store.key_exists(v.to_string()).await?,
        _ => false,
    }
    .into())
}

pub async fn exec_get(ctx: PluginContext<'_>) -> trc::Result<Variable<'static>> {
    match &ctx.arguments[0] {
        Variable::String(v) if !v.is_empty() => ctx.server.get_lookup_store(v.as_ref()),
        _ => Some(ctx.server.core.storage.memory.clone()),
    }
    .ok_or_else(|| {
        trc::SieveEvent::RuntimeError
            .ctx(
                trc::Key::Name,
                CompactString::from(ctx.arguments[0].to_string()),
            )
            .details("Unknown store")
    })?
    .key_get::<VariableWrapper>(ctx.arguments[1].to_string())
    .await
    .map(|v| v.map(|v| v.into_inner()).unwrap_or_default())
}

pub async fn exec_set(ctx: PluginContext<'_>) -> trc::Result<Variable<'static>> {
    let expires = match &ctx.arguments[3] {
        Variable::Integer(v) => Some(*v as u64),
        Variable::Float(v) => Some(*v as u64),
        _ => None,
    };

    match &ctx.arguments[0] {
        Variable::String(v) if !v.is_empty() => ctx.server.get_lookup_store(v.as_ref()),
        _ => Some(ctx.server.core.storage.memory.clone()),
    }
    .ok_or_else(|| {
        trc::SieveEvent::RuntimeError
            .ctx(
                trc::Key::Name,
                CompactString::from(ctx.arguments[0].to_string()),
            )
            .details("Unknown store")
    })?
    .key_set(
        KeyValue::new(
            ctx.arguments[1].to_string().into_owned().into_bytes(),
            if !ctx.arguments[2].is_empty() {
                bincode::serde::encode_to_vec(&ctx.arguments[2], bincode::config::standard())
                    .unwrap_or_default()
            } else {
                vec![]
            },
        )
        .expires_opt(expires),
    )
    .await
    .map(|_| true.into())
}

pub async fn exec_local_domain(ctx: PluginContext<'_>) -> trc::Result<Variable<'static>> {
    let domain = ctx.arguments[0].to_string();

    if !domain.is_empty() {
        ctx.server
            .domain(domain.as_ref())
            .await
            .map(|result| Variable::from(result.is_some()))
    } else {
        Ok(Variable::default())
    }
}

pub async fn exec_local_account(ctx: PluginContext<'_>) -> trc::Result<Variable<'static>> {
    let address = ctx.arguments[0].to_string();

    if !address.is_empty() {
        ctx.server
            .account_id_from_email(address.as_ref(), true)
            .await
            .map(|account_id| Variable::from(account_id.is_some()))
    } else {
        Ok(Variable::default())
    }
}

pub async fn exec_account_id(ctx: PluginContext<'_>) -> trc::Result<Variable<'static>> {
    let address = ctx.arguments[0].to_string();

    if !address.is_empty() {
        ctx.server
            .account_id_from_email(address.as_ref(), true)
            .await
            .map(|account_id| Variable::Integer(account_id.map_or(-1, i64::from)))
    } else {
        Ok(Variable::Integer(-1))
    }
}

pub async fn exec_has_permission(ctx: PluginContext<'_>) -> trc::Result<Variable<'static>> {
    let permission_name = ctx.arguments[1].to_string();
    let permission = Permission::parse(permission_name.as_ref()).ok_or_else(|| {
        trc::SieveEvent::RuntimeError
            .ctx(
                trc::Key::Name,
                CompactString::from(permission_name.as_ref()),
            )
            .details("Unknown permission")
    })?;
    let Some(account_id) = ctx.arguments[0]
        .to_number_checked()
        .and_then(|number| match number {
            Number::Integer(id) => u32::try_from(id).ok(),
            Number::Float(_) => None,
        })
    else {
        return Ok(Variable::from(false));
    };

    ctx.server
        .access_token(account_id)
        .await
        .map(|token| Variable::from(token.build().has_permission(permission)))
}

#[derive(Debug, PartialEq, Eq)]
pub struct VariableWrapper(Variable<'static>);

impl Deserialize for VariableWrapper {
    fn deserialize(bytes: &[u8]) -> trc::Result<Self> {
        Ok(VariableWrapper(
            bincode::serde::decode_from_slice::<Variable<'static>, _>(
                bytes,
                bincode::config::standard(),
            )
            .map(|v| v.0)
            .unwrap_or_else(|_| {
                Variable::String(String::from_utf8_lossy(bytes).into_owned().into())
            }),
        ))
    }
}

impl From<i64> for VariableWrapper {
    fn from(value: i64) -> Self {
        VariableWrapper(value.into())
    }
}

impl VariableWrapper {
    pub fn into_inner(self) -> Variable<'static> {
        self.0
    }
}

impl From<Value<'static>> for VariableWrapper {
    fn from(value: Value<'static>) -> Self {
        VariableWrapper(into_sieve_value(value))
    }
}
