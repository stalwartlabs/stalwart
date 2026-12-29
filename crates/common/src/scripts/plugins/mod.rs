/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub mod dns;
pub mod exec;
pub mod headers;
pub mod http;
pub mod llm_prompt;
pub mod lookup;
pub mod query;
pub mod text;

use mail_parser::Message;
use sieve::{FunctionMap, Input, runtime::Variable};

use crate::{Core, Server, auth::AccessToken};

use super::ScriptModification;

type RegisterPluginFnc = fn(u32, &mut FunctionMap) -> ();

pub struct PluginContext<'x> {
    pub session_id: u64,
    pub access_token: Option<&'x AccessToken>,
    pub server: &'x Server,
    pub message: &'x Message<'x>,
    pub modifications: &'x mut Vec<ScriptModification>,
    pub arguments: Vec<Variable<'x>>,
}

const PLUGINS_REGISTER: [RegisterPluginFnc; 16] = [
    query::register,
    exec::register,
    lookup::register,
    lookup::register_get,
    lookup::register_set,
    lookup::register_local_domain,
    dns::register,
    dns::register_exists,
    http::register_header,
    headers::register,
    text::register_tokenize,
    text::register_domain_part,
    llm_prompt::register,
    lookup::register_local_account,
    lookup::register_account_id,
    lookup::register_has_permission,
];

const PLUGINS_UNTRUSTED: [u32; 1] = [12];

pub fn is_untrusted_plugin(id: u32) -> bool {
    PLUGINS_UNTRUSTED.contains(&id)
}

pub trait RegisterSievePlugins {
    fn register_plugins_trusted(self) -> Self;
    fn register_plugins_untrusted(self) -> Self;
}

impl RegisterSievePlugins for FunctionMap {
    fn register_plugins_trusted(mut self) -> Self {
        #[cfg(stalwart_tests)]
        {
            self.set_external_function("print", PLUGINS_REGISTER.len() as u32, 1)
        }

        for (i, fnc) in PLUGINS_REGISTER.iter().enumerate() {
            fnc(i as u32, &mut self);
        }
        self
    }

    fn register_plugins_untrusted(mut self) -> Self {
        for (i, fnc) in PLUGINS_REGISTER.iter().enumerate() {
            if is_untrusted_plugin(i as u32) {
                fnc(i as u32, &mut self);
            }
        }
        self
    }
}

impl Core {
    pub async fn run_plugin(&self, id: u32, ctx: PluginContext<'_>) -> Input<'static> {
        #[cfg(stalwart_tests)]
        if id == PLUGINS_REGISTER.len() as u32 {
            return test_support::test_print(ctx);
        }

        let session_id = ctx.session_id;
        let result = match id {
            0 => query::exec(ctx).await,
            1 => exec::exec(ctx).await,
            2 => lookup::exec(ctx).await,
            3 => lookup::exec_get(ctx).await,
            4 => lookup::exec_set(ctx).await,
            5 => lookup::exec_local_domain(ctx).await,
            6 => dns::exec(ctx).await,
            7 => dns::exec_exists(ctx).await,
            8 => http::exec_header(ctx).await,
            9 => headers::exec(ctx),
            10 => text::exec_tokenize(ctx),
            11 => text::exec_domain_part(ctx),
            12 => llm_prompt::exec(ctx).await,
            13 => lookup::exec_local_account(ctx).await,
            14 => lookup::exec_account_id(ctx).await,
            15 => lookup::exec_has_permission(ctx).await,
            _ => Ok(Variable::default()),
        };

        match result {
            Ok(result) => result.into(),
            Err(err) => {
                trc::error!(err.span_id(session_id).details("Sieve runtime error"));
                Input::Value(Variable::default())
            }
        }
    }
}

#[cfg(stalwart_tests)]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/scripts/plugins/test_support.rs"]
mod test_support;

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/scripts/plugins/tests.rs"]
mod tests;
