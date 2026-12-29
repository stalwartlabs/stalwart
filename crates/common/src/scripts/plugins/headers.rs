/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use sieve::{FunctionMap, runtime::Variable};

use crate::scripts::ScriptModification;

use super::PluginContext;

const MAX_LINE_LEN: usize = 998;
const MAX_NAME_LEN: usize = 256;
const WSP: [char; 2] = [' ', '\t'];

pub fn register(plugin_id: u32, fnc_map: &mut FunctionMap) {
    fnc_map.set_external_function("add_header", plugin_id, 2);
}

pub fn exec(ctx: PluginContext<'_>) -> trc::Result<Variable<'static>> {
    let mut arguments = ctx.arguments.into_iter();
    Ok(
        if let (Some(Variable::String(name)), Some(Variable::String(value))) =
            (arguments.next(), arguments.next())
            && is_valid_name(&name)
        {
            ctx.modifications.push(ScriptModification::AddHeader {
                value: fold_value(&value, name.len()),
                name: name.into_owned(),
            });
            true
        } else {
            false
        }
        .into(),
    )
}

fn is_valid_name(name: &str) -> bool {
    (1..=MAX_NAME_LEN).contains(&name.len())
        && name.bytes().all(|ch| ch.is_ascii_graphic() && ch != b':')
}

fn fold_value(value: &str, name_len: usize) -> String {
    let mut out = String::with_capacity(value.len());
    for line in value
        .split(['\r', '\n'])
        .map(|line| line.trim_end_matches(is_blank))
    {
        let mut rest = if line.len() < MAX_LINE_LEN {
            line
        } else {
            line.trim_start_matches(is_blank)
        };
        while !rest.is_empty() {
            let mut room = MAX_LINE_LEN - name_len - ": ".len();
            if !out.is_empty() {
                out.push_str("\r\n");
                room = MAX_LINE_LEN;
                if !rest.starts_with(WSP) {
                    out.push(' ');
                    room -= 1;
                }
            }
            let (head, tail) = split_line(rest, room);
            out.extend(head.chars().map(|ch| match ch {
                '\t' => ch,
                ch if ch.is_control() => ' ',
                ch => ch,
            }));
            rest = tail.trim_start_matches(is_blank);
        }
    }
    out
}

fn split_line(line: &str, room: usize) -> (&str, &str) {
    if line.len() <= room {
        return (line, "");
    }
    let (head, tail) = line.split_at(line.floor_char_boundary(room));
    match head.rsplit_once(WSP) {
        Some((words, _)) if !words.chars().all(is_blank) => line.split_at(words.len()),
        _ => (head, tail),
    }
}

fn is_blank(ch: char) -> bool {
    ch == ' ' || ch.is_control()
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/scripts/plugins/headers/tests.rs"]
mod tests;
