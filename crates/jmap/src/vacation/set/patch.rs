/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::api::set::{PatchObject, PatchTarget};
use email::sieve::rules::VacationResponse;
use jmap_proto::{
    error::set::SetError,
    object::vacation_response::{self, VacationResponseProperty, VacationResponseValue},
};
use jmap_tools::Value;

impl PatchObject<vacation_response::VacationResponse> for VacationResponse {
    type Context<'x> = ();

    fn apply_property(
        &mut self,
        target: PatchTarget,
        property: VacationResponseProperty,
        value: Value<'_, VacationResponseProperty, VacationResponseValue>,
        (): (),
    ) -> Result<(), SetError<VacationResponseProperty>> {
        match (property, value) {
            (VacationResponseProperty::IsEnabled, Value::Bool(value)) => {
                self.is_enabled = value;
            }
            (VacationResponseProperty::IsEnabled, Value::Null) => {
                self.is_enabled = false;
            }
            (VacationResponseProperty::Subject, Value::Str(value)) if value.len() < 512 => {
                self.subject = Some(value.into_owned());
            }
            (VacationResponseProperty::Subject, Value::Null) => {
                self.subject = None;
            }
            (VacationResponseProperty::HtmlBody, Value::Str(value)) if value.len() < 2048 => {
                self.html_body = Some(value.into_owned());
            }
            (VacationResponseProperty::HtmlBody, Value::Null) => {
                self.html_body = None;
            }
            (VacationResponseProperty::TextBody, Value::Str(value)) if value.len() < 2048 => {
                self.text_body = Some(value.into_owned());
            }
            (VacationResponseProperty::TextBody, Value::Null) => {
                self.text_body = None;
            }
            (
                VacationResponseProperty::FromDate,
                Value::Element(VacationResponseValue::Date(date)),
            ) => {
                self.from_date = u64::try_from(date.timestamp()).ok();
            }
            (VacationResponseProperty::FromDate, Value::Null) => {
                self.from_date = None;
            }
            (
                VacationResponseProperty::ToDate,
                Value::Element(VacationResponseValue::Date(date)),
            ) => {
                self.to_date = u64::try_from(date.timestamp()).ok();
            }
            (VacationResponseProperty::ToDate, Value::Null) => {
                self.to_date = None;
            }
            (VacationResponseProperty::Id, value) => {
                target.check_id(VacationResponseProperty::Id, &value)?;
            }
            (property, _) => {
                return Err(SetError::invalid_property(
                    property,
                    "Field could not be set.",
                ));
            }
        }

        Ok(())
    }
}
