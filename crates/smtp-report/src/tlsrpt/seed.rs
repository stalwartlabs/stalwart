/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{FailureDetails, PolicyDetails, PolicyResult, TlsReport};
use crate::{DEFAULT_MAX_REPORT_ENTRIES, EntryBudget};
use serde::{
    Deserialize, Deserializer,
    de::{DeserializeSeed, Error, IgnoredAny, MapAccess, SeqAccess, Visitor},
};
use std::{fmt, marker::PhantomData};

pub(super) struct TlsReportSeed<'b>(pub(super) &'b mut EntryBudget);

struct PolicyResultSeed<'b>(&'b mut EntryBudget);

struct PolicyDetailsSeed<'b>(&'b mut EntryBudget);

struct BudgetedVec<'b, T>(&'b mut EntryBudget, PhantomData<T>);

trait BudgetedElement: Sized {
    fn next<'de, A: SeqAccess<'de>>(
        seq: &mut A,
        budget: &mut EntryBudget,
    ) -> Result<Option<Self>, A::Error>;
}

#[derive(Deserialize)]
#[serde(field_identifier)]
enum TlsReportField {
    #[serde(rename = "organization-name")]
    OrganizationName,
    #[serde(rename = "date-range")]
    DateRange,
    #[serde(rename = "contact-info")]
    ContactInfo,
    #[serde(rename = "report-id")]
    ReportId,
    #[serde(rename = "policies")]
    Policies,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize)]
#[serde(field_identifier)]
enum PolicyResultField {
    #[serde(rename = "policy")]
    Policy,
    #[serde(rename = "summary")]
    Summary,
    #[serde(rename = "failure-details")]
    FailureDetails,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize)]
#[serde(field_identifier)]
enum PolicyDetailsField {
    #[serde(rename = "policy-type")]
    PolicyType,
    #[serde(rename = "policy-string")]
    PolicyString,
    #[serde(rename = "policy-domain")]
    PolicyDomain,
    #[serde(rename = "mx-host")]
    MxHost,
    #[serde(other)]
    Unknown,
}

impl<'de> Deserialize<'de> for TlsReport {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        TlsReportSeed(&mut EntryBudget::new(DEFAULT_MAX_REPORT_ENTRIES)).deserialize(deserializer)
    }
}

impl<'de> Deserialize<'de> for PolicyResult {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        PolicyResultSeed(&mut EntryBudget::new(DEFAULT_MAX_REPORT_ENTRIES))
            .deserialize(deserializer)
    }
}

impl<'de> Deserialize<'de> for PolicyDetails {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        PolicyDetailsSeed(&mut EntryBudget::new(DEFAULT_MAX_REPORT_ENTRIES))
            .deserialize(deserializer)
    }
}

impl<'de> DeserializeSeed<'de> for TlsReportSeed<'_> {
    type Value = TlsReport;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for TlsReportSeed<'_> {
    type Value = TlsReport;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a TLS report object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut organization_name = None;
        let mut date_range = None;
        let mut contact_info = None;
        let mut report_id = None;
        let mut policies = None;
        while let Some(field) = map.next_key()? {
            match field {
                TlsReportField::OrganizationName => {
                    next_once(&mut map, &mut organization_name, "organization-name")?
                }
                TlsReportField::DateRange => next_once(&mut map, &mut date_range, "date-range")?,
                TlsReportField::ContactInfo => {
                    next_once(&mut map, &mut contact_info, "contact-info")?
                }
                TlsReportField::ReportId => next_once(&mut map, &mut report_id, "report-id")?,
                TlsReportField::Policies => next_seed_once(
                    &mut map,
                    &mut policies,
                    BudgetedVec(&mut *self.0, PhantomData),
                    "policies",
                )?,
                TlsReportField::Unknown => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(TlsReport {
            organization_name: organization_name.flatten(),
            date_range: date_range.ok_or_else(|| A::Error::missing_field("date-range"))?,
            contact_info: contact_info.flatten(),
            report_id: report_id.unwrap_or_default(),
            policies: policies.unwrap_or_default(),
        })
    }
}

impl<'de> DeserializeSeed<'de> for PolicyResultSeed<'_> {
    type Value = PolicyResult;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for PolicyResultSeed<'_> {
    type Value = PolicyResult;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a TLS report policy result object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut policy = None;
        let mut summary = None;
        let mut failure_details = None;
        while let Some(field) = map.next_key()? {
            match field {
                PolicyResultField::Policy => next_seed_once(
                    &mut map,
                    &mut policy,
                    PolicyDetailsSeed(&mut *self.0),
                    "policy",
                )?,
                PolicyResultField::Summary => next_once(&mut map, &mut summary, "summary")?,
                PolicyResultField::FailureDetails => next_seed_once(
                    &mut map,
                    &mut failure_details,
                    BudgetedVec(&mut *self.0, PhantomData),
                    "failure-details",
                )?,
                PolicyResultField::Unknown => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(PolicyResult {
            policy: policy.ok_or_else(|| A::Error::missing_field("policy"))?,
            summary: summary.ok_or_else(|| A::Error::missing_field("summary"))?,
            failure_details: failure_details.unwrap_or_default(),
        })
    }
}

impl<'de> DeserializeSeed<'de> for PolicyDetailsSeed<'_> {
    type Value = PolicyDetails;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for PolicyDetailsSeed<'_> {
    type Value = PolicyDetails;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a TLS report policy object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut policy_type = None;
        let mut policy_string = None;
        let mut policy_domain = None;
        let mut mx_host = None;
        while let Some(field) = map.next_key()? {
            match field {
                PolicyDetailsField::PolicyType => {
                    next_once(&mut map, &mut policy_type, "policy-type")?
                }
                PolicyDetailsField::PolicyString => next_seed_once(
                    &mut map,
                    &mut policy_string,
                    BudgetedVec(&mut *self.0, PhantomData),
                    "policy-string",
                )?,
                PolicyDetailsField::PolicyDomain => {
                    next_once(&mut map, &mut policy_domain, "policy-domain")?
                }
                PolicyDetailsField::MxHost => next_seed_once(
                    &mut map,
                    &mut mx_host,
                    BudgetedVec(&mut *self.0, PhantomData),
                    "mx-host",
                )?,
                PolicyDetailsField::Unknown => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(PolicyDetails {
            policy_type: policy_type.ok_or_else(|| A::Error::missing_field("policy-type"))?,
            policy_string: policy_string.unwrap_or_default(),
            policy_domain: policy_domain.unwrap_or_default(),
            mx_host: mx_host.unwrap_or_default(),
        })
    }
}

impl<'de, T: BudgetedElement> DeserializeSeed<'de> for BudgetedVec<'_, T> {
    type Value = Vec<T>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de, T: BudgetedElement> Visitor<'de> for BudgetedVec<'_, T> {
    type Value = Vec<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("an array")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = T::next(&mut seq, self.0)? {
            self.0.take().map_err(A::Error::custom)?;
            items.push(item);
        }
        Ok(items)
    }
}

impl BudgetedElement for PolicyResult {
    fn next<'de, A: SeqAccess<'de>>(
        seq: &mut A,
        budget: &mut EntryBudget,
    ) -> Result<Option<Self>, A::Error> {
        seq.next_element_seed(PolicyResultSeed(budget))
    }
}

impl BudgetedElement for FailureDetails {
    fn next<'de, A: SeqAccess<'de>>(
        seq: &mut A,
        _: &mut EntryBudget,
    ) -> Result<Option<Self>, A::Error> {
        seq.next_element()
    }
}

impl BudgetedElement for String {
    fn next<'de, A: SeqAccess<'de>>(
        seq: &mut A,
        _: &mut EntryBudget,
    ) -> Result<Option<Self>, A::Error> {
        seq.next_element()
    }
}

fn next_once<'de, A: MapAccess<'de>, T: Deserialize<'de>>(
    map: &mut A,
    slot: &mut Option<T>,
    field: &'static str,
) -> Result<(), A::Error> {
    if slot.is_some() {
        return Err(A::Error::duplicate_field(field));
    }
    *slot = Some(map.next_value()?);
    Ok(())
}

fn next_seed_once<'de, A: MapAccess<'de>, S: DeserializeSeed<'de>>(
    map: &mut A,
    slot: &mut Option<S::Value>,
    seed: S,
    field: &'static str,
) -> Result<(), A::Error> {
    if slot.is_some() {
        return Err(A::Error::duplicate_field(field));
    }
    *slot = Some(map.next_value_seed(seed)?);
    Ok(())
}
