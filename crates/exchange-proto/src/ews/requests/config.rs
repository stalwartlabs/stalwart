/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{ews_request, prelude::*};

ews_request! {
    pub struct GetUserConfiguration<'a> {
        user_configuration_name: req M "UserConfigurationName" => UserConfigurationName<'a> = |p, a| EwsValue::parse(p, a)?,
        user_configuration_properties: req M "UserConfigurationProperties" => UserConfigurationProperties = |p, a| EwsValue::parse(p, a)?,
    }
}

ews_request! {
    pub struct UserConfigurationWrite<'a> {
        user_configuration: req M "UserConfiguration" => UserConfiguration<'a> = |p, a| EwsValue::parse(p, a)?,
    }
}

ews_request! {
    pub struct DeleteUserConfiguration<'a> {
        user_configuration_name: req M "UserConfigurationName" => UserConfigurationName<'a> = |p, a| EwsValue::parse(p, a)?,
    }
}

ews_request! {
    pub struct GetAppManifests<'a> {
        api_version_supported: opt M "ApiVersionSupported" => Cow<'a, str> = |p, a| EwsValue::parse(p, a)?,
        schema_version_supported: opt M "SchemaVersionSupported" => Cow<'a, str> = |p, a| EwsValue::parse(p, a)?,
        include_all_installed_add_ins: opt M "IncludeAllInstalledAddIns" => bool = |p, a| EwsValue::parse(p, a)?,
        include_entitlement_data: opt M "IncludeEntitlementData" => bool = |p, a| EwsValue::parse(p, a)?,
        include_manifest_data: opt M "IncludeManifestData" => bool = |p, a| EwsValue::parse(p, a)?,
        include_custom_apps_data: opt M "IncludeCustomAppsData" => bool = |p, a| EwsValue::parse(p, a)?,
    }
}
