/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use registry::schema::structs::{Directory, DirectoryBootstrap, DnsServer, DnsServerBootstrap};

pub(super) trait BootstrapOption {
    type Object;

    fn object(&self) -> Option<Self::Object>;
}

macro_rules! bootstrap_option {
    ($option:ident => $object:ident, without $none:ident, $($variant:ident),* $(,)?) => {
        impl BootstrapOption for $option {
            type Object = $object;

            fn object(&self) -> Option<Self::Object> {
                match self {
                    $option::$none => None,
                    $($option::$variant(settings) => Some($object::$variant(settings.clone())),)*
                }
            }
        }
    };
}

bootstrap_option!(DirectoryBootstrap => Directory, without Internal, Ldap, Sql, Oidc);

bootstrap_option!(
    DnsServerBootstrap => DnsServer, without Manual,
    Tsig,
    Cloudflare,
    DigitalOcean,
    DeSEC,
    Ovh,
    Bunny,
    Porkbun,
    Dnsimple,
    Spaceship,
    Route53,
    GoogleCloudDns,
    Alidns,
    ArvanCloud,
    Autodns,
    AzureDns,
    BaiduCloud,
    BluecatV2,
    ClouDns,
    Constellix,
    Cpanel,
    Ddnss,
    DnsMadeEasy,
    Domeneshop,
    Dreamhost,
    DuckDns,
    Dynu,
    EasyDns,
    EdgeDns,
    Exoscale,
    FreeMyIp,
    GandiV5,
    Gcore,
    Glesys,
    Godaddy,
    Hetzner,
    HostingDe,
    Hostinger,
    HuaweiCloud,
    Hurricane,
    IbmCloud,
    Infoblox,
    Infomaniak,
    Inwx,
    Ionos,
    Ipv64,
    Joker,
    Lightsail,
    Linode,
    LuaDns,
    MythicBeasts,
    Namecheap,
    NameDotCom,
    NameSilo,
    Netcup,
    Netlify,
    Nifcloud,
    Ns1,
    OracleCloud,
    Plesk,
    PowerDns,
    Safedns,
    Scaleway,
    TencentCloud,
    Transip,
    UltraDns,
    Vercel,
    Volcengine,
    Vultr,
    WebSupport,
    YandexCloud,
);
