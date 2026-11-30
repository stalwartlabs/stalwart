/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::schema::prelude::{TlsClientSettings, TlsClientSettingsCustom};
use utils::tls::{TlsClientIdentity, TlsClientMaterial, TlsServerTrust};

impl TlsClientSettings {
    pub async fn material(&self) -> Result<TlsClientMaterial, String> {
        match self {
            TlsClientSettings::Default => Ok(TlsClientMaterial::default()),
            TlsClientSettings::Custom(custom) => custom.material().await,
        }
    }
}

impl TlsClientSettingsCustom {
    async fn material(&self) -> Result<TlsClientMaterial, String> {
        let ca_certificates = self.ca_certificates.value().await?;
        let revocation_lists = self.revocation_lists.value().await?;
        let trust = match ca_certificates {
            Some(ca_certificates) => TlsServerTrust::Custom {
                ca_certificates: ca_certificates.into_owned().into_bytes(),
                revocation_lists: revocation_lists.map(|crl| crl.into_owned().into_bytes()),
                verify_hostname: self.verify_hostname,
            },
            None if revocation_lists.is_some() => {
                return Err("Revocation lists require trusted CA certificates".to_string());
            }
            None if !self.verify_hostname => {
                return Err(
                    "Disabling hostname verification requires trusted CA certificates".to_string(),
                );
            }
            None => TlsServerTrust::Platform,
        };

        let identity = match (
            self.certificate.value().await?,
            self.private_key.secret().await?,
        ) {
            (Some(certificate), Some(private_key)) => Some(TlsClientIdentity {
                certificate: certificate.into_owned().into_bytes(),
                private_key: private_key.into_owned().into_bytes(),
            }),
            (None, None) => None,
            (Some(_), None) => {
                return Err("A client certificate requires a private key".to_string());
            }
            (None, Some(_)) => {
                return Err("A private key requires a client certificate".to_string());
            }
        };

        Ok(TlsClientMaterial { trust, identity })
    }
}
