/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    jmap::{
        IntoValue, JmapValue, JsonPointerPatch, MaybeUnpatched, PatchResult, RegistryJsonPatch,
    },
    pickle::{Pickle, PickledStream},
    types::error::PatchError,
};
use std::{
    fmt::{Display, Formatter},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};
use utils::text::CowStr;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IpAddrOrMask {
    V4 { addr: Ipv4Addr, mask: u32 },
    V6 { addr: Ipv6Addr, mask: u128 },
}

impl IpAddrOrMask {
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(addr) => IpAddrOrMask::V4 {
                addr,
                mask: u32::MAX,
            },
            IpAddr::V6(addr) => IpAddrOrMask::V6 {
                addr,
                mask: u128::MAX,
            },
        }
    }

    pub fn is_valid(&self) -> bool {
        !matches!(
            self,
            IpAddrOrMask::V4 { addr, mask: _ } if addr == &Ipv4Addr::UNSPECIFIED
        )
    }

    pub fn try_to_ip(&self) -> Option<IpAddr> {
        match self {
            IpAddrOrMask::V4 { addr, mask } if *mask == u32::MAX => Some(IpAddr::V4(*addr)),
            IpAddrOrMask::V6 { addr, mask } if *mask == u128::MAX => Some(IpAddr::V6(*addr)),
            _ => None,
        }
    }

    pub fn into_inner(self) -> (IpAddr, u128) {
        match self {
            IpAddrOrMask::V4 { addr, mask } => (IpAddr::V4(addr), mask as u128),
            IpAddrOrMask::V6 { addr, mask } => (IpAddr::V6(addr), mask),
        }
    }

    pub fn matches(&self, remote: &IpAddr) -> bool {
        match self {
            IpAddrOrMask::V4 { addr, mask } => match *mask {
                u32::MAX => match remote {
                    IpAddr::V4(remote) => addr == remote,
                    IpAddr::V6(remote) => {
                        if let Some(remote) = remote.to_ipv4_mapped() {
                            addr == &remote
                        } else {
                            false
                        }
                    }
                },
                0 => {
                    matches!(remote, IpAddr::V4(_))
                }
                _ => {
                    u32::from_be_bytes(match remote {
                        IpAddr::V4(ip) => ip.octets(),
                        IpAddr::V6(ip) => {
                            if let Some(ip) = ip.to_ipv4() {
                                ip.octets()
                            } else {
                                return false;
                            }
                        }
                    }) & mask
                        == u32::from_be_bytes(addr.octets()) & mask
                }
            },
            IpAddrOrMask::V6 { addr, mask } => match *mask {
                u128::MAX => match remote {
                    IpAddr::V6(remote) => remote == addr,
                    IpAddr::V4(remote) => &remote.to_ipv6_mapped() == addr,
                },
                0 => {
                    matches!(remote, IpAddr::V6(_))
                }
                _ => {
                    u128::from_be_bytes(match remote {
                        IpAddr::V6(ip) => ip.octets(),
                        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
                    }) & mask
                        == u128::from_be_bytes(addr.octets()) & mask
                }
            },
        }
    }

    pub fn to_index_key(&self) -> Vec<u8> {
        match self {
            IpAddrOrMask::V4 { addr, mask } => {
                let mut bytes = Vec::with_capacity(8);
                bytes.extend_from_slice(&addr.octets());
                bytes.extend_from_slice(&mask.to_be_bytes());
                bytes
            }
            IpAddrOrMask::V6 { addr, mask } => {
                let mut bytes = Vec::with_capacity(24);
                bytes.extend_from_slice(&addr.octets());
                bytes.extend_from_slice(&mask.to_be_bytes());
                bytes
            }
        }
    }
}

impl FromStr for IpAddrOrMask {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if let Some((addr, mask)) = value.rsplit_once('/') {
            if let (Ok(addr), Ok(mask)) =
                (addr.trim().parse::<IpAddr>(), mask.trim().parse::<u32>())
            {
                match addr {
                    IpAddr::V4(addr) if (8..=32).contains(&mask) => {
                        return Ok(IpAddrOrMask::V4 {
                            addr,
                            mask: u32::MAX << (32 - mask),
                        });
                    }
                    IpAddr::V6(addr) if (8..=128).contains(&mask) => {
                        return Ok(IpAddrOrMask::V6 {
                            addr,
                            mask: u128::MAX << (128 - mask),
                        });
                    }
                    _ => (),
                }
            }
        } else {
            match value.trim().parse::<IpAddr>() {
                Ok(IpAddr::V4(addr)) => {
                    return Ok(IpAddrOrMask::V4 {
                        addr,
                        mask: u32::MAX,
                    });
                }
                Ok(IpAddr::V6(addr)) => {
                    return Ok(IpAddrOrMask::V6 {
                        addr,
                        mask: u128::MAX,
                    });
                }
                _ => (),
            }
        }

        Err(format!("Invalid IP address {:?}", value,))
    }
}

impl Display for IpAddrOrMask {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            IpAddrOrMask::V4 { addr, mask } => {
                if (*mask) == u32::MAX {
                    write!(f, "{}", addr)
                } else {
                    let prefix = mask.count_ones();
                    write!(f, "{}/{}", addr, prefix)
                }
            }
            IpAddrOrMask::V6 { addr, mask } => {
                if (*mask) == u128::MAX {
                    write!(f, "{}", addr)
                } else {
                    let prefix = mask.count_ones();
                    write!(f, "{}/{}", addr, prefix)
                }
            }
        }
    }
}

impl serde::Serialize for IpAddrOrMask {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.to_string().as_str())
    }
}

impl<'de> serde::Deserialize<'de> for IpAddrOrMask {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        IpAddrOrMask::from_str(&CowStr::deserialize(deserializer)?.0)
            .map_err(|_| serde::de::Error::custom("invalid IpAddrOrMask"))
    }
}

impl Default for IpAddrOrMask {
    fn default() -> Self {
        IpAddrOrMask::V4 {
            addr: Ipv4Addr::UNSPECIFIED,
            mask: u32::MAX,
        }
    }
}

impl Pickle for IpAddrOrMask {
    fn pickle(&self, out: &mut Vec<u8>) {
        match self {
            IpAddrOrMask::V4 { addr, mask } => {
                out.push(4);
                out.extend_from_slice(&addr.octets());
                out.extend_from_slice(&mask.to_be_bytes());
            }
            IpAddrOrMask::V6 { addr, mask } => {
                out.push(6);
                out.extend_from_slice(&addr.octets());
                out.extend_from_slice(&mask.to_be_bytes());
            }
        }
    }

    fn unpickle(data: &mut PickledStream<'_>) -> Option<Self> {
        match data.read()? {
            4 => Some(IpAddrOrMask::V4 {
                addr: Ipv4Addr::from(data.read_array::<4>()?),
                mask: u32::from_be_bytes(data.read_array::<4>()?),
            }),
            6 => Some(IpAddrOrMask::V6 {
                addr: Ipv6Addr::from(data.read_array::<16>()?),
                mask: u128::from_be_bytes(data.read_array::<16>()?),
            }),
            _ => None,
        }
    }
}

impl RegistryJsonPatch for IpAddrOrMask {
    fn patch<'x>(
        &mut self,
        mut pointer: JsonPointerPatch<'_>,
        value: JmapValue<'x>,
    ) -> PatchResult<'x> {
        match (value, pointer.next()) {
            (jmap_tools::Value::Str(value), None) => {
                if let Ok(new_value) = IpAddrOrMask::from_str(value.as_ref()) {
                    *self = new_value;
                    Ok(MaybeUnpatched::Patched)
                } else {
                    Err(PatchError::new(
                        pointer,
                        "Failed to parse IpAddrOrMask from string",
                    ))
                }
            }
            _ => Err(PatchError::new(
                pointer,
                "Invalid path for IpAddrOrMask, expected a string value",
            )),
        }
    }
}

impl IntoValue for IpAddrOrMask {
    fn into_value(self) -> JmapValue<'static> {
        JmapValue::Str(self.to_string().into())
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/registry/src/types/ipmask/tests.rs"]
mod tests;
