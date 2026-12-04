//! Local DNS policy shared by the serving edge and the offline query preview.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::NameRef;

pub const LOOPBACK: &[IpAddr] = &[IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpecialName {
    Localhost,
    Invalid,
    Onion,
    Test,
    Local,
    Other,
}

impl SpecialName {
    pub fn of(name: NameRef<'_>) -> Self {
        match name.labels().last() {
            Some(b"localhost") => Self::Localhost,
            Some(b"invalid") => Self::Invalid,
            Some(b"onion") => Self::Onion,
            Some(b"test") => Self::Test,
            Some(b"local") => Self::Local,
            Some(b"arpa") if name.is_at_or_below(NameRef::from_static(b"\x04home\x04arpa\x00")) => {
                Self::Local
            }
            _ => Self::Other,
        }
    }

    /// Fixed answers take precedence over managed names and configured zones.
    pub fn fixed(self) -> Option<Option<&'static [IpAddr]>> {
        match self {
            Self::Localhost => Some(Some(LOOPBACK)),
            Self::Invalid | Self::Onion => Some(None),
            _ => None,
        }
    }

    /// A matching private zone may answer these names. Its failure stays with that zone.
    pub fn private_route(self, name: NameRef<'_>, class: u16, private_reverse: bool) -> bool {
        self == Self::Local
            || (self == Self::Test && class == crate::types::class::IN)
            || (private_reverse && crate::reverse::is_private_reverse(name))
    }
}
