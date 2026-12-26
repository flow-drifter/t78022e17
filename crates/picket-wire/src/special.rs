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
    /// `resolver.arpa` and below (RFC 9462): questions to the resolver about itself. Forwarded,
    /// they would offer clients the upstream's encrypted resolvers in place of Picket.
    ResolverArpa,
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
            Some(b"arpa") if name.is_at_or_below(NameRef::from_static(b"\x08resolver\x04arpa\x00")) => {
                Self::ResolverArpa
            }
            _ => Self::Other,
        }
    }

    /// Fixed answers take precedence over managed names and configured zones.
    pub fn fixed(self) -> Option<Option<&'static [IpAddr]>> {
        match self {
            Self::Localhost => Some(Some(LOOPBACK)),
            Self::Invalid | Self::Onion => Some(None),
            // No designated resolvers: NODATA (RFC 9462 §4).
            Self::ResolverArpa => Some(Some(&[])),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::name::QName;
    use crate::types::class;

    /// Which names never leave the edge: the fixed answers, and the names only a matching private
    /// zone may answer.
    #[test]
    fn special_names() {
        let loopback = Some(Some(LOOPBACK));
        let nxdomain = Some(None);
        for (name, fixed, private) in [
            ("localhost", loopback, false),
            ("App.LOCALHOST", loopback, false),
            ("invalid", nxdomain, false),
            ("hidden.onion", nxdomain, false),
            ("lab.test", None, true),
            ("printer.local", None, true),
            ("home.arpa", None, true),
            ("nas.home.arpa", None, true),
            ("resolver.arpa", Some(Some(&[][..])), false),
            ("_dns.Resolver.ARPA", Some(Some(&[][..])), false),
            ("myresolver.arpa", None, false),
            ("resolver.arpa.example", None, false),
            ("arpa", None, false),
            ("myhome.arpa", None, false),
            ("localhost.example", None, false),
            ("local.example", None, false),
            ("onion.example", None, false),
        ] {
            let q = QName::from_text(name).unwrap();
            let special = SpecialName::of(q.as_name());
            assert_eq!(special.fixed(), fixed, "{name}");
            let route = |class, reverse| special.private_route(q.as_name(), class, reverse);
            assert_eq!(route(class::IN, false), private, "{name}");
            assert_eq!(route(class::IN, true), private, "{name}");
        }
        // `.test` is private in class IN only; a private reverse name only when the profile says so.
        let route = |name: &str, class, reverse| {
            let q = QName::from_text(name).unwrap();
            SpecialName::of(q.as_name()).private_route(q.as_name(), class, reverse)
        };
        assert!(!route("lab.test", 3, false));
        assert!(route("printer.local", 3, false));
        assert!(route("10.in-addr.arpa", class::IN, true));
        assert!(!route("10.in-addr.arpa", class::IN, false));
    }
}
