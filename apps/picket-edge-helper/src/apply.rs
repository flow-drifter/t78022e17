//! Allocation-bounded socket decoding for `apply`. Validate strings while borrowed from the
//! JSON decoder and count input entries while streaming.

use std::fmt;
use std::marker::PhantomData;
use std::net::IpAddr;

use picket_api::edge_config::FwMode;
use picket_api::helper::{ApplyRequest, InterfaceMode, RedirectCheck};
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::rules::{Desired, MAX_INTERFACES, truncate, valid_ifname};

/// An interface name, checked before making an owned copy. serde_json may use a scratch buffer
/// for escaped strings; that buffer is bounded by the 1 MiB wire limit, independently of count.
struct Ifname(String);

impl<'de> Deserialize<'de> for Ifname {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Name;
        impl Visitor<'_> for Name {
            type Value = Ifname;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an interface name")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Self::Value, E> {
                if !valid_ifname(s) {
                    return Err(E::custom(format!("invalid interface name {:?}", truncate(s))));
                }
                Ok(Ifname(s.to_owned()))
            }
        }
        d.deserialize_str(Name)
    }
}

/// Unlike Vec's deserializer, do not trust size_hint or grow past the supported count
/// (`MAX_INTERFACES`, which also bounds the redirect checks): too many `what`.
fn bounded<'de, D, T>(d: D, what: &'static str) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct List<T>(&'static str, PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for List<T> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a bounded list of {}", self.0)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element()? {
                if out.len() == MAX_INTERFACES {
                    return Err(de::Error::custom(format!("too many {}", self.0)));
                }
                out.push(item);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(List(what, PhantomData))
}

fn interfaces<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    bounded(d, "interfaces")
}

fn redirects<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    bounded(d, "redirect checks")
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Interface {
    name: Option<Ifname>,
    mode: FwMode,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Redirect {
    #[serde(deserialize_with = "interfaces")]
    interfaces: Vec<Ifname>,
    port: u16,
    addr: Option<IpAddr>,
    ipv6: bool,
    ipv6_listener: Option<picket_api::helper::ListenerTarget>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct Apply {
    #[serde(deserialize_with = "interfaces")]
    interfaces: Vec<Interface>,
    #[serde(deserialize_with = "redirects")]
    redirect: Vec<Redirect>,
}

impl Apply {
    pub(crate) fn desired(self) -> Result<Desired, String> {
        // Reuse the interface conflict and redirect-port checks used by persisted rules and
        // in-process callers.
        let r = ApplyRequest {
            interfaces: self
                .interfaces
                .into_iter()
                .map(|i| InterfaceMode {
                    name: i.name.map(|Ifname(s)| s).unwrap_or_default(),
                    mode: i.mode,
                })
                .collect(),
            redirect: self
                .redirect
                .into_iter()
                .map(|r| RedirectCheck {
                    interfaces: r.interfaces.into_iter().map(|Ifname(s)| s).collect(),
                    port: r.port,
                    addr: r.addr,
                    ipv6: r.ipv6,
                    ipv6_listener: r.ipv6_listener,
                })
                .collect(),
        };
        Desired::from_request(&r)
    }
}

#[cfg(test)]
mod tests {
    use crate::server::parse_request;

    fn error(data: &str) -> String {
        let f = format!(r#"{{"type":"apply","id":1,"data":{data}}}"#);
        match parse_request(f.as_bytes()) {
            Err((Some(1), e)) => e.message,
            other => panic!("expected an error, got {other:?}"),
        }
    }

    #[test]
    fn errors_name_the_entry() {
        assert!(error(r#"{"interfaces":[{"name":"-x"}]}"#).contains(r#"invalid interface name "-x""#));
        let many = format!(
            r#"{{"interfaces":[{}]}}"#,
            vec![r#"{"name":"br0"}"#; super::MAX_INTERFACES + 1].join(",")
        );
        assert!(error(&many).contains("too many interfaces"));
        let checks = format!(
            r#"{{"redirect":[{}]}}"#,
            vec![r#"{"interfaces":["br0"],"port":53}"#; super::MAX_INTERFACES + 1].join(",")
        );
        assert!(error(&checks).contains("too many redirect checks"));
    }
}
