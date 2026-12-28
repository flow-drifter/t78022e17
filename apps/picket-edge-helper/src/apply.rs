//! Allocation-bounded socket decoding for `apply`. Validate strings while borrowed from the
//! JSON decoder and count input entries while streaming.

use std::fmt;
use std::marker::PhantomData;

use ipnet::IpNet;
use picket_helper_api::FwMode;
use picket_helper_api::TUNNEL_NETS;
use picket_helper_api::helper::{ApplyRequest, IfName, InterfaceMode, RedirectCheck, RemoteNets};
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::rules::{Desired, MAX_INTERFACES};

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

const _: () = assert!(TUNNEL_NETS == MAX_INTERFACES);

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

fn remotes<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    bounded(d, "remote networks")
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Interface {
    name: Option<IfName>,
    mode: FwMode,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Redirect {
    #[serde(deserialize_with = "interfaces")]
    interfaces: Vec<IfName>,
    port: u16,
    #[serde(deserialize_with = "remotes")]
    remote: Vec<Remote>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Remote {
    interface: Option<IfName>,
    #[serde(deserialize_with = "remotes")]
    nets: Vec<Net>,
}

struct Net(IpNet);

impl<'de> Deserialize<'de> for Net {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map(Self)
            .map_err(de::Error::custom)
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct Apply {
    #[serde(deserialize_with = "interfaces")]
    interfaces: Vec<Interface>,
    #[serde(deserialize_with = "redirects")]
    redirect: Vec<Redirect>,
    unifi_dot_managed: bool,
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
                    name: i.name.map(|n| n.to_string()).unwrap_or_default(),
                    mode: i.mode,
                })
                .collect(),
            redirect: self
                .redirect
                .into_iter()
                .map(|r| RedirectCheck {
                    interfaces: r.interfaces.iter().map(IfName::to_string).collect(),
                    port: r.port,
                    remote: r
                        .remote
                        .into_iter()
                        .map(|n| RemoteNets {
                            interface: n.interface.map(|i| i.to_string()).unwrap_or_default(),
                            nets: n.nets.iter().map(|n| n.0.to_string()).collect(),
                        })
                        .collect(),
                })
                .collect(),
            unifi_dot_managed: self.unifi_dot_managed,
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
