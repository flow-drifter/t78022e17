//! RFC 9460 checks on SVCB and HTTPS records hickory decoded, and the facts response checks use:
//! the target name and the `ipv4hint`/`ipv6hint` addresses (rules.md §6).
//!
//! [`check`] runs on every ServiceMode record (priority above 0) as it is read, in any section of
//! a query or an upstream answer, whether or not the scrub keeps it: a record that fails is
//! malformed (RFC 9460 §2.2), like one hickory can't decode.
//!
//! hickory's decoder already refuses SvcParamKeys that aren't in strictly increasing numeric
//! order (so duplicates too), hints that aren't whole addresses, and empty `alpn` or
//! `mandatory` lists. On top of that, a ServiceMode record (priority above 0) is refused when:
//! - an `alpn` holds an empty protocol id (RFC 9460 §7.1.1; RFC 7301 §3.1: "Empty strings MUST
//!   NOT be included");
//! - an `ipv4hint` or `ipv6hint` is empty (RFC 9460 §7.3: "An empty list of addresses is
//!   invalid");
//! - `mandatory` isn't strictly increasing, lists `mandatory` itself, or names a key the record
//!   doesn't have (RFC 9460 §8);
//! - a parameter defined after RFC 9460 that hickory keeps opaque breaks its own format:
//!   `dohpath` not UTF-8 (RFC 9461 §5), `ohttp` not empty (RFC 9540 §4), `tls-supported-groups`
//!   empty or of odd length (a list of 16-bit groups);
//! - hickory's re-encoding of the RDATA isn't the received RDATA byte for byte: a parameter with
//!   bytes past its value (a 3-byte `port`, RFC 9460 §7.2) or a compressed target name (RFC 9460
//!   §2.2) that hickory read and would otherwise silently fix. Comparing bytes, not lengths,
//!   catches each on its own, so one can't hide another (a pointer that expands by as many bytes
//!   as a `port` carries past its value).
//!
//! An AliasMode record (priority 0) never reaches hickory's decoder: recipients MUST ignore its
//! SvcParams (RFC 9460 §2.4.2), and hickory interprets their values (refusing some an AliasMode
//! record may carry, and rewriting others: it reads the first two bytes of a 3-byte `port` and
//! writes back two). [`alias`] checks its structure alone, and the record is kept as its received
//! bytes, so the edge forwards it unchanged (a covering RRSIG still verifies) and takes no hints
//! from it.

use std::net::IpAddr;

use hickory_proto::rr::rdata::SVCB;
use hickory_proto::rr::rdata::svcb::{Alpn, IpHint, Mandatory, SvcParamKey, SvcParamValue, Unknown};
use hickory_proto::rr::{RData, RecordType};
use hickory_proto::serialize::binary::{BinDecoder, BinEncodable, BinEncoder, Restrict};

use crate::name::WireName;
use crate::types::rtype;

/// What response checks and the firewall use from an HTTPS/SVCB record (rules.md §6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SvcbFacts {
    /// The target name, unless it is the root (`.`).
    pub target: Option<WireName>,
    /// `ipv4hint` then `ipv6hint` addresses.
    pub hints: Vec<IpAddr>,
}

const ECH_BASE64: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    base64::engine::GeneralPurposeConfig::new()
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
);

/// Encodes an HTTPS/SVCB rewrite value (RFC 9460) with hickory: priority, target and the
/// parameters AdGuard Home writes (`alpn`, `no-default-alpn`, `port`, `ipv4hint`, `ech`,
/// `ipv6hint`, `mandatory`, `dohpath`). `ech` is base64, with or without its padding (a rule can't
/// have it: a parameter holds one `=`). `None` for a value with a parameter it can't encode; the
/// parser of `$dnsrewrite` refuses such a rule.
pub fn rewrite_rdata(priority: u16, target: &str, params: &[(String, String)]) -> Option<Vec<u8>> {
    use base64::Engine as _;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use hickory_proto::rr::rdata::svcb::{
        Alpn, EchConfigList, IpHint, Mandatory, SVCB, SvcParamKey, SvcParamValue,
    };
    use hickory_proto::rr::rdata::{A, AAAA};
    use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};
    // `.` and an empty target are the root.
    let target = hickory_proto::rr::Name::from_ascii(target).ok()?;
    let mut out_params = vec![];
    for (k, v) in params.iter().take(32) {
        let (key, value) = match k.as_str() {
            "alpn" => (
                SvcParamKey::Alpn,
                SvcParamValue::Alpn(Alpn(v.split(',').map(str::to_owned).collect())),
            ),
            "no-default-alpn" => (SvcParamKey::NoDefaultAlpn, SvcParamValue::NoDefaultAlpn),
            "port" => (SvcParamKey::Port, SvcParamValue::Port(v.parse().ok()?)),
            "ipv4hint" => {
                let ips: Option<Vec<A>> = v
                    .split(',')
                    .map(|s| s.trim().parse::<Ipv4Addr>().ok().map(A))
                    .collect();
                (SvcParamKey::Ipv4Hint, SvcParamValue::Ipv4Hint(IpHint(ips?)))
            }
            "ipv6hint" => {
                let ips: Option<Vec<AAAA>> = v
                    .split(',')
                    .map(|s| s.trim().parse::<Ipv6Addr>().ok().map(AAAA))
                    .collect();
                (SvcParamKey::Ipv6Hint, SvcParamValue::Ipv6Hint(IpHint(ips?)))
            }
            "ech" => {
                let bytes = ECH_BASE64.decode(v).ok()?;
                (
                    SvcParamKey::EchConfigList,
                    SvcParamValue::EchConfigList(EchConfigList(bytes)),
                )
            }
            "dohpath" => (
                SvcParamKey::Unknown(DOHPATH),
                SvcParamValue::Unknown(Unknown(v.clone().into_bytes())),
            ),
            "mandatory" => {
                let keys: Option<Vec<SvcParamKey>> = v
                    .split(',')
                    .map(|s| match s {
                        "alpn" => Some(SvcParamKey::Alpn),
                        "no-default-alpn" => Some(SvcParamKey::NoDefaultAlpn),
                        "port" => Some(SvcParamKey::Port),
                        "ipv4hint" => Some(SvcParamKey::Ipv4Hint),
                        "ech" => Some(SvcParamKey::EchConfigList),
                        "ipv6hint" => Some(SvcParamKey::Ipv6Hint),
                        "dohpath" => Some(SvcParamKey::Unknown(DOHPATH)),
                        _ => None,
                    })
                    .collect();
                // In increasing order too (RFC 9460 §8; hickory encodes them as given), duplicates
                // kept so a repeated key is still refused.
                let mut keys = keys?;
                keys.sort();
                (SvcParamKey::Mandatory, SvcParamValue::Mandatory(Mandatory(keys)))
            }
            _ => return None,
        };
        out_params.push((key, value));
    }
    // RFC 9460 §2.2: the wire carries keys in strictly increasing numeric order, which the
    // encoder enforces. The rule's text keeps them sorted by name (`alpn ipv4hint port` is keys
    // 1 4 3), so they are put in key order here; a repeated key still fails the encoder.
    out_params.sort_by_key(|(key, _)| *key);
    let svcb = SVCB::new(priority, target, out_params);
    let mut buf = Vec::with_capacity(64);
    {
        let mut enc = BinEncoder::new(&mut buf);
        svcb.emit(&mut enc).ok()?;
    }
    rdata_facts(rtype::HTTPS, &buf)?;
    Some(buf)
}

/// The facts of uncompressed HTTPS or SVCB RDATA, such as a `$dnsrewrite` value the edge answers
/// with (a rewrite's addresses go to the firewall). `None` when hickory can't decode it, or when
/// RFC 9460 forbids its parameters. Of an AliasMode record only the structure is checked: its
/// parameters are ignored, so it has no hints.
pub fn rdata_facts(record_type: u16, rdata: &[u8]) -> Option<SvcbFacts> {
    if !matches!(record_type, rtype::SVCB | rtype::HTTPS) {
        return None;
    }
    let len = u16::try_from(rdata.len()).ok()?;
    if is_alias_rdata(rdata) {
        let target = alias(rdata).ok()?;
        return Some(SvcbFacts {
            target: (!target.as_name().is_root()).then_some(target),
            hints: Vec::new(),
        });
    }
    let mut d = BinDecoder::new(rdata);
    let svcb = match RData::read(&mut d, RecordType::from(record_type), Restrict::new(len)).ok()? {
        RData::SVCB(s) => s,
        RData::HTTPS(h) => h.0,
        _ => return None,
    };
    if !d.is_empty() || !check(&svcb, rdata) {
        return None;
    }
    let target = if svcb.target_name.is_root() {
        None
    } else {
        Some(WireName::from_hickory(&svcb.target_name).ok()?)
    };
    let hints = hints(&svcb).map(|(ip, _)| ip).collect();
    Some(SvcbFacts { target, hints })
}

/// Why received AliasMode RDATA is refused (see [`alias`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AliasError {
    /// The RDATA doesn't frame: a target name that doesn't decode, SvcParams that don't fill the
    /// RDATA exactly, or keys out of strictly increasing order (duplicates too). As for any
    /// record hickory can't decode.
    Malformed,
    /// A compressed target name (RFC 9460 §2.2), as [`check`] refuses one in ServiceMode.
    Compressed,
}

/// True when `raw`, the RDATA of an SVCB or HTTPS record, is AliasMode (priority 0).
pub(crate) fn is_alias_rdata(raw: &[u8]) -> bool {
    raw.starts_with(&[0, 0])
}

/// The target of received AliasMode RDATA (`raw`, priority 0), with its structure checked but
/// its SvcParam values left uninterpreted (RFC 9460 §2.4.2: recipients MUST ignore them): the
/// target is one uncompressed name, and the SvcParams are key/length/value triples whose keys
/// strictly increase and which fill the RDATA exactly. The target is lowercased; the root (`.`)
/// is a target too, which callers taking facts skip.
pub(crate) fn alias(raw: &[u8]) -> Result<WireName, AliasError> {
    let rest = raw.get(2..).ok_or(AliasError::Malformed)?;
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut at = 0usize;
    loop {
        let len = *rest.get(at).ok_or(AliasError::Malformed)?;
        match len {
            0 => break,
            // A pointer (two top bits set) is compression; the other non-zero top-bit
            // combinations are label types no one uses (RFC 6891 §5), which hickory refuses.
            0xC0..=0xFF => return Err(AliasError::Compressed),
            64..=0xBF => return Err(AliasError::Malformed),
            _ => {
                let label = rest
                    .get(at.saturating_add(1)..at.saturating_add(1).saturating_add(usize::from(len)))
                    .ok_or(AliasError::Malformed)?;
                labels.push(label);
                at = at.saturating_add(1).saturating_add(usize::from(len));
            }
        }
    }
    let target = WireName::from_labels(labels.iter().copied()).map_err(|_| AliasError::Malformed)?;
    let mut params = rest.get(at.saturating_add(1)..).ok_or(AliasError::Malformed)?;
    let mut last: Option<u16> = None;
    while !params.is_empty() {
        let (Some(&[k0, k1, l0, l1]), Some(tail)) = (params.get(..4), params.get(4..)) else {
            return Err(AliasError::Malformed);
        };
        let key = u16::from_be_bytes([k0, k1]);
        if last.is_some_and(|l| key <= l) {
            return Err(AliasError::Malformed);
        }
        last = Some(key);
        params = tail
            .get(usize::from(u16::from_be_bytes([l0, l1]))..)
            .ok_or(AliasError::Malformed)?;
    }
    Ok(target)
}

/// SvcParamKeys registered after RFC 9460 (IANA "Service Parameter Keys").
const DOHPATH: u16 = 7;
const OHTTP: u16 = 8;
const TLS_SUPPORTED_GROUPS: u16 = 9;

/// Checks a decoded ServiceMode SVCB/HTTPS record against RFC 9460; `raw` is its RDATA as received.
pub(crate) fn check(svcb: &SVCB, raw: &[u8]) -> bool {
    // hickory writes the target uncompressed and in its received case, and every value in its
    // wire form, so a well-formed RDATA re-encodes to exactly its received bytes.
    let mut buf = Vec::with_capacity(raw.len());
    let mut enc = BinEncoder::new(&mut buf);
    for (key, value) in &svcb.svc_params {
        if let SvcParamValue::Unknown(Unknown(data)) = value {
            let ok = match u16::from(*key) {
                DOHPATH => std::str::from_utf8(data).is_ok(),
                OHTTP => data.is_empty(),
                TLS_SUPPORTED_GROUPS => !data.is_empty() && data.len() % 2 == 0,
                _ => true,
            };
            if !ok {
                return false;
            }
        }
        match value {
            SvcParamValue::Alpn(Alpn(ids)) if ids.iter().any(String::is_empty) => return false,
            SvcParamValue::Ipv4Hint(IpHint(v)) if v.is_empty() => return false,
            SvcParamValue::Ipv6Hint(IpHint(v)) if v.is_empty() => return false,
            SvcParamValue::Mandatory(Mandatory(list)) if !mandatory_ok(list, svcb) => return false,
            _ => {}
        }
    }
    svcb.emit(&mut enc).is_ok() && buf == raw
}

/// RFC 9460 §8: the `mandatory` keys strictly increase, never name `mandatory` itself, and are
/// each in the record. hickory keeps the record's keys strictly increasing, so one merge pass over
/// both lists does it.
fn mandatory_ok(list: &[SvcParamKey], svcb: &SVCB) -> bool {
    let mut present = svcb.svc_params.iter().map(|(k, _)| u16::from(*k)).peekable();
    let mut last: Option<u16> = None;
    for k in list.iter().map(|k| u16::from(*k)) {
        if k == u16::from(SvcParamKey::Mandatory) || last.is_some_and(|l| k <= l) {
            return false;
        }
        last = Some(k);
        while present.next_if(|p| *p < k).is_some() {}
        if present.next_if_eq(&k).is_none() {
            return false;
        }
    }
    true
}

/// The hint addresses of a checked ServiceMode record, in order: `ipv4hint` then `ipv6hint`.
pub(crate) fn hints(svcb: &SVCB) -> impl Iterator<Item = (IpAddr, bool)> + '_ {
    svcb.svc_params.iter().flat_map(|(_, v)| {
        let (v4, v6): (&[hickory_proto::rr::rdata::A], &[hickory_proto::rr::rdata::AAAA]) = match v {
            SvcParamValue::Ipv4Hint(IpHint(h)) => (h.as_slice(), &[]),
            SvcParamValue::Ipv6Hint(IpHint(h)) => (&[], h.as_slice()),
            _ => (&[], &[]),
        };
        v4.iter()
            .map(|a| (IpAddr::V4(a.0), true))
            .chain(v6.iter().map(|a| (IpAddr::V6(a.0), false)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{a, aaaa, svcb as svcb_rdata};

    #[test]
    fn rewrite_rdata_facts() {
        let data = svcb_rdata(
            1,
            "pool.example",
            &[
                (1, b"\x02h2".to_vec()),
                (4, a("192.0.2.1")),
                (6, aaaa("::ffff:192.0.2.2")),
            ],
        );
        let f = rdata_facts(rtype::HTTPS, &data).unwrap();
        assert_eq!(f.target.unwrap().log_text(), "pool.example");
        assert_eq!(f.hints.len(), 2);
        assert_eq!(f.hints[1], "::ffff:192.0.2.2".parse::<IpAddr>().unwrap());
        let f = rdata_facts(rtype::SVCB, &svcb_rdata(0, ".", &[])).unwrap();
        assert!(f.target.is_none() && f.hints.is_empty());
        assert!(rdata_facts(rtype::HTTPS, &svcb_rdata(1, ".", &[(4, vec![])])).is_none());
        assert!(rdata_facts(rtype::HTTPS, &[0, 1]).is_none());
        assert!(rdata_facts(rtype::A, &[1, 2, 3, 4]).is_none());
    }

    #[test]
    fn rewrite_rdata_takes_every_parameter() {
        let p = |v: &[(&str, &str)]| {
            v.iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect::<Vec<_>>()
        };
        let all = [
            (
                "mandatory",
                "alpn,no-default-alpn,port,ipv4hint,ech,ipv6hint,dohpath",
            ),
            ("alpn", "h2"),
            ("no-default-alpn", ""),
            ("port", "443"),
            ("ipv4hint", "192.0.2.1"),
            ("ech", "AAEC"),
            ("ipv6hint", "2001:db8::1"),
            ("dohpath", "/dns-query{?dns}"),
        ];
        let want = svcb_rdata(
            1,
            "pool.example",
            &[
                (0, vec![0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7]),
                (1, b"\x02h2".to_vec()),
                (2, vec![]),
                (3, vec![1, 187]),
                (4, a("192.0.2.1")),
                (5, vec![0, 1, 2]),
                (6, aaaa("2001:db8::1")),
                (7, b"/dns-query{?dns}".to_vec()),
            ],
        );
        assert_eq!(rewrite_rdata(1, "pool.example.", &p(&all)), Some(want));
        // An ECH config of any length, padded or not.
        for ech in ["AQIDBA", "AQIDBA=="] {
            let want = svcb_rdata(1, ".", &[(5, vec![1, 2, 3, 4])]);
            assert_eq!(rewrite_rdata(1, ".", &p(&[("ech", ech)])), Some(want), "{ech}");
        }
        for (k, v) in [("foo", "bar"), ("ech", "A"), ("port", "x"), ("mandatory", "foo")] {
            assert_eq!(rewrite_rdata(1, ".", &p(&[(k, v)])), None, "{k}={v}");
        }
        // An alias (priority 0) has a target but no hints: its parameters are ignored.
        let alias = rewrite_rdata(0, "pool.example", &p(&[("ipv4hint", "192.0.2.1")])).unwrap();
        let f = rdata_facts(rtype::HTTPS, &alias).unwrap();
        assert_eq!(f.target.unwrap().log_text(), "pool.example");
        assert!(f.hints.is_empty());
        // No target and `.` are both the root.
        for target in ["", "."] {
            assert_eq!(rewrite_rdata(1, target, &[]), Some(vec![0, 1, 0]), "{target:?}");
        }
    }
}
