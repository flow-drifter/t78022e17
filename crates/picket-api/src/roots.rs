//! Mozilla's roots as Picket trusts them (#73): the public roots every consumer uses without a
//! trust store, or beside one whose `mozilla_roots` is on. Core and edges read this one list.
//!
//! They are Mozilla's CA bundle, compiled in through `webpki-roots`; the OS trust store is not
//! used. Less [`DISTRUSTED`]: when Mozilla partially distrusts a root, Firefox still accepts
//! certificates issued before a cutoff (CCADB's "Distrust for TLS After Date") and rejects later
//! ones. webpki can't express a cutoff, so `webpki-roots` keeps such a root until 398 days after
//! the date (rustls/webpki-roots#84), and until then would accept certificates Firefox rejects.
//! Picket drops those roots itself, which is stricter than Firefox: certificates issued before
//! the date are rejected too. An admin who still needs such a root adds it to a trust store.
//!
//! Entries are added by hand when Mozilla sets a date: a daily check opens an issue then
//! (`tools/dependency-health/roots.py`, which reads this list as text). A test fails once
//! `webpki-roots` no longer holds a listed root, so the entry goes in the bump that drops it.

use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, TrustAnchor, pem::PemObject};
use sha2::{Digest, Sha256};

use crate::edge_limits::TRUST_STORE_CERTS;

/// A Mozilla root with a TLS distrust-after date, matched on its public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Distrusted {
    /// The root's label in Mozilla's store.
    pub name: &'static str,
    /// SHA-256 of its DER `SubjectPublicKeyInfo`, lowercase hex.
    pub spki_sha256: &'static str,
    /// CCADB's "Distrust for TLS After Date".
    pub distrust_after: &'static str,
}

/// The roots CCADB gives a TLS distrust-after date that `webpki-roots` still holds (module docs).
pub const DISTRUSTED: &[Distrusted] = &[
    // Certificate SHA-256 25:30:CC:8E:98:32:15:02:BA:D9:6F:9B:1F:BA:1B:09:9E:2D:29:9E:0F:45:48:BB:91:4F:36:3B:C0:D4:53:1F
    Distrusted {
        name: "Izenpe.com",
        spki_sha256: "952c2039c0243eb515dd73d83fc3643184874feb0862a9837731ed9b4742e17a",
        distrust_after: "2026-04-15",
    },
    // Certificate SHA-256 57:DE:05:83:EF:D2:B2:6E:03:61:DA:99:DA:9D:F4:64:8D:EF:7E:E8:44:1C:3B:72:8A:FA:9B:CD:E0:F9:B2:6A
    Distrusted {
        name: "Autoridad de Certificacion Firmaprofesional CIF A62634068",
        spki_sha256: "3b0d73b4be4a854adc3e51d7ef9fa48aefbb2cdd824d67bdc7d7d09a2abc2d43",
        distrust_after: "2026-08-06",
    },
    // Certificate SHA-256 40:F6:AF:03:46:A9:9A:A1:CD:1D:55:5A:4E:9C:CE:62:C7:F9:63:46:03:EE:40:66:15:83:3D:C8:C8:D0:03:67
    Distrusted {
        name: "emSign Root CA - G1",
        spki_sha256: "376a1a7082a593dccc20d561d119e9ab8d30f11cc321d0a37fa41f0df284e01c",
        distrust_after: "2026-11-16",
    },
];

/// SHA-256 of a trust anchor's DER `SubjectPublicKeyInfo`, lowercase hex. `TrustAnchor` keeps the
/// field's contents without its outer `SEQUENCE` header, which this puts back, so the hash is the
/// usual SPKI hash (`openssl x509 -pubkey | openssl pkey -pubin -outform der | sha256sum`).
pub fn spki_sha256(anchor: &TrustAnchor<'_>) -> String {
    let body: &[u8] = anchor.subject_public_key_info.as_ref();
    let mut der = Vec::with_capacity(body.len() + 6);
    der.push(0x30);
    // DER length: short form below 128, else 0x80 | the count of length bytes, then them.
    match u8::try_from(body.len()) {
        Ok(n) if n < 0x80 => der.push(n),
        _ => {
            let bytes = body.len().to_be_bytes();
            let len = bytes
                .iter()
                .skip_while(|b| **b == 0)
                .copied()
                .collect::<Vec<u8>>();
            der.push(0x80 | u8::try_from(len.len()).unwrap_or(0));
            der.extend_from_slice(&len);
        }
    }
    der.extend_from_slice(body);
    let digest = Sha256::digest(&der);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// True when `anchor` is one of [`DISTRUSTED`].
pub fn is_distrusted(anchor: &TrustAnchor<'_>) -> bool {
    let h = spki_sha256(anchor);
    DISTRUSTED.iter().any(|d| d.spki_sha256 == h)
}

/// [`mozilla`]'s anchors, filtered once (a client is built per DoT query on core).
static MOZILLA: std::sync::LazyLock<Vec<TrustAnchor<'static>>> = std::sync::LazyLock::new(|| {
    webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .filter(|a| !is_distrusted(a))
        .cloned()
        .collect()
});

/// Mozilla's roots as Picket trusts them: `webpki-roots` less [`DISTRUSTED`].
pub fn mozilla() -> impl Iterator<Item = TrustAnchor<'static>> {
    MOZILLA.iter().cloned()
}

/// Why a trust store can't be used. Its text names the store as the caller calls it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreError(String);

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StoreError {}

/// The root certificates of a trust store: those in `pem`, alone or beside [`mozilla`]'s as the store's
/// `mozilla_roots` says (#73), or [`mozilla`]'s without a store. `extra` (DER; tests add a local CA)
/// goes wherever Mozilla's roots do, and `what` names the store in an error.
///
/// Only a store that adds Mozilla's roots may hold no certificate, and then no text either: an empty
/// or unreadable store never falls back to the public roots. A store with more than
/// [`TRUST_STORE_CERTS`] certificates is refused, as when core saves it.
pub fn store(
    pem: Option<&str>,
    mozilla_roots: bool,
    extra: &[Vec<u8>],
    what: &str,
) -> Result<RootCertStore, StoreError> {
    let err = |e: &dyn std::fmt::Display| StoreError(format!("{what}: {e}"));
    let mut roots = RootCertStore::empty();
    if pem.is_none() || mozilla_roots {
        roots.extend(mozilla());
        for der in extra {
            roots
                .add(CertificateDer::from_slice(der))
                .map_err(|e| StoreError(format!("bad extra root: {e}")))?;
        }
    }
    let Some(pem) = pem else {
        return Ok(roots);
    };
    let public = roots.len();
    for c in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        if roots.len() - public == TRUST_STORE_CERTS {
            return Err(err(&format!("more than {TRUST_STORE_CERTS} certificates")));
        }
        roots.add(c.map_err(|e| err(&e))?).map_err(|e| err(&e))?;
    }
    if roots.len() == public && !(mozilla_roots && pem.trim().is_empty()) {
        return Err(StoreError(format!("{what} holds no certificate")));
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each listed root is still in `webpki-roots` (else its entry goes in the bump that dropped
    /// it), once, and nothing else is left out.
    #[test]
    fn every_distrusted_root_is_still_shipped_and_left_out() {
        for d in DISTRUSTED {
            let found = webpki_roots::TLS_SERVER_ROOTS
                .iter()
                .filter(|a| spki_sha256(a) == d.spki_sha256)
                .count();
            assert_eq!(
                found, 1,
                "{:?} isn't in webpki-roots any more: remove its DISTRUSTED entry",
                d.name
            );
            assert!(jiff::civil::Date::strptime("%Y-%m-%d", d.distrust_after).is_ok());
        }
        assert_eq!(
            mozilla().count(),
            webpki_roots::TLS_SERVER_ROOTS.len() - DISTRUSTED.len()
        );
        assert!(mozilla().all(|a| !is_distrusted(&a)));
    }

    /// The hash is the usual SPKI hash: the outer header is put back, short and long form.
    #[test]
    fn spki_hash_rebuilds_the_outer_sequence() {
        let short = TrustAnchor {
            subject: rustls_pki_types::Der::from_slice(b""),
            subject_public_key_info: rustls_pki_types::Der::from_slice(&[1, 2, 3]),
            name_constraints: None,
        };
        let want: String = Sha256::digest([0x30, 3, 1, 2, 3])
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(spki_sha256(&short), want);
        let body = vec![7u8; 300];
        let long = TrustAnchor {
            subject: rustls_pki_types::Der::from_slice(b""),
            subject_public_key_info: rustls_pki_types::Der::from_slice(&body),
            name_constraints: None,
        };
        let mut der = vec![0x30, 0x82, 0x01, 0x2c];
        der.extend_from_slice(&body);
        let want: String = Sha256::digest(&der).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(spki_sha256(&long), want);
    }
}
