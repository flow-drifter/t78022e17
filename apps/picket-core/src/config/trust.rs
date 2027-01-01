//! Named trust stores (#11, decision record 0220): PEM certificates that are roots for whatever
//! names the store. An upstream (DoT, DoH), a feed provider's downloads, a lookup provider's
//! HTTPS requests and an HTTPS proxy's own certificate reference a store by id; no store means
//! the public roots (Mozilla's list as Picket trusts it, `picket_api::roots`).
//!
//! **Mozilla's roots** (#73): a store's `mozilla_roots`, on by default, adds them to its
//! certificates; off, its certificates are the only roots. The setting is the store's, so it
//! applies to every consumer; one that needs the other policy names a second store. A store with
//! it on may hold no certificate; one with it off must hold at least one. Edges get the flag
//! beside the store's PEM, never the Mozilla bundle as PEM (it would exceed
//! `TRUST_STORE_CERTS`, and edges have the roots compiled in). `TRUST_STORE_CERTS` counts the
//! store's own certificates only, and expiry alerts cover them only.
//!
//! A store holds trust anchors only. [`parse`] reads every PEM section and refuses anything but
//! `CERTIFICATE` blocks, so a private key or other text pasted with the certificates is never
//! stored, exported or sent to an edge. Each certificate must parse as X.509 and be accepted as a
//! root by rustls; the CA flag isn't required (a self-signed server certificate is a valid
//! anchor).
//!
//! References resolve on core ([`roots_of`]): edges and core's clients receive the PEM itself and
//! the flag, so an edit of a store's certificates or its `mozilla_roots` changes every consumer's
//! effective configuration (rendered edge configs, the published [`super::shared::Refs`], lookup
//! and feed clients).

use base64::Engine as _;
use picket_api::edge_limits;
use rustls_pki_types::CertificateDer;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::model::Model;

/// Trust stores in one configuration.
pub const MAX_STORES: usize = 64;

/// A certificate expiring within this many days gets a warning.
pub const EXPIRY_WARNING_DAYS: i64 = 30;

/// One certificate of a store, as the UI shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CertificateSummary {
    /// The subject's distinguished name.
    pub subject: String,
    /// The issuer's distinguished name (the subject again for a self-signed certificate).
    pub issuer: String,
    /// Valid from (RFC 3339).
    pub not_before: String,
    /// Valid until (RFC 3339).
    pub not_after: String,
    /// Whether the certificate says it is a CA (informational: not required).
    pub ca: bool,
}

/// One parsed certificate: its DER and summary.
#[derive(Clone, Debug)]
pub struct Parsed {
    pub der: CertificateDer<'static>,
    pub summary: CertificateSummary,
    /// `not_after` as a Unix timestamp.
    pub not_after: i64,
}

/// The certificates written out again as plain PEM (64-character base64 lines, no indentation or
/// stray whitespace): what core stores, so every reader (rustls-pemfile on core and on edges)
/// takes exactly what validation took.
pub fn canonical(certs: &[Parsed]) -> String {
    use base64::Engine as _;
    let mut out = String::new();
    for c in certs {
        let b64 = base64::engine::general_purpose::STANDARD.encode(c.der.as_ref());
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(&String::from_utf8_lossy(chunk));
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
    }
    out
}

/// A store's PEM as core keeps it: [`canonical`] when it parses, else as given (validation
/// reports why).
pub fn normalized(pem: &str) -> String {
    parse(pem)
        .map(|c| canonical(&c))
        .unwrap_or_else(|_| pem.to_string())
}

/// The longest PEM label quoted in an error (labels come from pasted text).
const MAX_LABEL: usize = 40;

/// Reads a store's PEM (module docs): `CERTIFICATE` blocks and whitespace only, 0 to
/// [`edge_limits::TRUST_STORE_CERTS`] certificates, at most [`edge_limits::TRUST_STORE_BYTES`]
/// (whether none is enough is the store's `mozilla_roots`: [`check`]). An error never quotes the
/// pasted content beyond a block's label.
pub fn parse(pem: &str) -> Result<Vec<Parsed>, String> {
    if pem.len() > edge_limits::TRUST_STORE_BYTES {
        return Err(format!(
            "the certificates are {} bytes; a trust store holds at most {} KiB",
            pem.len(),
            edge_limits::TRUST_STORE_BYTES / 1024
        ));
    }
    let mut out = Vec::new();
    // The base64 body of the block being read, and the line it started on.
    let mut open: Option<(usize, String)> = None;
    for (i, raw) in pem.split('\n').enumerate() {
        let n = i + 1;
        let line = raw.trim();
        match open.as_mut() {
            None if line.is_empty() => {}
            None => match line
                .strip_prefix("-----BEGIN ")
                .and_then(|l| l.strip_suffix("-----"))
            {
                Some("CERTIFICATE") => open = Some((n, String::new())),
                // All of it in one line: the rest may be a key, so nothing of it is quoted.
                Some(label) if label.contains("-----") => {
                    return Err(format!(
                        "line {n}: a whole block on one line; paste only certificates, with their BEGIN and END lines on lines of their own (never a key)"
                    ));
                }
                Some(label) => {
                    return Err(format!(
                        "line {n}: a {} block; a trust store holds CERTIFICATE blocks only (never a key)",
                        quoted_label(label)
                    ));
                }
                None => {
                    return Err(format!(
                        "line {n}: text outside a certificate block; paste only -----BEGIN CERTIFICATE----- blocks"
                    ));
                }
            },
            Some((start, body)) => {
                if line == "-----END CERTIFICATE-----" {
                    let der = base64::engine::general_purpose::STANDARD
                        .decode(body.as_bytes())
                        .map_err(|_| {
                            format!("the certificate starting on line {start} isn't valid base64")
                        })?;
                    out.push(certificate(der, out.len() + 1, *start)?);
                    if out.len() > edge_limits::TRUST_STORE_CERTS {
                        return Err(format!(
                            "more than {} certificates; a trust store holds at most {}",
                            edge_limits::TRUST_STORE_CERTS,
                            edge_limits::TRUST_STORE_CERTS
                        ));
                    }
                    open = None;
                } else if line.starts_with("-----") {
                    return Err(format!(
                        "line {n}: the certificate starting on line {start} isn't closed by -----END CERTIFICATE-----"
                    ));
                } else {
                    body.extend(line.chars().filter(|c| !c.is_whitespace()));
                }
            }
        }
    }
    if let Some((start, _)) = open {
        return Err(format!(
            "the certificate starting on line {start} isn't closed by -----END CERTIFICATE-----"
        ));
    }
    Ok(out)
}

/// Reads a store's PEM as [`parse`] does, and refuses one with no certificate unless
/// `mozilla_roots` is on (module docs).
pub fn check(pem: &str, mozilla_roots: bool) -> Result<Vec<Parsed>, String> {
    let certs = parse(pem)?;
    if certs.is_empty() && !mozilla_roots {
        return Err(
            "no certificate: paste one or more -----BEGIN CERTIFICATE----- blocks, or trust Mozilla's roots too"
                .into(),
        );
    }
    Ok(certs)
}

/// A block's label for an error: printable ASCII, cut short.
fn quoted_label(label: &str) -> String {
    let clean: String = label
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(MAX_LABEL)
        .collect();
    format!("{clean:?}")
}

/// Checks one certificate's DER: X.509 that rustls accepts as a root.
fn certificate(der: Vec<u8>, index: usize, line: usize) -> Result<Parsed, String> {
    let what = || format!("certificate {index} (line {line})");
    let summary;
    let not_after;
    {
        let (rest, cert) = x509_parser::parse_x509_certificate(&der)
            .map_err(|_| format!("{} isn't an X.509 certificate", what()))?;
        if !rest.is_empty() {
            return Err(format!("{} has trailing bytes after the certificate", what()));
        }
        let validity = cert.validity();
        not_after = validity.not_after.timestamp();
        summary = CertificateSummary {
            subject: cut(&cert.subject().to_string()),
            issuer: cut(&cert.issuer().to_string()),
            not_before: stamp(validity.not_before.timestamp()),
            not_after: stamp(not_after),
            ca: cert.is_ca(),
        };
    }
    let der = CertificateDer::from(der);
    rustls::RootCertStore::empty()
        .add(der.clone())
        .map_err(|e| format!("{} isn't usable as a root: {e}", what()))?;
    Ok(Parsed {
        der,
        summary,
        not_after,
    })
}

/// A distinguished name, bounded for the UI.
fn cut(s: &str) -> String {
    crate::util::sanitize_for_message(s, 256)
}

/// A certificate's date. From civil time: a root may run to 9999-12-31T23:59:59Z, as the LAN CA's do, past the
/// latest instant a [`jiff::Timestamp`] holds.
fn stamp(unix: i64) -> String {
    jiff::civil::date(1970, 1, 1)
        .at(0, 0, 0, 0)
        .checked_add(jiff::SignedDuration::from_secs(unix))
        .map(|t| format!("{t}Z"))
        .unwrap_or_else(|_| unix.to_string())
}

/// Each certificate of `pem`, or none when it doesn't parse (the UI's view of a stored store).
pub fn summaries(pem: &str) -> Vec<CertificateSummary> {
    parse(pem)
        .map(|v| v.into_iter().map(|p| p.summary).collect())
        .unwrap_or_default()
}

/// What a `trust_store` reference resolves to (module docs): the certificates a consumer
/// receives and whether Mozilla's roots are trusted beside them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Roots {
    /// The store's PEM; `None`: Mozilla's roots alone.
    pub pem: Option<String>,
    /// With `pem`: Mozilla's roots too.
    pub mozilla_roots: bool,
}

impl Roots {
    /// A store as a consumer runs it: its PEM and flag, or Mozilla's roots alone (`pem: None`)
    /// for a store that adds them and holds no certificate. `None` for a store that is gone: then
    /// nothing is trusted (`pem: ""` without Mozilla's roots).
    pub fn of_store(pem: Option<&str>, mozilla_roots: bool) -> Self {
        match pem {
            None => Self {
                pem: Some(String::new()),
                mozilla_roots: false,
            },
            Some(p) if mozilla_roots && p.trim().is_empty() => Self::default(),
            Some(p) => Self {
                pem: Some(p.to_string()),
                mozilla_roots,
            },
        }
    }
}

/// What an upstream's, provider's or proxy's `trust_store` reference resolves to: Mozilla's roots
/// alone with no reference, else the store as [`Roots::of_store`] gives it. A store that doesn't
/// exist (validation names it) resolves to no certificate at all, so a client built from it
/// trusts nothing: core never falls back to the public roots behind the admin's back.
pub fn roots_of(m: &Model, id: Option<&str>) -> Roots {
    let Some(id) = id else {
        return Roots::default();
    };
    let store = m.trust_stores.get(id);
    Roots::of_store(
        store.map(|s| s.pem.as_str()),
        store.is_some_and(|s| s.mozilla_roots),
    )
}

// ---------------------------------------------------------------------------------------------
// Expiry alerts (core.md §9: `trust_store_certificate_expiring`, `trust_store_certificate_expired`)

/// A certificate in a used store that expires within [`EXPIRY_WARNING_DAYS`].
pub const EXPIRING_KIND: &str = "trust_store_certificate_expiring";
/// A certificate in a used store that has expired.
pub const EXPIRED_KIND: &str = "trust_store_certificate_expired";

/// A certificate's identity: the SHA-256 of its DER, `SHA256:` and hex.
pub fn fingerprint(der: &[u8]) -> String {
    use sha2::Digest as _;
    format!("SHA256:{}", hex::encode(sha2::Sha256::digest(der)))
}

/// The alerts `m` calls for at `now` (a pure function of the configuration and the time): one
/// per certificate of each store something uses that has expired or expires within 30 days,
/// keyed by store and certificate fingerprint. An unused store calls for none; a store whose
/// certificates don't read is a configuration error, not an alert.
pub fn expiry_alerts(m: &Model, now: jiff::Timestamp) -> Vec<crate::alerts::RaiseSpec> {
    expiry_alerts_with_controllers(m, &[], now)
}

/// Like [`expiry_alerts`], also counting UniFi controllers whose `trust_store` names a store so a
/// certificate used only by a UniFi controller raises the normal expiry warning and expired alert.
pub fn expiry_alerts_with_controllers(
    m: &Model,
    controllers: &[crate::unifi::Controller],
    now: jiff::Timestamp,
) -> Vec<crate::alerts::RaiseSpec> {
    use crate::alerts::{RaiseSpec, Severity};
    let now = now.as_second();
    let soon = now.saturating_add(EXPIRY_WARNING_DAYS * 86_400);
    let mut out = Vec::new();
    for (id, store) in &m.trust_stores {
        let mut users: Vec<serde_json::Value> = super::refs::of(m, super::model::EntityKind::TrustStore, id)
            .used_by
            .iter()
            .map(|u| serde_json::json!({"kind": u.kind, "id": u.id, "name": u.name}))
            .collect();
        for c in controllers
            .iter()
            .filter(|c| c.trust_store.as_deref() == Some(id.as_str()))
        {
            let name = m.edges.get(&c.edge).map(|e| e.name.as_str());
            users.push(serde_json::json!({
                "kind": "unifi_controller",
                "id": c.edge,
                "name": name,
            }));
        }
        if users.is_empty() {
            continue;
        }
        let Ok(certs) = parse(&store.pem) else { continue };
        for c in &certs {
            let (kind, severity, verb) = if c.not_after <= now {
                (EXPIRED_KIND, Severity::Critical, "expired")
            } else if c.not_after <= soon {
                (EXPIRING_KIND, Severity::Warning, "expires")
            } else {
                continue;
            };
            let fp = fingerprint(c.der.as_ref());
            let day = c.summary.not_after.get(..10).unwrap_or(&c.summary.not_after);
            out.push(RaiseSpec::new(
                kind,
                severity,
                format!("{kind}:{id}:{fp}"),
                format!(
                    "Trust store {}: certificate {} {verb} on {day}",
                    store.name, c.summary.subject
                ),
                serde_json::json!({
                    "trust_store": id,
                    "trust_store_name": store.name,
                    "subject": c.summary.subject,
                    "issuer": c.summary.issuer,
                    "not_after": c.summary.not_after,
                    "fingerprint": fp,
                    "used_by": users,
                }),
            ));
        }
    }
    out
}

/// Brings the open expiry alerts in line with [`expiry_alerts`], in `tx`: raises the new ones
/// (and reopens one resolved by hand while its certificate still calls for it), refreshes the
/// details of open ones whose store, subject or consumers changed, and resolves the open ones,
/// and those resolved by hand, that nothing calls for any more (the certificate replaced, the
/// store deleted or unused, or an expiring certificate now expired).
pub fn reconcile_in(
    tx: &rusqlite::Transaction<'_>,
    alerts: &crate::alerts::Alerts,
    m: &Model,
    now: jiff::Timestamp,
    ch: &mut crate::alerts::Changes,
) -> rusqlite::Result<()> {
    use std::collections::BTreeMap;
    let controllers = crate::unifi::store::controllers(tx)?;
    let wanted: BTreeMap<String, crate::alerts::RaiseSpec> =
        expiry_alerts_with_controllers(m, &controllers, now)
            .into_iter()
            .map(|s| (s.dedupe_key.clone(), s))
            .collect();
    // Key → details while open, `None` when resolved by hand (settled once nothing calls for it).
    let unsettled: BTreeMap<String, Option<serde_json::Value>> = {
        let mut st = tx.prepare(
            "SELECT dedupe_key, details_json, state = 'open' FROM alerts
             WHERE (state = 'open' OR resolved_by_hand = 1) AND kind IN (?1, ?2)",
        )?;
        st.query_map([EXPIRING_KIND, EXPIRED_KIND], |r| {
            let details = r
                .get::<_, Option<String>>(1)?
                .and_then(|d| serde_json::from_str(&d).ok())
                .unwrap_or(serde_json::Value::Null);
            Ok((r.get::<_, String>(0)?, r.get::<_, bool>(2)?.then_some(details)))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    for (key, spec) in &wanted {
        match unsettled.get(key).and_then(Option::as_ref) {
            Some(details) if *details == spec.details => {}
            Some(_) => {
                alerts.update_summary_in(tx, key, &spec.title, &spec.details, ch)?;
            }
            None => {
                alerts.raise_in(tx, spec, ch)?;
            }
        }
    }
    let cleared = serde_json::json!({"cleared": crate::util::ts(&now)});
    for key in unsettled.keys().filter(|k| !wanted.contains_key(*k)) {
        alerts.resolve_in(tx, key, Some(&cleared), ch)?;
    }
    Ok(())
}

/// Checks the expiry alerts against the configuration now (core's wall clock).
pub async fn check_expiry(state: &crate::state::AppState) -> crate::error::CoreResult<()> {
    let m = state.config.model().await?;
    let now = state.clock.now();
    let alerts = state.alerts.clone();
    let ch = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut ch = crate::alerts::Changes::default();
            reconcile_in(&tx, &alerts, &m, now, &mut ch)?;
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, crate::error::CoreError>(ch)
        })
        .await?;
    state.alerts.announce(ch);
    Ok(())
}

/// How often the expiry alerts are checked without a configuration change.
pub const EXPIRY_CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(86_400);

/// Checks the expiry alerts when core starts, after each configuration change (a store edited,
/// deleted or no longer used resolves its alerts at once) and daily (a certificate's time comes).
pub fn spawn_expiry_watch(state: crate::state::SharedState) {
    tokio::spawn(async move {
        let mut changes = state.config.subscribe();
        let mut daily = tokio::time::interval(EXPIRY_CHECK_EVERY);
        daily.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => return,
                _ = daily.tick() => {}
                changed = changes.changed() => if changed.is_err() { return },
            }
            if let Err(e) = check_expiry(&state).await {
                tracing::warn!(error = %e, "checking trust store certificates' expiry failed");
            }
        }
    });
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A self-signed certificate valid for `days` from now (negative: expired), as PEM.
    pub(crate) fn cert_pem(name: &str, days: i64) -> String {
        let mut params = rcgen::CertificateParams::new(vec![format!("{name}.example")]).unwrap();
        let since = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let now = rcgen::date_time_ymd(1970, 1, 1) + since;
        params.not_before = now - std::time::Duration::from_secs(86_400 * 400);
        params.not_after = if days >= 0 {
            now + std::time::Duration::from_secs(86_400 * days.unsigned_abs())
        } else {
            now - std::time::Duration::from_secs(86_400 * days.unsigned_abs())
        };
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().pem()
    }

    /// The end of a LAN CA root is shown as a date, not as a number the console can't read.
    #[test]
    fn a_root_without_an_end_has_a_date() {
        let ca = crate::lanca::LanCa::generate(&["home.arpa".into()], "t").unwrap();
        let shown = &summaries(&ca.cert_pem)[0];
        assert_eq!(shown.not_before, "2026-01-01T00:00:00Z");
        assert_eq!(shown.not_after, "9999-12-31T23:59:59Z");
    }

    #[test]
    fn certificates_parse_with_their_summaries() {
        let pem = format!("\n{}\r\n  {}", cert_pem("a", 365), cert_pem("b", 10));
        let parsed = parse(&pem).unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(parsed[0].summary.subject.contains("rcgen") || !parsed[0].summary.subject.is_empty());
        assert!(parsed[0].summary.ca);
        assert!(parsed[1].not_after > parsed[0].not_after - 400 * 86_400);
        assert_eq!(summaries(&pem).len(), 2);
    }

    /// An indented certificate validation accepts is stored as plain PEM, which the runtime's
    /// PEM reader (rustls-pemfile, as core's and the edges' clients read a store) takes in full.
    #[test]
    fn stored_pem_is_what_the_runtime_reads() {
        let indented: String = cert_pem("a", 365).lines().map(|l| format!("    {l}\n")).collect();
        assert_eq!(parse(&indented).unwrap().len(), 1);
        let stored = normalized(&indented);
        use rustls_pki_types::pem::PemObject as _;
        let read: Vec<_> = rustls_pki_types::CertificateDer::pem_slice_iter(stored.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].as_ref(), parse(&indented).unwrap()[0].der.as_ref());
        assert_eq!(normalized("not pem"), "not pem", "left for validation to report");
    }

    #[test]
    fn keys_other_blocks_and_stray_text_are_refused() {
        let cert = cert_pem("a", 365);
        let key = rcgen::KeyPair::generate().unwrap().serialize_pem();
        let e = parse(&format!("{cert}{key}")).unwrap_err();
        assert!(
            e.contains("PRIVATE KEY") && e.contains("CERTIFICATE blocks only"),
            "{e}"
        );
        // The key's body never appears in the error.
        let body_line = key.lines().nth(1).unwrap();
        assert!(!e.contains(body_line));
        // Nor the start of it, where the key was pasted as one line.
        let e = parse(&format!("{cert}{}", key.replace('\n', ""))).unwrap_err();
        assert!(
            e.contains("a whole block on one line") && !e.contains("PRIVATE"),
            "{e}"
        );
        let e = parse(&format!("{cert}trailing junk\n")).unwrap_err();
        assert!(e.contains("text outside a certificate block"), "{e}");
        let e = parse(&format!("Subject: x\n{cert}")).unwrap_err();
        assert!(e.contains("line 1"), "{e}");
        // A block left open, a broken body, nothing at all.
        let open = cert.trim_end().trim_end_matches("-----END CERTIFICATE-----");
        assert!(parse(open).unwrap_err().contains("isn't closed"));
        assert!(
            parse("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")
                .unwrap_err()
                .contains("base64")
        );
        assert!(
            parse("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
                .unwrap_err()
                .contains("X.509")
        );
        // Nothing at all reads as no certificate; whether that is enough is the store's (`check`).
        assert!(parse("  \n\n").unwrap().is_empty());
        assert!(check("  \n\n", false).unwrap_err().contains("no certificate"));
    }

    #[test]
    fn bounds_hold() {
        let cert = cert_pem("a", 365);
        let big = cert.repeat(edge_limits::TRUST_STORE_BYTES / cert.len() + 1);
        assert!(parse(&big).unwrap_err().contains("KiB"));
        assert!(parse(&cert.repeat(3)).is_ok());
    }

    /// Expiry alerts (core.md §9): one per certificate of a used store that has expired (critical)
    /// or expires within 30 days (warning), keyed by store and fingerprint, naming the store, the
    /// certificate and what uses the store; an unused store and a certificate far from its expiry
    /// call for none.
    #[test]
    fn expiry_alerts_follow_the_certificates_and_their_users() {
        use super::super::model::{TrustStoreDef, UpstreamDef};
        let mut m = Model::default();
        let (soon, expired, fine) = (cert_pem("soon", 10), cert_pem("old", -1), cert_pem("fine", 365));
        m.trust_stores.insert(
            "lan".into(),
            TrustStoreDef {
                id: "lan".into(),
                name: "LAN CA".into(),
                pem: format!("{soon}{expired}{fine}"),
                mozilla_roots: true,
                certificates: vec![],
            },
        );
        let now = jiff::Timestamp::now();
        assert!(
            expiry_alerts(&m, now).is_empty(),
            "an unused store raises nothing"
        );
        m.upstreams.insert(
            "dot".into(),
            UpstreamDef {
                id: "dot".into(),
                name: "LAN DoT".into(),
                trust_store: Some("lan".into()),
                ..Default::default()
            },
        );
        let alerts = expiry_alerts(&m, now);
        assert_eq!(alerts.len(), 2, "{alerts:?}");
        let by = |kind: &str| alerts.iter().find(|a| a.kind == kind).unwrap();
        let warn = by(EXPIRING_KIND);
        assert_eq!(warn.severity, crate::alerts::Severity::Warning);
        let soon_fp = fingerprint(parse(&soon).unwrap()[0].der.as_ref());
        assert_eq!(warn.dedupe_key, format!("{EXPIRING_KIND}:lan:{soon_fp}"));
        assert!(
            warn.title.contains("LAN CA") && warn.title.contains("expires on"),
            "{}",
            warn.title
        );
        assert_eq!(warn.details["trust_store"], "lan");
        assert_eq!(warn.details["used_by"][0]["kind"], "upstream");
        assert_eq!(warn.details["used_by"][0]["id"], "dot");
        assert_eq!(warn.details["used_by"][0]["name"], "LAN DoT");
        assert!(warn.details["subject"].as_str().is_some());
        let crit = by(EXPIRED_KIND);
        assert_eq!(crit.severity, crate::alerts::Severity::Critical);
        assert!(crit.title.contains("expired on"), "{}", crit.title);
        // Later on, the certificate that expires soon has expired.
        let later = now
            .checked_add(jiff::SignedDuration::from_hours(24 * 11))
            .unwrap();
        let alerts = expiry_alerts(&m, later);
        assert_eq!(alerts.iter().filter(|a| a.kind == EXPIRED_KIND).count(), 2);
        assert!(!alerts.iter().any(|a| a.kind == EXPIRING_KIND));
    }

    /// #73: a reference resolves to the store's PEM and flag; a store that adds Mozilla's roots
    /// and holds no certificate is Mozilla's roots alone; a store that is gone trusts nothing.
    #[test]
    fn references_resolve_to_the_pem_or_to_nothing_trusted() {
        let mut m = Model::default();
        let store = |id: &str, pem: &str, mozilla_roots: bool| super::super::model::TrustStoreDef {
            id: id.into(),
            name: id.into(),
            pem: pem.into(),
            mozilla_roots,
            certificates: vec![],
        };
        m.trust_stores.insert("lan".into(), store("lan", "PEM", false));
        m.trust_stores.insert("plus".into(), store("plus", "PEM", true));
        m.trust_stores.insert("public".into(), store("public", "", true));
        let r = |pem: Option<&str>, mozilla_roots| Roots {
            pem: pem.map(str::to_string),
            mozilla_roots,
        };
        assert_eq!(roots_of(&m, None), r(None, false));
        assert_eq!(roots_of(&m, Some("lan")), r(Some("PEM"), false));
        assert_eq!(roots_of(&m, Some("plus")), r(Some("PEM"), true));
        assert_eq!(
            roots_of(&m, Some("public")),
            r(None, false),
            "Mozilla's roots alone"
        );
        assert_eq!(roots_of(&m, Some("gone")), r(Some(""), false), "nothing trusted");
    }

    /// #73: a store may hold no certificate only while it adds Mozilla's roots.
    #[test]
    fn an_empty_store_needs_the_mozilla_roots() {
        assert!(check("", true).unwrap().is_empty());
        assert!(check("\n  \n", true).unwrap().is_empty());
        assert!(check("", false).unwrap_err().contains("no certificate"));
        let one = cert_pem("one", 30);
        assert_eq!(check(&one, false).unwrap().len(), 1);
        assert_eq!(check(&one, true).unwrap().len(), 1);
    }
}
