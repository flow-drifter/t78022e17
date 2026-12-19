//! `edge.json`, the only file written by hand, by `picket-edge setup` or by a deployment tool
//! (edge.md §2). Plain JSON; unknown fields are kept when `setup` rewrites it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use picket_edge_update::platform::{AUTO_SSD_DIR, LAYOUT, SSD_NONE, check_dir_setting, check_ssd_dir};
use serde::Deserialize;

use crate::fsutil::{self, Owner, WriteOpts};
use crate::paths::DataLayout;
use crate::users;

// Compiled-in release public keys: the default `release_keys` (edge.md §2), populated at build
// time from `PICKET_RELEASE_PUB` / `PICKET_RELEASE_PUB_FILE`.
include!(concat!(env!("OUT_DIR"), "/release_keys.rs"));

/// Largest `edge.json` we read.
const MAX_EDGE_JSON: u64 = 256 << 10;
/// Most `release_keys` entries.
const MAX_LIST: usize = 1024;

/// `ssd_dir` in `edge.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SsdSetting {
    /// Absent or null: the drive `picket-edge-update install` found.
    #[default]
    Auto,
    /// `"none"`: no SSD.
    Off,
    Path(PathBuf),
}

impl SsdSetting {
    /// Reads `--ssd-dir <PATH|none|auto>`. A path must pass the checks `picket-edge-update` makes
    /// before it uses one, with `data_dir` as `edge.json` (`cfg`) or the default sets it.
    pub fn from_flag(value: &str, cfg: &LocalConfig) -> Result<Self> {
        match value {
            "auto" => Ok(Self::Auto),
            SSD_NONE => Ok(Self::Off),
            path => {
                let data_dir = resolve_data_dir(None, cfg);
                check_dir_setting("ssd_dir", path)
                    .and_then(|()| check_ssd_dir(&LAYOUT, path, &data_dir.to_string_lossy()))
                    .map_err(|e| anyhow!("--ssd-dir: {e}"))?;
                Ok(Self::Path(path.into()))
            }
        }
    }

    /// The SSD directory this edge uses. With [`Self::Auto`] that is `/srv/picket` once
    /// `install` has recorded a drive in `<data_dir>/ssd-id`. Any entry there counts, and so does
    /// any error but "not found", so a damaged file shows up as a fault and doesn't hide the drive.
    pub fn dir(&self, data: &DataLayout) -> Option<PathBuf> {
        match self {
            Self::Path(p) => Some(p.clone()),
            Self::Off => None,
            Self::Auto => {
                let recorded = || match std::fs::symlink_metadata(data.ssd_id()) {
                    Ok(_) => true,
                    Err(e) => e.kind() != std::io::ErrorKind::NotFound,
                };
                recorded().then(|| AUTO_SSD_DIR.into())
            }
        }
    }
}

/// The validated contents of `edge.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalConfig {
    /// `https://<ip literal>[:port]`; `None` until setup.
    pub core_url: Option<CoreUrl>,
    /// Pinned SPKI hash of picket-core (`SHA256:…`); `None` until setup confirms it.
    pub core_key: Option<String>,
    pub ssd_dir: SsdSetting,
    pub updates_enabled: bool,
    /// Minisign public keys (base64 lines).
    pub release_keys: Vec<String>,
    /// `data_dir` from the file, if set (`--data-dir` and the default come on top).
    pub data_dir: Option<PathBuf>,
    /// The UniFi webhook listener (#729), off unless set:
    /// `{"listen": "ip:port", "token": "<32–128 of A-Za-z0-9_->"}`.
    pub unifi_webhook: Option<crate::controller::webhook::WebhookConfig>,
    /// Which local processes' DNS queries are the gateway's own (#729,
    /// [`crate::gateway::origin`]): none by default.
    pub gateway_origin: crate::gateway::origin::OriginConfig,
    /// Core-driven AP guard deployment and LAN HTTPS health receiver settings.
    pub ap_guard: crate::ap_guard::ApGuardConfig,
}

impl Default for LocalConfig {
    fn default() -> Self {
        Self {
            core_url: None,
            core_key: None,
            ssd_dir: SsdSetting::Auto,
            updates_enabled: true,
            release_keys: default_release_keys(),
            data_dir: None,
            unifi_webhook: None,
            gateway_origin: Default::default(),
            ap_guard: Default::default(),
        }
    }
}

/// Core's address: an IP literal and port (api.md §1: setup and config load reject a name).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreUrl {
    pub addr: SocketAddr,
    /// The text as written, for display and for rewriting `edge.json`.
    pub text: String,
}

impl CoreUrl {
    /// Parses `https://<ip literal>[:port][/]`. A host name, another scheme, user info, a path,
    /// a query or a fragment is refused, and so is an IPv4 address in any form but the dotted
    /// quad: the URL standard reads `192.168.1.020` as 192.168.1.16 (octal), `3232235796` and
    /// `0xc0.168.1.20` as 192.168.1.20, so the text shown and written back would name another
    /// address than the one dialled.
    pub fn parse(s: &str) -> Result<Self> {
        let u = url::Url::parse(s.trim()).with_context(|| format!("core URL {s:?} isn't a URL"))?;
        if u.scheme() != "https" {
            bail!("core URL {s:?} must use https");
        }
        if !u.username().is_empty() || u.password().is_some() {
            bail!("core URL {s:?} must not carry user info");
        }
        if u.query().is_some() || u.fragment().is_some() || !(u.path().is_empty() || u.path() == "/") {
            bail!("core URL {s:?} must have no path, query or fragment");
        }
        let ip: IpAddr = match u.host() {
            Some(url::Host::Ipv4(v4)) => {
                if written_host(s.trim()).and_then(|h| h.parse::<Ipv4Addr>().ok()) != Some(v4) {
                    bail!("core URL {s:?}: write the IPv4 address as a dotted quad ({v4})");
                }
                v4.into()
            }
            Some(url::Host::Ipv6(v6)) => v6.into(),
            Some(url::Host::Domain(d)) => bail!(
                "core URL {s:?} names a host ({d}); it must be an IP literal (the edge has no resolver before its first config)"
            ),
            None => bail!("core URL {s:?} has no host"),
        };
        let port = u.port_or_known_default().unwrap_or(443);
        Ok(Self {
            addr: SocketAddr::new(ip, port),
            text: normalised_text(s),
        })
    }

    /// The `host:port` authority (IPv6 in brackets), for `Host` headers and WebSocket URLs.
    pub fn authority(&self) -> String {
        self.addr.to_string()
    }
}

/// The text of a parsed core URL as shown and written back: as written, without surrounding
/// spaces, a trailing `/` or an empty port (`https://192.168.1.20:`).
fn normalised_text(s: &str) -> String {
    let t = s.trim().trim_end_matches('/');
    t.strip_suffix(':').unwrap_or(t).to_owned()
}

/// The host of URL text `s` as written: between `://` and the first `/`, `\`, `?` or `#`, less a
/// `:port`. Only for an IPv4 host, which has no colon of its own.
fn written_host(s: &str) -> Option<&str> {
    let (_, rest) = s.split_once("://")?;
    let authority = rest.split(['/', '\\', '?', '#']).next()?;
    Some(match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    })
}

/// The compiled-in release keys (from `PICKET_RELEASE_PUB` / `PICKET_RELEASE_PUB_FILE`).
pub fn default_release_keys() -> Vec<String> {
    RELEASE_KEYS.iter().map(|k| (*k).to_owned()).collect()
}

/// Checks a minisign public key line: base64 of 42 bytes starting with the `Ed` algorithm id.
pub fn valid_release_key(k: &str) -> bool {
    base64::engine::general_purpose::STANDARD
        .decode(k.trim())
        .is_ok_and(|b| b.len() == 42 && b.starts_with(b"Ed"))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Raw {
    core_url: Option<String>,
    core_key: Option<String>,
    ssd_dir: Option<PathBuf>,
    updates_enabled: Option<bool>,
    release_keys: Option<Vec<String>>,
    data_dir: Option<PathBuf>,
    unifi_webhook: Option<RawWebhook>,
    gateway_origin: Option<crate::gateway::origin::OriginConfig>,
    ap_guard: Option<RawApGuard>,
}

#[derive(Deserialize)]
struct RawWebhook {
    listen: String,
    token: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawApGuard {
    enabled: Option<bool>,
    listen: Option<String>,
    report_url: Option<String>,
    ssh_user: Option<String>,
    ssh_key_path: Option<PathBuf>,
    binary_path: Option<PathBuf>,
}

/// Parses and validates `edge.json` text.
pub fn parse(text: &[u8]) -> Result<LocalConfig> {
    let raw: Raw = serde_json::from_slice(text)
        .map_err(|e| anyhow!("edge.json isn't valid: {}", crate::diag::cap(e)))?;
    let mut c = LocalConfig::default();
    if let Some(u) = raw.core_url.filter(|s| !s.trim().is_empty()) {
        c.core_url = Some(CoreUrl::parse(&u)?);
    }
    if let Some(k) = raw.core_key.filter(|s| !s.trim().is_empty()) {
        if picket_api::ids::parse_fingerprint(k.trim()).is_none() {
            bail!(
                "edge.json: core_key {:?} isn't a SHA256:… fingerprint",
                crate::diag::cap(&k)
            );
        }
        c.core_key = Some(k.trim().to_owned());
        if c.core_url.is_none() {
            // The pin names core's key, but nothing says where core is (edge.md §3 step 4).
            bail!("edge.json: core_key is set but core_url isn't");
        }
    }
    if raw.ssd_dir.as_deref() == Some(Path::new(SSD_NONE)) {
        c.ssd_dir = SsdSetting::Off;
    } else if let Some(d) = raw.ssd_dir {
        if !d.is_absolute() || d.parent().is_none_or(|p| p == Path::new("/")) {
            bail!(
                "edge.json: ssd_dir {} must be an absolute folder under the SSD's mount point, or \"none\"",
                d.display()
            );
        }
        c.ssd_dir = SsdSetting::Path(d);
    }
    if let Some(u) = raw.updates_enabled {
        c.updates_enabled = u;
    }
    if let Some(keys) = raw.release_keys {
        if keys.len() > MAX_LIST {
            bail!("edge.json: release_keys has more than {MAX_LIST} entries");
        }
        for k in &keys {
            if !valid_release_key(k) {
                bail!(
                    "edge.json: release key {:?} isn't a minisign public key",
                    crate::diag::cap(k)
                );
            }
        }
        c.release_keys = keys.into_iter().map(|k| k.trim().to_owned()).collect();
    }
    c.data_dir = raw.data_dir;
    c.unifi_webhook = raw.unifi_webhook.map(parse_webhook).transpose()?;
    if let Some(g) = raw.gateway_origin {
        g.validate().map_err(|e| anyhow!("edge.json: {e}"))?;
        c.gateway_origin = g;
    }
    if let Some(a) = raw.ap_guard {
        c.ap_guard = parse_ap_guard(a)?;
    }
    Ok(c)
}

fn parse_ap_guard(raw: RawApGuard) -> Result<crate::ap_guard::ApGuardConfig> {
    let listen = match raw.listen.filter(|s| !s.trim().is_empty()) {
        Some(s) => Some(
            s.trim()
                .parse::<SocketAddr>()
                .map_err(|_| anyhow!("edge.json: ap_guard.listen isn't ip:port"))?,
        ),
        None => None,
    };
    let cfg = crate::ap_guard::ApGuardConfig {
        enabled: raw.enabled.unwrap_or(true),
        listen,
        report_url: raw
            .report_url
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        ssh_user: raw
            .ssh_user
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        ssh_key_path: raw.ssh_key_path,
        binary_path: raw.binary_path,
    };
    cfg.validate().map_err(|e| anyhow!("edge.json: {e}"))?;
    Ok(cfg)
}

fn parse_webhook(w: RawWebhook) -> Result<crate::controller::webhook::WebhookConfig> {
    let listen = w
        .listen
        .parse::<SocketAddr>()
        .map_err(|_| anyhow!("edge.json: unifi_webhook.listen isn't ip:port"))?;
    if !crate::controller::webhook::WebhookConfig::listen_ok(&listen) {
        bail!(
            "edge.json: unifi_webhook.listen must be a loopback address (front it with a local HTTPS proxy)"
        );
    }
    // Port 0 would bind a port nobody is told: the proxy in front could never reach it.
    if listen.port() == 0 {
        bail!("edge.json: unifi_webhook.listen needs a fixed port");
    }
    if !crate::controller::webhook::WebhookConfig::token_ok(&w.token) {
        bail!("edge.json: unifi_webhook.token must be 32–128 of A-Z, a-z, 0-9, - and _");
    }
    Ok(crate::controller::webhook::WebhookConfig {
        listen,
        token: w.token,
    })
}

/// Loads `edge.json`. A missing file is an empty config (a first start before `setup`, or a
/// development edge); anything unreadable or invalid is an error.
pub fn load(path: &Path) -> Result<LocalConfig> {
    match fsutil::read_bounded(path, MAX_EDGE_JSON) {
        Ok(b) => parse(&b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(LocalConfig::default()),
        Err(e) => Err(anyhow!("can't read {}: {}", path.display(), crate::diag::cap(e))),
    }
}

/// Resolves `data_dir`: `--data-dir`, else `edge.json`'s, else the install's.
pub fn resolve_data_dir(flag: Option<&Path>, cfg: &LocalConfig) -> PathBuf {
    flag.map(Path::to_path_buf)
        .or_else(|| cfg.data_dir.clone())
        .unwrap_or_else(|| LAYOUT.default_data_dir.into())
}

/// Rewrites `edge.json` with what `setup` was given: core's URL and key, the SSD setting, or both.
/// Keeps every other field (unknown ones included), and the existing file's owner, group and mode
/// (root:picket 0640 under the updater). The config directory is opened without following a
/// symlink and the file is replaced atomically; a new file is created 0640, group `picket` when
/// root.
pub fn write_setup(path: &Path, pin: Option<(&CoreUrl, &str)>, ssd: Option<&SsdSetting>) -> Result<()> {
    let (dir, name) = fsutil::split(path)?;
    // Before the first install, nothing has made the install directory yet.
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        fsutil::create_dir_all_mode(parent, 0o755)?;
    }
    let dir_owner = if users::is_root() {
        Owner {
            uid: Some(0),
            gid: users::picket_gid(),
        }
    } else {
        Owner::default()
    };
    let dirfd = fsutil::ensure_dir_nofollow(dir, 0o750, dir_owner)
        .with_context(|| format!("config directory {}", dir.display()))?;

    let (mut doc, opts) = match fsutil::read_at_bounded(&dirfd, name, MAX_EDGE_JSON) {
        Ok((bytes, meta)) => {
            let v: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|e| anyhow!("{} isn't valid JSON: {}", path.display(), crate::diag::cap(e)))?;
            let serde_json::Value::Object(map) = v else {
                bail!("{} isn't a JSON object", path.display());
            };
            let opts = WriteOpts {
                mode: meta.mode() & 0o7777,
                owner: Owner {
                    uid: Some(meta.uid()),
                    gid: Some(meta.gid()),
                },
            };
            (map, opts)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let owner = if users::is_root() {
                Owner {
                    uid: Some(0),
                    gid: users::picket_gid(),
                }
            } else {
                Owner::default()
            };
            (serde_json::Map::new(), WriteOpts { mode: 0o640, owner })
        }
        Err(e) => return Err(anyhow!("can't read {}: {}", path.display(), crate::diag::cap(e))),
    };
    if let Some((core_url, core_key)) = pin {
        doc.insert("core_url".into(), core_url.text.clone().into());
        doc.insert("core_key".into(), core_key.into());
    }
    match ssd {
        None => {}
        Some(SsdSetting::Auto) => {
            doc.remove("ssd_dir");
        }
        Some(SsdSetting::Off) => {
            doc.insert("ssd_dir".into(), SSD_NONE.into());
        }
        Some(SsdSetting::Path(p)) => {
            doc.insert("ssd_dir".into(), p.to_string_lossy().into());
        }
    }
    let mut text = serde_json::to_vec_pretty(&serde_json::Value::Object(doc))?;
    text.push(b'\n');
    // Validate what we're about to write, so setup can't leave a file the edge refuses.
    parse(&text)?;
    // Only root may hand a file to another owner. A developer rewriting their own file keeps its
    // group when it is one they may give a file: their effective or a supplementary group.
    let opts = if users::is_root() {
        opts
    } else {
        WriteOpts {
            mode: opts.mode,
            owner: Owner {
                uid: None,
                gid: opts.owner.gid.filter(|g| in_group(*g)),
            },
        }
    };
    fsutil::atomic_write_at(&dirfd, name, &text, opts)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Whether this process may give a file group `gid`: it is the effective or a supplementary group.
fn in_group(gid: u32) -> bool {
    use rustix::process::{getegid, getgroups};
    getegid().as_raw() == gid || getgroups().is_ok_and(|gs| gs.iter().any(|g| g.as_raw() == gid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn core_url_must_be_ip_literal() {
        let u = CoreUrl::parse("https://192.168.1.20:7443").unwrap();
        assert_eq!(u.addr, "192.168.1.20:7443".parse().unwrap());
        let u = CoreUrl::parse("https://[fd00::20]:7443/").unwrap();
        assert_eq!(u.authority(), "[fd00::20]:7443");
        assert_eq!(CoreUrl::parse("https://10.0.0.1").unwrap().addr.port(), 443);
        for bad in [
            "https://core.home.arpa:7443",
            "http://192.168.1.20:7443",
            "https://user@192.168.1.20:7443",
            "https://192.168.1.20:7443/x",
            "https://192.168.1.20:7443?a=b",
            "192.168.1.20:7443",
            // The URL standard's other IPv4 forms (octal, one number, hex, a trailing dot):
            // what's shown would differ from what's dialled.
            "https://192.168.1.020:7443",
            "https://3232235796:7443",
            "https://0xc0.168.1.20",
            "https://0300.0250.1.20",
            "https://192.168.1.20.:7443",
            "https://192.168.1:7443",
            "https://@192.168.1.20:7443",
        ] {
            assert!(CoreUrl::parse(bad).is_err(), "{bad}");
        }
        let e = CoreUrl::parse("https://192.168.1.020:7443").unwrap_err();
        assert!(e.to_string().contains("dotted quad (192.168.1.16)"), "{e}");
        // The dotted quad, with or without a port or a trailing slash, in any case of scheme.
        // The text shown and written back has no trailing `/` or empty port.
        for (written, text) in [
            ("https://192.168.1.20:", "https://192.168.1.20"),
            ("https://192.168.1.20:/", "https://192.168.1.20"),
            ("https://[fd00::20]:", "https://[fd00::20]"),
            (" https://192.168.1.20:7443/ ", "https://192.168.1.20:7443"),
        ] {
            assert_eq!(CoreUrl::parse(written).unwrap().text, text, "{written:?}");
        }
        for ok in [
            "https://192.168.1.20:7443/",
            "HTTPS://192.168.1.20:7443",
            "https://192.168.1.20:",
        ] {
            assert_eq!(
                CoreUrl::parse(ok).unwrap().addr.ip(),
                "192.168.1.20".parse::<IpAddr>().unwrap(),
                "{ok}"
            );
        }
        let e = parse(br#"{"core_url": "https://core.lan:7443"}"#).unwrap_err();
        assert!(e.to_string().contains("IP literal"), "{e}");
    }

    #[test]
    fn the_unifi_hint_listener_is_loopback_only() {
        let token = "t".repeat(40);
        let c = parse(
            format!(r#"{{"unifi_webhook": {{"listen": "127.0.0.1:8099", "token": "{token}"}}}}"#).as_bytes(),
        )
        .unwrap();
        assert_eq!(c.unifi_webhook.unwrap().listen, "127.0.0.1:8099".parse().unwrap());
        for listen in ["0.0.0.0:8099", "192.168.1.2:8099", "[::]:8099"] {
            let e = parse(
                format!(r#"{{"unifi_webhook": {{"listen": "{listen}", "token": "{token}"}}}}"#).as_bytes(),
            )
            .unwrap_err();
            assert!(e.to_string().contains("loopback"), "{listen}: {e}");
        }
        for listen in ["127.0.0.1:0", "[::1]:0"] {
            let e = parse(
                format!(r#"{{"unifi_webhook": {{"listen": "{listen}", "token": "{token}"}}}}"#).as_bytes(),
            )
            .unwrap_err();
            assert!(e.to_string().contains("fixed port"), "{listen}: {e}");
        }
    }

    #[test]
    fn defaults_and_validation() {
        let c = parse(b"{}").unwrap();
        assert!(c.updates_enabled);
        assert_eq!(c.release_keys, default_release_keys());
        for k in &c.release_keys {
            assert!(valid_release_key(k), "{:?}", c.release_keys);
        }

        let c = parse(br#"{"release_keys": ["RWQAAAAAAAAAAA5pMKK7EBOb2uv67gn1XqmH3z7rjtF8/4sRaQSD+CLV"]}"#)
            .unwrap();
        assert_eq!(
            c.release_keys,
            vec!["RWQAAAAAAAAAAA5pMKK7EBOb2uv67gn1XqmH3z7rjtF8/4sRaQSD+CLV"]
        );

        let c = parse(
            br#"{"updates_enabled": false,
              "ssd_dir": "/volume1/.picket", "data_dir": "/tmp/x", "future": 1}"#,
        )
        .unwrap();
        assert!(!c.updates_enabled);
        assert_eq!(c.data_dir.as_deref(), Some(Path::new("/tmp/x")));

        assert!(parse(br#"{"core_key": "nope"}"#).is_err());
        let fp = picket_api::ids::fingerprint_spki(b"core");
        let e = parse(format!(r#"{{"core_key": "{fp}"}}"#).as_bytes()).unwrap_err();
        assert!(e.to_string().contains("core_url"), "{e}");
        let c = parse(format!(r#"{{"core_url": "https://10.0.0.2:7443", "core_key": "{fp}"}}"#).as_bytes())
            .unwrap();
        assert_eq!(c.core_key.as_deref(), Some(fp.as_str()));
        assert!(parse(br#"{"release_keys": ["Zm9v"]}"#).is_err());
        assert!(parse(br#"{"ssd_dir": "/volume1"}"#).is_err());
        assert!(parse(br#"{"ssd_dir": "rel/x"}"#).is_err());
    }

    #[test]
    fn setup_rewrite_keeps_fields_mode_and_group() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("etc/edge.json");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, br#"{"updates_enabled": false, "x-future": {"a": 1}}"#).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        let gid_before = std::fs::metadata(&p).unwrap().gid();
        let url = CoreUrl::parse("https://192.168.1.20:7443").unwrap();
        let key = picket_api::ids::fingerprint_spki(b"core");
        write_setup(&p, Some((&url, &key)), None).unwrap();
        let m = std::fs::metadata(&p).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o640);
        assert_eq!(m.gid(), gid_before);
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(v["x-future"]["a"], 1);
        assert_eq!(v["updates_enabled"], false);
        assert_eq!(v["core_key"], key.as_str());
        let c = load(&p).unwrap();
        assert_eq!(c.core_url.unwrap().addr, url.addr);
    }

    /// A user rewriting their own file keeps its group when it is one of their supplementary
    /// groups, not only their effective one.
    #[test]
    fn setup_rewrite_keeps_a_supplementary_group() {
        let egid = rustix::process::getegid();
        let Some(gid) = rustix::process::getgroups()
            .unwrap()
            .into_iter()
            .find(|g| *g != egid)
        else {
            eprintln!("skipped: this user has no supplementary group");
            return;
        };
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("etc/edge.json");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"{}").unwrap();
        rustix::fs::chown(&p, None, Some(gid)).unwrap();
        write_setup(&p, None, Some(&SsdSetting::Off)).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().gid(), gid.as_raw());
    }

    /// `--ssd-dir` refuses exactly the paths `picket-edge-update install` would.
    #[test]
    fn ssd_dir_flag_refuses_what_the_updater_refuses() {
        use picket_edge_update::{fsx::Root, platform, system::RealSystem};
        let long = format!("/volume1/{}", "x".repeat(600));
        let mut refused = 0;
        let layout = LAYOUT;
        for data_dir in [None, Some("/mnt/data/picket")] {
            for path in [
                "/volume1/.picket",
                "/mnt/ssd/picket",
                "/srv/picket",
                "",
                "/",
                "/picket",
                "rel/x",
                "/volume1/../x",
                "/volume1//x",
                "/volume1/x/",
                "/volume1/a b",
                "/volume1/%i",
                "/volume1/\u{e9}",
                &long,
                layout.install_dir,
                layout.bin_dir,
                layout.config_dir,
                layout.helper_dir,
                layout.default_data_dir,
                "/etc/systemd/system/x",
                "/mnt/data/picket/ssd",
                "/mnt/data",
            ] {
                let d = tempfile::tempdir().unwrap();
                let text = serde_json::json!({"ssd_dir": path, "data_dir": data_dir}).to_string();
                let file = d.path().join(layout.edge_json.trim_start_matches('/'));
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(&file, text).unwrap();
                let updater = platform::load_settings(
                    &Root::new(d.path()),
                    &layout,
                    &RealSystem::default(),
                    platform::Purpose::Install,
                );
                let cfg = LocalConfig {
                    data_dir: data_dir.map(Into::into),
                    ..Default::default()
                };
                let flag = SsdSetting::from_flag(path, &cfg);
                assert_eq!(
                    flag.is_err(),
                    updater.is_err(),
                    "{data_dir:?} {path:?}: {flag:?}, {updater:?}"
                );
                refused += usize::from(flag.is_err());
            }
        }
        assert!(refused > 20, "{refused}");
    }

    #[test]
    fn the_ssd_follows_the_setting_and_the_recorded_id() {
        let d = tempfile::tempdir().unwrap();
        let data = DataLayout::new(d.path());
        let at = |text: &str| parse(text.as_bytes()).unwrap().ssd_dir.dir(&data);
        let auto = Some(PathBuf::from("/srv/picket"));
        let path = Some(PathBuf::from("/volume1/.picket"));
        assert_eq!(at("{}"), None, "no drive recorded");
        // Any entry counts, here a link to nowhere.
        std::os::unix::fs::symlink("/nowhere", data.ssd_id()).unwrap();
        assert_eq!(at("{}"), auto);
        assert_eq!(at(r#"{"ssd_dir": null}"#), auto);
        assert_eq!(at(r#"{"ssd_dir": "none"}"#), None);
        assert_eq!(at(r#"{"ssd_dir": "/volume1/.picket"}"#), path);
        // So does any error but "not found".
        std::fs::write(d.path().join("file"), "").unwrap();
        let broken = DataLayout::new(d.path().join("file"));
        assert_eq!(SsdSetting::Auto.dir(&broken), auto);
    }

    #[test]
    fn setup_refuses_symlinked_config_dir() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, d.path().join("etc")).unwrap();
        let url = CoreUrl::parse("https://192.168.1.20:7443").unwrap();
        let e = write_setup(
            &d.path().join("etc/edge.json"),
            Some((&url, &picket_api::ids::fingerprint_spki(b"c"))),
            None,
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("symlink"), "{e:#}");
        assert!(!real.join("edge.json").exists());
    }

    #[test]
    fn ap_guard_config_defaults_and_validation() {
        let def = parse(b"{}").unwrap();
        assert!(def.ap_guard.enabled);
        assert!(def.ap_guard.listen.is_none());

        let ok = parse(
            br#"{"ap_guard":{"enabled":true,"listen":"192.0.2.1:8444","report_url":"https://192.0.2.1:8444/ap-guard/report","ssh_user":"admin","ssh_key_path":"/data/picket/ap.key"}}"#,
        )
        .unwrap();
        assert_eq!(ok.ap_guard.listen, Some("192.0.2.1:8444".parse().unwrap()));
        assert_eq!(ok.ap_guard.ssh_user.as_deref(), Some("admin"));

        // Port 0, unspecified listen without report_url, non-HTTPS off-loopback, wrong path, and relative paths are rejected.
        for bad in [
            r#"{"ap_guard":{"listen":"192.0.2.1:0"}}"#,
            r#"{"ap_guard":{"listen":"0.0.0.0:8444"}}"#,
            r#"{"ap_guard":{"report_url":"http://192.0.2.1:8444/ap-guard/report"}}"#,
            r#"{"ap_guard":{"report_url":"https://192.0.2.1:8444/wrong"}}"#,
            r#"{"ap_guard":{"ssh_key_path":"relative/key"}}"#,
            r#"{"ap_guard":{"binary_path":"relative/bin"}}"#,
            r#"{"ap_guard":{"ssh_user":"root;rm -rf /"}}"#,
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
