//! Managed resource state ledger and alert-only orphan detection.
//!
//! Each Picket component that creates or mutates UniFi Network resources (or local UniFi OS host
//! files) owns a dedicated, prefix-free namespace ([`ManagedOwner`]) and maintains a single
//! pretty-printed JSON [`StateLedger`] on disk (`format: 1`, additive for rollback safety).
//!
//! Two-pass reconciliation:
//! 1. **Pass 1 (exact `_id` / tracked path)**: create or update active resources, persist their
//!    IDs atomically, and delete only previously tracked IDs no longer needed (in dependency-safe
//!    order: policies and NAT rules before firewall groups and custom WAN SLAs). For tracked host
//!    files, verify the on-disk SHA-256 still matches before removing a retired file; refuse and
//!    alert if modified externally.
//! 2. **Pass 2 (alert-only orphan scan)**: inspect live UniFi objects or watched host directories
//!    matching the owner's prefix that are absent from the active ledger, and surface them for
//!    operator review or explicit opt-in cleanup without auto-deleting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::api::NtpSetting;
use crate::client::sha256;

/// Current JSON schema version for [`StateLedger`].
///
/// Format 1 is additive: unknown fields on ledger structs are preserved in `extra` across reads
/// and writes so rolling back to an older release does not discard state written by a newer one.
pub const LEDGER_FORMAT_VERSION: u32 = 1;

/// Maximum resource name length accepted cleanly by the UniFi Network web UI.
pub const MAX_UNIFI_UI_NAME_LEN: usize = 32;

/// Upper bound on reading a state ledger file from disk (1 MiB).
pub const MAX_LEDGER_BYTES: u64 = 1 << 20;

/// Upper bound on reading a tracked host file to compute its SHA-256 (4 MiB).
pub const MAX_TRACKED_HOST_FILE_BYTES: u64 = 4 << 20;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Picket component namespace for managed UniFi objects.
///
/// Every owner's prefix is strictly prefix-free relative to all other owners (case-insensitively),
/// terminates with `:`, and leaves room within UniFi's 32-character UI limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedOwner {
    /// Edge-managed resources (for example, DNS redirect NAT rules).
    Edge,
    /// Guard-managed egress and console hardening resources.
    Guard,
    /// Core-managed profile default client groups and device tags (`Picket:Default:<id>`).
    Profile,
    /// Core-managed profile named-access client groups and device tags (`Picket:Allow:<id>`).
    Allow,
}

impl ManagedOwner {
    /// Every defined owner namespace.
    pub const ALL: [Self; 4] = [Self::Edge, Self::Guard, Self::Profile, Self::Allow];

    /// The canonical case-preserving name prefix for this owner.
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Edge => "PicketEdge:",
            Self::Guard => "PicketGuard:",
            Self::Profile => "Picket:Default:",
            Self::Allow => "Picket:Allow:",
        }
    }

    /// Formats a managed object name under this owner's prefix.
    pub fn format_name(self, suffix: &str) -> String {
        format!("{}{suffix}", self.prefix())
    }

    /// Returns `true` if `name` starts with this owner's prefix (case-insensitive ASCII).
    pub fn matches_name(self, name: &str) -> bool {
        starts_with_ignore_ascii_case(name, self.prefix())
    }

    /// Identifies which owner prefix matches `name`, if any.
    pub fn owner_of(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|owner| owner.matches_name(name))
    }

    /// Snake-case identifier for diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Edge => "edge",
            Self::Guard => "guard",
            Self::Profile => "profile",
            Self::Allow => "allow",
        }
    }
}

impl fmt::Display for ManagedOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Returns `true` when `haystack` begins with ASCII `prefix`, ignoring ASCII case.
pub fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    haystack
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// Returns `true` if either non-empty prefix matches the start of the other (case-insensitively).
///
/// Used to prevent custom prefixes from colliding with another [`ManagedOwner`] namespace.
pub fn prefixes_overlap(a: &str, b: &str) -> bool {
    let a = a.trim();
    let b = b.trim();
    if a.is_empty() || b.is_empty() {
        return true;
    }
    starts_with_ignore_ascii_case(a, b) || starts_with_ignore_ascii_case(b, a)
}

/// Kind of UniFi Network resource recorded in a [`StateLedger`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    FirewallPolicy,
    NatRule,
    DnsRecord,
    FirewallGroup,
    WanSla,
    ClientGroup,
    DeviceTag,
}

impl ResourceKind {
    /// Deletion priority: lower numbers MUST be deleted before higher numbers.
    ///
    /// Rules and policies reference firewall groups by `_id`, and WAN networks reference custom
    /// WAN SLAs by `_id`, so deleting rules/policies before groups/SLAs avoids dangling references.
    pub const fn delete_priority(self) -> u8 {
        match self {
            Self::FirewallPolicy => 10,
            Self::NatRule => 20,
            Self::DnsRecord => 30,
            Self::FirewallGroup => 40,
            Self::WanSla => 50,
            Self::ClientGroup => 60,
            Self::DeviceTag => 70,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FirewallPolicy => "firewall_policy",
            Self::NatRule => "nat_rule",
            Self::DnsRecord => "dns_record",
            Self::FirewallGroup => "firewall_group",
            Self::WanSla => "wan_sla",
            Self::ClientGroup => "client_group",
            Self::DeviceTag => "device_tag",
        }
    }
}

impl fmt::Display for ResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// One UniFi resource created and tracked by a Picket component.
///
/// Supports both named resources (NAT rules, firewall groups, WAN SLAs) and unnamed ID-tracked
/// resources (such as local DNS records where `name` is `None`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedResource {
    /// Stable logical identifier within the owner (for example, `firewall_group:gateway_ips` or
    /// `nat:allow_ntp:wan1`).
    pub logical_key: String,
    pub kind: ResourceKind,
    /// Authoritative UniFi controller `_id` (or `id`).
    pub unifi_id: String,
    /// Last written human-readable name/description, when the resource type has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Site name on the controller when resources can span multiple sites.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// For the edge's firewall policies, the tag in the description that proves ownership with the
    /// name's prefix. For its NAT rules, the key of the edge's own record (16 hex digits), which
    /// isn't on the controller and proves nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker: Option<String>,
    /// Whether this resource was the administrator's when last read, as it no longer looked like
    /// Picket's. What it looks like now decides: a single incomplete reply may have left something out.
    ///
    /// Released resources stay in the ledger while live so Pass 2 orphan detection never classifies them
    /// as untracked, even if their name still carries a Picket prefix.
    #[serde(default, skip_serializing_if = "is_false")]
    pub released: bool,
    /// For the policy that lets redirected DNS through: the networks it names, by their `_id`, with
    /// the Integration API id that policies and firewall zones name them by. Only UniFi's network list
    /// tells the two belong together, and it can come back incomplete.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub networks: BTreeMap<String, String>,
    /// Preserved unknown fields for forward/backward rollback compatibility.
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Prior values of modified-in-place UniFi singletons so uninstall can restore them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorValues {
    /// WAN network `_id` -> prior `wan_sla` `_id` (empty string means UniFi default SLA).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub wan_slas: BTreeMap<String, String>,
    /// Prior `setting/ntp` configuration before Picket modified it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ntp: Option<NtpSetting>,
    /// The `setting/ntp` values Picket wrote, or tried to, over `ntp`. Any other value is an
    /// administrator's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ntp_written: Vec<NtpSetting>,
    /// Preserved unknown fields for forward/backward rollback compatibility.
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl PriorValues {
    pub fn is_empty(&self) -> bool {
        self.wan_slas.is_empty() && self.ntp.is_none() && self.ntp_written.is_empty() && self.extra.is_empty()
    }
}

/// Whether a tracked host file persists across reboots or lives on ephemeral runtime storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileLifecycle {
    /// Persists across reboots (for example, under `/data/` or `/etc/`).
    Persistent,
    /// Recreated after boot on tmpfs (for example, under `/run/`).
    Runtime,
}

/// One add-only local host file created and tracked by a component.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedHostFile {
    /// Stable scoped key (for example, `nginx:csp`, `systemd_unit:service`).
    pub logical_key: String,
    /// Absolute on-disk path.
    pub path: String,
    /// Lowercase hex SHA-256 of the contents last written by Picket.
    pub sha256: String,
    pub lifecycle: FileLifecycle,
    /// Preserved unknown fields for forward/backward rollback compatibility.
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Errors returned when loading or saving a [`StateLedger`].
#[derive(Debug)]
pub enum LedgerError {
    Io(io::Error),
    Invalid(String),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "state ledger I/O error: {e}"),
            Self::Invalid(msg) => write!(f, "invalid state ledger: {msg}"),
        }
    }
}

impl std::error::Error for LedgerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Invalid(_) => None,
        }
    }
}

impl From<io::Error> for LedgerError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// The console a ledger's resources are on, whatever address reaches it. A console restored from
/// another one's backup has the same site `_id` but another gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerConsole {
    /// The site's `_id`.
    pub site_id: String,
    /// The MAC of the site's connected gateway.
    pub gateway_mac: String,
}

/// Pretty-printed, SSH-inspectable JSON ledger of managed UniFi resources, prior singleton values,
/// and managed local host files for a single [`ManagedOwner`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateLedger {
    pub format: u32,
    pub owner: ManagedOwner,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_url: Option<String>,
    /// Edge only: tells whether another `controller_url` still reaches the same console.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console: Option<LedgerConsole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<TrackedResource>,
    #[serde(default, skip_serializing_if = "PriorValues::is_empty")]
    pub prior: PriorValues,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_files: Vec<TrackedHostFile>,
    /// Guard only: every IPv4 address UniFi SNAT backstop rules were provisioned to, kept until
    /// local kernel iptables no longer SNATs to it, so a changed or disabled target still blocks
    /// removing the guard's NAT exemption while the earlier rules are loaded.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub backstop_snat_targets: BTreeSet<Ipv4Addr>,
    /// Guard only: those of `backstop_snat_targets` an enabled NAT rule that `resources` does not
    /// track translated to when the guard last read the controller's NAT rules, such as a rule
    /// whose create reply was lost. UniFi may load such a rule into the kernel at any time.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub untracked_snat_targets: BTreeSet<Ipv4Addr>,
    /// Guard only: a provisioning run started to replace the NAT rules and hasn't finished. Some may be
    /// missing, such as an allow rule that UniFi refused.
    #[serde(default, skip_serializing_if = "is_false")]
    pub nat_rules_unfinished: bool,
    /// Guard only: the SNAT backstop's blocking rules, by their id, whose WAN had no port at the last
    /// provisioning. UniFi loads none of them into the kernel. They are named by rule, not by WAN: an earlier
    /// release keeps this list as it is, and a rule that it made since isn't in it.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub portless_wan_rules: BTreeSet<String>,
    /// Guard only: what the objects held that the ledger names, by their id: the guard's as it wrote them, and
    /// an administrator's WAN SLAs in `prior`. It tells which is which once UniFi gave them new ids.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub contents: BTreeMap<String, serde_json::Value>,
    /// Preserved unknown top-level fields for forward/backward rollback compatibility.
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl StateLedger {
    /// Creates an empty ledger for `owner` at [`LEDGER_FORMAT_VERSION`].
    pub fn new(owner: ManagedOwner) -> Self {
        Self {
            format: LEDGER_FORMAT_VERSION,
            owner,
            controller_url: None,
            console: None,
            controller_generation: None,
            site: None,
            resources: Vec::new(),
            prior: PriorValues::default(),
            host_files: Vec::new(),
            backstop_snat_targets: BTreeSet::new(),
            untracked_snat_targets: BTreeSet::new(),
            nat_rules_unfinished: false,
            portless_wan_rules: BTreeSet::new(),
            contents: BTreeMap::new(),
            extra: BTreeMap::new(),
        }
    }

    /// Returns `true` when the ledger tracks no resources, no prior singleton values, no host
    /// files, no SNAT backstop targets, and no preserved forward-compat fields.
    pub fn is_empty(&self) -> bool {
        self.resources.is_empty()
            && self.prior.is_empty()
            && self.host_files.is_empty()
            && self.backstop_snat_targets.is_empty()
            && self.untracked_snat_targets.is_empty()
            && !self.nat_rules_unfinished
            && self.extra.is_empty()
    }

    /// Loads a ledger from `path`, returning an empty ledger when the file does not exist.
    ///
    /// Rejects symlinks, non-regular files, oversized files, unsupported format versions, and
    /// owner mismatches.
    pub fn load(path: &Path, expected_owner: ManagedOwner) -> Result<Self, LedgerError> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::new(expected_owner)),
            Err(e) => return Err(LedgerError::Io(e)),
        };
        if meta.file_type().is_symlink() {
            return Err(LedgerError::Invalid(format!("{} is a symlink", path.display())));
        }
        if !meta.file_type().is_file() {
            return Err(LedgerError::Invalid(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        if meta.len() > MAX_LEDGER_BYTES {
            return Err(LedgerError::Invalid(format!(
                "{} exceeds maximum ledger size ({} bytes)",
                path.display(),
                MAX_LEDGER_BYTES
            )));
        }

        let file = File::open(path)?;
        let mut buf = Vec::new();
        file.take(MAX_LEDGER_BYTES + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_LEDGER_BYTES {
            return Err(LedgerError::Invalid(format!(
                "{} exceeds maximum ledger size ({} bytes)",
                path.display(),
                MAX_LEDGER_BYTES
            )));
        }

        let mut ledger: Self = serde_json::from_slice(&buf)
            .map_err(|e| LedgerError::Invalid(format!("cannot parse {}: {e}", path.display())))?;
        if ledger.format != LEDGER_FORMAT_VERSION {
            return Err(LedgerError::Invalid(format!(
                "{} has unsupported format version {} (expected {})",
                path.display(),
                ledger.format,
                LEDGER_FORMAT_VERSION
            )));
        }
        if ledger.owner != expected_owner {
            return Err(LedgerError::Invalid(format!(
                "{} belongs to owner '{}', expected '{}'",
                path.display(),
                ledger.owner,
                expected_owner
            )));
        }
        ledger.sort_entries();
        Ok(ledger)
    }

    /// Writes the ledger atomically to `path` as pretty-printed JSON with a trailing newline.
    ///
    /// Creates parent directories as needed, refuses to overwrite a symlink, skips disk writes when
    /// `path` already holds identical serialized bytes with the requested Unix `mode`, otherwise
    /// sets `mode`, fsyncs the temp file, atomically renames it into place, and best-effort fsyncs
    /// the parent directory.
    pub fn save_atomic(&self, path: &Path, mode: u32) -> Result<(), LedgerError> {
        let existing_meta = match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(LedgerError::Invalid(format!(
                    "refusing to overwrite symlink {}",
                    path.display()
                )));
            }
            Ok(meta) if !meta.file_type().is_file() => {
                return Err(LedgerError::Invalid(format!(
                    "{} is not a regular file",
                    path.display()
                )));
            }
            Ok(meta) => Some(meta),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(LedgerError::Io(e)),
        };

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| LedgerError::Invalid(format!("{} has no parent directory", path.display())))?;

        let mut ordered = self.clone();
        ordered.sort_entries();
        let mut content = serde_json::to_string_pretty(&ordered)
            .map_err(|e| LedgerError::Invalid(format!("serialize ledger: {e}")))?;
        content.push('\n');
        if content.len() as u64 > MAX_LEDGER_BYTES {
            return Err(LedgerError::Invalid(format!(
                "serialized {} exceeds maximum ledger size ({} bytes)",
                path.display(),
                MAX_LEDGER_BYTES
            )));
        }

        if let Some(ref meta) = existing_meta
            && existing_file_matches(path, meta, content.as_bytes(), mode)
        {
            return Ok(());
        }

        fs::create_dir_all(parent)?;

        let file_name = path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or("unifi-state.json");
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort: this process uses a name once, so a file there is of an earlier one with the same id"
        )]
        let _ = fs::remove_file(&tmp);

        let write_result = (|| -> io::Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(mode);
            }
            let mut f = opts.open(&tmp)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // Enforce exact mode regardless of process umask.
                f.set_permissions(fs::Permissions::from_mode(mode))?;
                // A command an administrator runs as root must leave the edge its own ledger. Another
                // user may only do this within its own groups, so there a failure is no error.
                if let Some(old) = &existing_meta {
                    use std::os::unix::fs::MetadataExt;
                    let kept = std::os::unix::fs::fchown(&f, Some(old.uid()), Some(old.gid()));
                    if rustix::process::geteuid().is_root() {
                        kept?;
                    }
                }
            }
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, path)?;
            if let Ok(dir) = File::open(parent) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort directory fsync after atomic rename"
                )]
                let _ = dir.sync_all();
            }
            Ok(())
        })();

        if let Err(e) = write_result {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort temp file cleanup on write failure"
            )]
            let _ = fs::remove_file(&tmp);
            return Err(LedgerError::Io(e));
        }

        Ok(())
    }

    /// Saves atomically when non-empty, or removes `path` cleanly when [`Self::is_empty`] is true.
    pub fn save_or_remove_atomic(&self, path: &Path, mode: u32) -> Result<(), LedgerError> {
        if self.is_empty() {
            match fs::symlink_metadata(path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(LedgerError::Invalid(format!(
                        "refusing to remove symlink {}",
                        path.display()
                    )));
                }
                Ok(_) => {
                    match fs::remove_file(path) {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(LedgerError::Io(e)),
                    }
                    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
                        && let Ok(dir) = File::open(parent)
                    {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort directory fsync after file removal"
                        )]
                        let _ = dir.sync_all();
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(LedgerError::Io(e)),
            }
            return Ok(());
        }
        self.save_atomic(path, mode)
    }

    /// Sorts `resources` and `host_files` deterministically.
    pub fn sort_entries(&mut self) {
        self.resources.sort_by(|a, b| {
            a.logical_key
                .cmp(&b.logical_key)
                .then_with(|| a.kind.delete_priority().cmp(&b.kind.delete_priority()))
                .then_with(|| a.site.cmp(&b.site))
                .then_with(|| a.unifi_id.cmp(&b.unifi_id))
        });
        self.host_files.sort_by(|a, b| {
            a.logical_key
                .cmp(&b.logical_key)
                .then_with(|| a.path.cmp(&b.path))
        });
    }

    /// Returns all tracked resources matching `(logical_key, kind)`.
    pub fn resources_for_key(&self, logical_key: &str, kind: ResourceKind) -> Vec<&TrackedResource> {
        self.resources
            .iter()
            .filter(|r| r.logical_key == logical_key && r.kind == kind)
            .collect()
    }

    /// Finds the first tracked resource matching `(logical_key, kind)`.
    pub fn find_resource(&self, logical_key: &str, kind: ResourceKind) -> Option<&TrackedResource> {
        self.resources
            .iter()
            .find(|r| r.logical_key == logical_key && r.kind == kind)
    }

    /// Finds a tracked resource matching `(kind, unifi_id)`.
    pub fn find_resource_by_id(&self, kind: ResourceKind, unifi_id: &str) -> Option<&TrackedResource> {
        self.resources
            .iter()
            .find(|r| r.kind == kind && r.unifi_id == unifi_id)
    }

    /// Records or updates a tracked resource keyed by `(kind, unifi_id, site)`.
    ///
    /// Keeping distinct `_id`s separate allows crash-safe create-before-delete: the newly created
    /// `_id` can be persisted alongside the superseded `_id` before deleting the old one.
    pub fn record_resource(&mut self, resource: TrackedResource) {
        if let Some(existing) = self
            .resources
            .iter_mut()
            .find(|r| r.kind == resource.kind && r.unifi_id == resource.unifi_id && r.site == resource.site)
        {
            let preserved = std::mem::take(&mut existing.extra);
            *existing = resource;
            for (k, v) in preserved {
                existing.extra.entry(k).or_insert(v);
            }
        } else {
            self.resources.push(resource);
        }
        self.sort_entries();
    }

    /// Removes every tracked resource matching `(kind, unifi_id)`.
    pub fn remove_resource(&mut self, kind: ResourceKind, unifi_id: &str) -> bool {
        let before = self.resources.len();
        self.resources
            .retain(|r| !(r.kind == kind && r.unifi_id == unifi_id));
        self.resources.len() != before
    }

    /// Returns tracked resources absent from `active`, sorted in dependency-safe deletion order
    /// (firewall policies and NAT rules before firewall groups and WAN SLAs).
    pub fn obsolete_resources(&self, active: &[TrackedResource]) -> Vec<TrackedResource> {
        let keep: BTreeSet<(ResourceKind, &str, Option<&str>)> = active
            .iter()
            .map(|r| (r.kind, r.unifi_id.as_str(), r.site.as_deref()))
            .collect();
        let mut obsolete: Vec<TrackedResource> = self
            .resources
            .iter()
            .filter(|r| !r.released && !keep.contains(&(r.kind, r.unifi_id.as_str(), r.site.as_deref())))
            .cloned()
            .collect();
        obsolete.sort_by(|a, b| {
            a.kind
                .delete_priority()
                .cmp(&b.kind.delete_priority())
                .then_with(|| a.logical_key.cmp(&b.logical_key))
                .then_with(|| a.unifi_id.cmp(&b.unifi_id))
        });
        obsolete
    }

    /// Returns all tracked resources sorted in dependency-safe deletion order.
    pub fn resources_in_delete_order(&self) -> Vec<TrackedResource> {
        let mut out = self.resources.clone();
        out.sort_by(|a, b| {
            a.kind
                .delete_priority()
                .cmp(&b.kind.delete_priority())
                .then_with(|| a.logical_key.cmp(&b.logical_key))
                .then_with(|| a.unifi_id.cmp(&b.unifi_id))
        });
        out
    }

    /// Records or updates a tracked host file keyed by its absolute `path`.
    pub fn record_host_file(&mut self, entry: TrackedHostFile) {
        if let Some(existing) = self.host_files.iter_mut().find(|f| f.path == entry.path) {
            let preserved = std::mem::take(&mut existing.extra);
            *existing = entry;
            for (k, v) in preserved {
                existing.extra.entry(k).or_insert(v);
            }
        } else {
            self.host_files.push(entry);
        }
        self.sort_entries();
    }

    /// Removes a tracked host file entry by its `path`.
    pub fn remove_host_file(&mut self, path: &str) -> bool {
        let before = self.host_files.len();
        self.host_files.retain(|f| f.path != path);
        self.host_files.len() != before
    }

    /// Returns tracked host files whose `logical_key` starts with any prefix in `key_prefixes` and
    /// whose `path` is not in `active_paths`.
    pub fn obsolete_host_files(
        &self,
        key_prefixes: &[&str],
        active_paths: &BTreeSet<String>,
    ) -> Vec<TrackedHostFile> {
        self.host_files
            .iter()
            .filter(|f| {
                key_prefixes
                    .iter()
                    .any(|prefix| f.logical_key.starts_with(prefix))
                    && !active_paths.contains(&f.path)
            })
            .cloned()
            .collect()
    }
}

/// A live UniFi object read from the controller for Pass 2 untracked detection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveResource {
    pub kind: ResourceKind,
    pub unifi_id: String,
    pub name: String,
    pub site: Option<String>,
}

/// An untracked UniFi object matching an owner's prefix that is not present in the active ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntrackedResource {
    pub kind: ResourceKind,
    pub unifi_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
}

/// Pass 2: scans `live` UniFi resources for objects matching `owner`'s prefix (or any custom
/// prefix in `extra_prefixes`) whose `(kind, unifi_id)` is absent from `tracked`.
///
/// Returned in dependency-safe deletion order so callers can report or clean them up safely.
pub fn find_untracked_resources(
    owner: ManagedOwner,
    extra_prefixes: &[&str],
    live: &[LiveResource],
    tracked: &[TrackedResource],
) -> Vec<UntrackedResource> {
    let mut untracked: Vec<UntrackedResource> = live
        .iter()
        .filter(|r| {
            let matches_prefix = owner.matches_name(&r.name)
                || extra_prefixes
                    .iter()
                    .any(|p| starts_with_ignore_ascii_case(&r.name, p));
            if !matches_prefix {
                return false;
            }
            !tracked.iter().any(|t| {
                t.kind == r.kind
                    && t.unifi_id == r.unifi_id
                    && (t.site.is_none() || r.site.is_none() || t.site == r.site)
            })
        })
        .map(|r| UntrackedResource {
            kind: r.kind,
            unifi_id: r.unifi_id.clone(),
            name: r.name.clone(),
            site: r.site.clone(),
        })
        .collect();
    untracked.sort_by(|a, b| {
        a.kind
            .delete_priority()
            .cmp(&b.kind.delete_priority())
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.unifi_id.cmp(&b.unifi_id))
    });
    untracked
}

/// Computes lowercase hex SHA-256 for `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha256(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        #[expect(clippy::let_underscore_must_use, reason = "writing to String is infallible")]
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Returns `true` when `path` already points to the same regular file as `expected_meta`, with
/// matching Unix permission bits and exact bytes, allowing `save_atomic` to avoid unnecessary
/// steady-state eMMC writes.
fn existing_file_matches(
    path: &Path,
    expected_meta: &fs::Metadata,
    expected_bytes: &[u8],
    expected_mode: u32,
) -> bool {
    if expected_meta.len() != expected_bytes.len() as u64 {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (expected_meta.permissions().mode() & 0o7777) != (expected_mode & 0o7777) {
            return false;
        }
    }
    #[cfg(not(unix))]
    let _ = expected_mode;

    #[cfg(unix)]
    let file = {
        let Ok(fd) = rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        ) else {
            return false;
        };
        File::from(fd)
    };
    #[cfg(not(unix))]
    let Ok(file) = File::open(path) else {
        return false;
    };
    let Ok(opened_meta) = file.metadata() else {
        return false;
    };
    if !opened_meta.file_type().is_file() || opened_meta.len() != expected_bytes.len() as u64 {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if opened_meta.dev() != expected_meta.dev()
            || opened_meta.ino() != expected_meta.ino()
            || (opened_meta.permissions().mode() & 0o7777) != (expected_mode & 0o7777)
        {
            return false;
        }
    }

    let mut existing = Vec::with_capacity(expected_bytes.len());
    file.take(expected_bytes.len() as u64 + 1)
        .read_to_end(&mut existing)
        .is_ok()
        && existing == expected_bytes
}

/// On-disk verification status for a [`TrackedHostFile`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrackedFileStatus {
    /// On-disk regular file exists and its SHA-256 matches the ledger.
    Matches,
    /// File does not exist on disk.
    Missing,
    /// File exists on disk, but its contents or file type no longer match the ledger.
    ModifiedExternally { actual_sha256: Option<String> },
}

/// Verifies whether a tracked host file on disk still matches the SHA-256 recorded in the ledger.
pub fn check_tracked_host_file(entry: &TrackedHostFile) -> Result<TrackedFileStatus, io::Error> {
    let path = Path::new(&entry.path);
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(TrackedFileStatus::Missing),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Ok(TrackedFileStatus::ModifiedExternally { actual_sha256: None });
    }
    if meta.len() > MAX_TRACKED_HOST_FILE_BYTES {
        return Ok(TrackedFileStatus::ModifiedExternally { actual_sha256: None });
    }
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take(MAX_TRACKED_HOST_FILE_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_TRACKED_HOST_FILE_BYTES {
        return Ok(TrackedFileStatus::ModifiedExternally { actual_sha256: None });
    }
    let actual = sha256_hex(&buf);
    if actual.eq_ignore_ascii_case(&entry.sha256) {
        Ok(TrackedFileStatus::Matches)
    } else {
        Ok(TrackedFileStatus::ModifiedExternally {
            actual_sha256: Some(actual),
        })
    }
}

/// Directory specification for Pass 2 untracked host-file scanning.
#[derive(Clone, Debug)]
pub struct WatchedDir<'a> {
    pub dir: &'a Path,
    /// Owned filename prefixes to match (case-insensitive ASCII).
    pub filename_prefixes: &'a [&'a str],
    /// When `true`, also inspect immediate `*.service.d` subdirectories for prefixed drop-ins.
    pub scan_service_dropin_dirs: bool,
}

/// An untracked prefixed file discovered on disk in a watched host directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntrackedHostFile {
    pub path: String,
}

/// Pass 2: scans `watched` directories for files matching owned prefixes that are not in
/// `tracked`. Never deletes anything.
pub fn find_untracked_host_files(
    watched: &[WatchedDir<'_>],
    tracked: &[TrackedHostFile],
) -> Result<Vec<UntrackedHostFile>, io::Error> {
    let tracked_paths: BTreeSet<&Path> = tracked.iter().map(|f| Path::new(&f.path)).collect();
    let mut found = BTreeSet::new();

    for spec in watched {
        match fs::symlink_metadata(spec.dir) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }

        for entry in fs::read_dir(spec.dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let ft = entry.file_type()?;

            if spec.scan_service_dropin_dirs && ft.is_dir() && name.ends_with(".service.d") {
                for sub in fs::read_dir(&path)? {
                    let sub = sub?;
                    let sub_path = sub.path();
                    let Some(sub_name) = sub.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    if matches_any_prefix(&sub_name, spec.filename_prefixes)
                        && !tracked_paths.contains(sub_path.as_path())
                    {
                        found.insert(sub_path.to_string_lossy().into_owned());
                    }
                }
                continue;
            }

            if !ft.is_dir()
                && matches_any_prefix(&name, spec.filename_prefixes)
                && !tracked_paths.contains(path.as_path())
            {
                found.insert(path.to_string_lossy().into_owned());
            }
        }
    }

    Ok(found.into_iter().map(|path| UntrackedHostFile { path }).collect())
}

fn matches_any_prefix(name: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| starts_with_ignore_ascii_case(name, p))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::json;

    use super::*;
    use std::time::Duration;

    use crate::api::{
        ADDRESS_GROUP, FirewallGroup, Legacy, WanSla, firewall_groups_path, group_path, groups_path,
        nat_path, tags_path, wan_slas_path,
    };
    use crate::testkit::{KEY, Server, Site};
    use crate::{Client, Trust};

    fn tmp_dir(label: &str) -> PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "picket-unifi-ledger-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn managed_owner_prefixes_are_strictly_prefix_free_and_within_ui_limit() {
        for &owner in &ManagedOwner::ALL {
            let p = owner.prefix();
            assert!(!p.is_empty(), "{owner:?} prefix must not be empty");
            assert!(p.is_ascii(), "{owner:?} prefix must be ASCII");
            assert!(
                p.ends_with(':'),
                "{owner:?} prefix '{p}' must end with ':' delimiter"
            );
            assert!(
                p.len() < MAX_UNIFI_UI_NAME_LEN,
                "{owner:?} prefix '{p}' exceeds 32-char UI limit"
            );
            assert_eq!(ManagedOwner::owner_of(&owner.format_name("test")), Some(owner));
            assert_eq!(
                ManagedOwner::owner_of(&owner.format_name("test").to_ascii_lowercase()),
                Some(owner)
            );
        }

        // Pairwise strictly prefix-free (case-insensitive).
        for (i, &a) in ManagedOwner::ALL.iter().enumerate() {
            for (j, &b) in ManagedOwner::ALL.iter().enumerate() {
                if i == j {
                    continue;
                }
                assert!(
                    !prefixes_overlap(a.prefix(), b.prefix()),
                    "owner prefixes overlap: '{}' vs '{}'",
                    a.prefix(),
                    b.prefix()
                );
            }
        }

        // Verify non-ASCII names starting near prefix boundaries never panic.
        assert!(!ManagedOwner::Edge.matches_name("é"));
        assert!(!ManagedOwner::Guard.matches_name("🎉PicketGuard:x"));
        assert_eq!(ManagedOwner::owner_of("Unrelated: foo"), None);
    }

    #[test]
    fn colon_delimited_names_fit_32_chars_and_are_accepted_across_unifi_endpoints() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let server = Server::start(
                vec![Site {
                    id: "site1".into(),
                    name: "default".into(),
                    role: "admin".into(),
                    nat: Some(Vec::new()),
                    tags: Some(Vec::new()),
                    ..Site::default()
                }],
                Duration::ZERO,
            )
            .await;
            let client = Client::new(&server.url(), KEY, Trust::Loopback, "picket-unifi-test/1").unwrap();

            let fg_name = ManagedOwner::Guard.format_name("Gateway IPs");
            let sla_name = ManagedOwner::Guard.format_name("WAN SLA (ICMP)");
            let nat_desc = ManagedOwner::Edge.format_name("DNS[0123456789abcdef]");
            let profile_name = ManagedOwner::Profile.format_name("kids");
            let allow_name = ManagedOwner::Allow.format_name("kids");

            for name in [&fg_name, &sla_name, &nat_desc, &profile_name, &allow_name] {
                assert!(
                    name.chars().count() <= MAX_UNIFI_UI_NAME_LEN,
                    "name '{name}' ({} chars) exceeds 32-char UI limit",
                    name.chars().count()
                );
            }

            // 1. Firewall group with `:`
            let fg_body = json!({
                "name": fg_name,
                "group_type": ADDRESS_GROUP,
                "group_members": ["192.0.2.1"]
            });
            let r = client
                .call(
                    http::Method::POST,
                    &firewall_groups_path("default", None),
                    Some(&fg_body),
                    1 << 16,
                )
                .await
                .unwrap();
            let created_fg: Legacy<FirewallGroup> =
                crate::client::decode(&firewall_groups_path("default", None), &r).unwrap();
            let fg = created_fg.ok(&firewall_groups_path("default", None)).unwrap();
            assert_eq!(fg[0].name, fg_name);

            // 2. Custom WAN SLA with `:`
            let sla_body = json!({
                "name": sla_name,
                "monitor_health_type": "ALL",
                "monitors": [{
                    "type": "ICMP",
                    "target": "1.1.1.1",
                    "interval": 5,
                    "time_period": 100,
                    "alert": { "threshold_policy": "CUSTOM", "loss_threshold": 50 }
                }]
            });
            let r = client
                .call(
                    http::Method::POST,
                    &wan_slas_path("default", None),
                    Some(&sla_body),
                    1 << 16,
                )
                .await
                .unwrap();
            let created_sla: WanSla = crate::client::decode(&wan_slas_path("default", None), &r).unwrap();
            assert_eq!(created_sla.name, sla_name);

            // 3. NAT rule with `:`
            let nat_body = json!({
                "enabled": true,
                "description": nat_desc,
                "type": "DNAT",
                "ip_version": "IPV4",
                "protocol": "all",
                "rule_index": 20001,
                "ip_address": "10.0.0.53",
                "source_filter": { "filter_type": "NONE" },
                "destination_filter": { "filter_type": "ADDRESS_AND_PORT", "port": "53" }
            });
            let r = client
                .call(
                    http::Method::POST,
                    &nat_path("default", None),
                    Some(&nat_body),
                    1 << 16,
                )
                .await
                .unwrap();
            let created_nat: serde_json::Value =
                crate::client::decode(&nat_path("default", None), &r).unwrap();
            assert_eq!(created_nat["description"], nat_desc);

            // 4. Client group (`Picket:Default:`) and device tag (`Picket:Allow:`) with `:`
            let grp_body = json!({ "name": profile_name, "type": "CLIENTS", "members": [] });
            let r = client
                .call(
                    http::Method::POST,
                    &group_path("default", None),
                    Some(&grp_body),
                    1 << 16,
                )
                .await
                .unwrap();
            assert!(r.status.is_success());
            let groups: Vec<crate::api::WGroup> = client.get(&groups_path("default"), 1 << 16).await.unwrap();
            assert!(groups.iter().any(|g| g.name == profile_name));

            let tag_body = json!({ "name": allow_name, "member_device_macs": [] });
            let r = client
                .call(
                    http::Method::POST,
                    &tags_path("default", None),
                    Some(&tag_body),
                    1 << 16,
                )
                .await
                .unwrap();
            assert!(r.status.is_success());
            let tags: Vec<crate::api::WTag> = client.get(&tags_path("default", None), 1 << 16).await.unwrap();
            assert!(tags.iter().any(|t| t.name == allow_name));
        });
    }

    #[test]
    fn ledger_roundtrip_preserves_additive_unknown_fields_and_supports_unnamed_resources() {
        let dir = tmp_dir("roundtrip");
        let path = dir.join("unifi-state.json");

        // Write a format-1 ledger with extra fields as a future release might write.
        let future_json = json!({
            "format": 1,
            "owner": "guard",
            "controller_url": "https://127.0.0.1",
            "site": "default",
            "future_top_level": "keep-me",
            "resources": [
                {
                    "logical_key": "dns:local_a",
                    "kind": "dns_record",
                    "unifi_id": "dns-1",
                    "future_resource_field": 42
                },
                {
                    "logical_key": "nat:allow_ntp:wan1",
                    "kind": "nat_rule",
                    "unifi_id": "nat-1",
                    "name": "PicketGuard:Allow NTP W1"
                }
            ],
            "prior": {
                "wan_slas": { "wan1": "" },
                "future_prior_field": true
            },
            "host_files": [
                {
                    "logical_key": "nginx:csp",
                    "path": "/data/unifi-core/config/http/picket-unifi-guard-csp.conf",
                    "sha256": sha256_hex(b"hello"),
                    "lifecycle": "persistent",
                    "future_file_field": "kept"
                }
            ]
        });
        fs::write(&path, serde_json::to_string_pretty(&future_json).unwrap()).unwrap();

        let loaded = StateLedger::load(&path, ManagedOwner::Guard).unwrap();
        assert_eq!(loaded.resources.len(), 2);
        let dns = loaded
            .find_resource("dns:local_a", ResourceKind::DnsRecord)
            .unwrap();
        assert_eq!(dns.name, None);
        assert_eq!(dns.extra.get("future_resource_field"), Some(&json!(42)));
        assert_eq!(loaded.extra.get("future_top_level"), Some(&json!("keep-me")));
        assert_eq!(loaded.prior.extra.get("future_prior_field"), Some(&json!(true)));
        assert_eq!(
            loaded.host_files[0].extra.get("future_file_field"),
            Some(&json!("kept"))
        );

        // Save back atomically and ensure every additive field survived.
        loaded.save_atomic(&path, 0o600).unwrap();
        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.ends_with('\n'));
        let reparsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(reparsed["future_top_level"], "keep-me");
        assert_eq!(reparsed["prior"]["future_prior_field"], true);
        assert_eq!(reparsed["resources"][0]["future_resource_field"], 42);
        assert_eq!(reparsed["host_files"][0]["future_file_field"], "kept");

        // Owner mismatch is rejected.
        assert!(StateLedger::load(&path, ManagedOwner::Edge).is_err());

        // Unsupported format version is rejected.
        fs::write(&path, r#"{"format": 99, "owner": "guard"}"#).unwrap();
        assert!(StateLedger::load(&path, ManagedOwner::Guard).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn obsolete_resources_are_ordered_rules_before_groups_and_slas() {
        let mut ledger = StateLedger::new(ManagedOwner::Guard);
        for (key, kind, id) in [
            ("wan_sla:default", ResourceKind::WanSla, "sla-1"),
            ("firewall_group:gw", ResourceKind::FirewallGroup, "fg-1"),
            ("nat:block_gw", ResourceKind::NatRule, "nat-1"),
            ("fw:policy", ResourceKind::FirewallPolicy, "fp-1"),
            ("nat:keep", ResourceKind::NatRule, "nat-keep"),
        ] {
            ledger.record_resource(TrackedResource {
                logical_key: key.into(),
                kind,
                unifi_id: id.into(),
                name: Some(ManagedOwner::Guard.format_name(key)),
                site: Some("default".into()),
                marker: None,
                released: false,
                networks: BTreeMap::new(),
                extra: BTreeMap::new(),
            });
        }
        ledger.record_resource(TrackedResource {
            logical_key: "nat:released".into(),
            kind: ResourceKind::NatRule,
            unifi_id: "nat-released".into(),
            name: Some("PicketGuard:Admin Taken Over".into()),
            site: Some("default".into()),
            marker: None,
            released: true,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });

        let active = vec![TrackedResource {
            logical_key: "nat:keep".into(),
            kind: ResourceKind::NatRule,
            unifi_id: "nat-keep".into(),
            name: None,
            site: Some("default".into()),
            marker: None,
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        }];
        let obsolete = ledger.obsolete_resources(&active);
        let order: Vec<(ResourceKind, &str)> =
            obsolete.iter().map(|r| (r.kind, r.unifi_id.as_str())).collect();
        assert_eq!(
            order,
            vec![
                (ResourceKind::FirewallPolicy, "fp-1"),
                (ResourceKind::NatRule, "nat-1"),
                (ResourceKind::FirewallGroup, "fg-1"),
                (ResourceKind::WanSla, "sla-1"),
            ]
        );
    }

    /// A resource tracked without its site is tracked at whatever site it is found: else the cleanup of
    /// orphans would delete it.
    #[test]
    fn a_resource_tracked_without_a_site_is_no_orphan() {
        let find = |tracked: Option<&str>, live: Option<&str>| {
            let tracked = TrackedResource {
                logical_key: "nat:x".into(),
                kind: ResourceKind::NatRule,
                unifi_id: "n1".into(),
                name: None,
                site: tracked.map(str::to_owned),
                marker: None,
                released: false,
                networks: BTreeMap::new(),
                extra: BTreeMap::new(),
            };
            let live = LiveResource {
                kind: ResourceKind::NatRule,
                unifi_id: "n1".into(),
                name: "PicketGuard:x".into(),
                site: live.map(str::to_owned),
            };
            find_untracked_resources(ManagedOwner::Guard, &[], &[live], &[tracked]).len()
        };
        assert_eq!(find(Some("default"), Some("default")), 0);
        assert_eq!(find(None, Some("default")), 0);
        assert_eq!(find(Some("default"), None), 0);
        assert_eq!(find(Some("default"), Some("other")), 1);
    }

    /// An empty ledger removes its own file, and never what a link in its place points to or the link.
    #[test]
    fn an_empty_ledger_leaves_a_link_alone() {
        let dir = tmp_dir("empty-link");
        let (target, link) = (dir.join("target"), dir.join("ledger.json"));
        fs::write(&target, "x").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let empty = StateLedger::new(ManagedOwner::Guard);
        empty.save_or_remove_atomic(&link, 0o600).unwrap_err();
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        fs::remove_file(&link).unwrap();
        // Nothing there: nothing to do.
        empty.save_or_remove_atomic(&link, 0o600).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pass2_finds_untracked_unifi_resources_only_for_this_owner() {
        let tracked = vec![TrackedResource {
            logical_key: "nat:allow_ntp".into(),
            kind: ResourceKind::NatRule,
            unifi_id: "nat-tracked".into(),
            name: Some("PicketGuard:Allow NTP W1".into()),
            site: Some("default".into()),
            marker: None,
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        }];
        let live = vec![
            LiveResource {
                kind: ResourceKind::NatRule,
                unifi_id: "nat-tracked".into(),
                name: "PicketGuard:Allow NTP W1".into(),
                site: Some("default".into()),
            },
            LiveResource {
                kind: ResourceKind::FirewallGroup,
                unifi_id: "fg-orphan".into(),
                name: "PicketGuard:Legacy Group".into(),
                site: Some("default".into()),
            },
            LiveResource {
                kind: ResourceKind::NatRule,
                unifi_id: "nat-orphan".into(),
                name: "picketguard:Old Rule".into(),
                site: Some("default".into()),
            },
            // Another owner's prefix must be ignored by Guard's scan.
            LiveResource {
                kind: ResourceKind::NatRule,
                unifi_id: "edge-1".into(),
                name: "PicketEdge:DNS[0123456789abcdef]".into(),
                site: Some("default".into()),
            },
            // Unrelated admin object must be ignored.
            LiveResource {
                kind: ResourceKind::FirewallGroup,
                unifi_id: "admin-1".into(),
                name: "Corporate VPN".into(),
                site: Some("default".into()),
            },
        ];

        let untracked = find_untracked_resources(ManagedOwner::Guard, &[], &live, &tracked);
        assert_eq!(
            untracked,
            vec![
                UntrackedResource {
                    kind: ResourceKind::NatRule,
                    unifi_id: "nat-orphan".into(),
                    name: "picketguard:Old Rule".into(),
                    site: Some("default".into()),
                },
                UntrackedResource {
                    kind: ResourceKind::FirewallGroup,
                    unifi_id: "fg-orphan".into(),
                    name: "PicketGuard:Legacy Group".into(),
                    site: Some("default".into()),
                },
            ]
        );
    }

    #[test]
    fn tracked_host_file_status_and_untracked_dir_scan() {
        let dir = tmp_dir("host-files");
        let http_dir = dir.join("http");
        let dropin_dir = dir.join("systemd/unifi-core.service.d");
        fs::create_dir_all(&http_dir).unwrap();
        fs::create_dir_all(&dropin_dir).unwrap();

        let tracked_path = http_dir.join("picket-unifi-guard-csp.conf");
        let modified_path = http_dir.join("picket-unifi-guard-badge.conf");
        let missing_path = http_dir.join("picket-unifi-guard-gone.conf");
        let orphan_http = http_dir.join("picket-unifi-guard-stale.conf");
        let orphan_dropin = dropin_dir.join("picket-unifi-guard-old.conf");
        let unrelated = http_dir.join("custom-admin.conf");

        fs::write(&tracked_path, b"csp-bytes").unwrap();
        fs::write(&modified_path, b"admin-edited").unwrap();
        fs::write(&orphan_http, b"stale").unwrap();
        fs::write(&orphan_dropin, b"stale-dropin").unwrap();
        fs::write(&unrelated, b"admin").unwrap();

        let tracked_entry = TrackedHostFile {
            logical_key: "nginx:csp".into(),
            path: tracked_path.to_string_lossy().into_owned(),
            sha256: sha256_hex(b"csp-bytes"),
            lifecycle: FileLifecycle::Persistent,
            extra: BTreeMap::new(),
        };
        let modified_entry = TrackedHostFile {
            logical_key: "nginx:badge".into(),
            path: modified_path.to_string_lossy().into_owned(),
            sha256: sha256_hex(b"original-bytes"),
            lifecycle: FileLifecycle::Persistent,
            extra: BTreeMap::new(),
        };
        let missing_entry = TrackedHostFile {
            logical_key: "nginx:gone".into(),
            path: missing_path.to_string_lossy().into_owned(),
            sha256: sha256_hex(b"gone"),
            lifecycle: FileLifecycle::Runtime,
            extra: BTreeMap::new(),
        };

        assert_eq!(
            check_tracked_host_file(&tracked_entry).unwrap(),
            TrackedFileStatus::Matches
        );
        assert_eq!(
            check_tracked_host_file(&modified_entry).unwrap(),
            TrackedFileStatus::ModifiedExternally {
                actual_sha256: Some(sha256_hex(b"admin-edited")),
            }
        );
        assert_eq!(
            check_tracked_host_file(&missing_entry).unwrap(),
            TrackedFileStatus::Missing
        );

        let systemd_root = dir.join("systemd");
        let untracked = find_untracked_host_files(
            &[
                WatchedDir {
                    dir: &http_dir,
                    filename_prefixes: &["picket-unifi-guard"],
                    scan_service_dropin_dirs: false,
                },
                WatchedDir {
                    dir: &systemd_root,
                    filename_prefixes: &["picket-unifi-guard"],
                    scan_service_dropin_dirs: true,
                },
            ],
            &[tracked_entry, modified_entry, missing_entry],
        )
        .unwrap();

        let paths: Vec<String> = untracked.into_iter().map(|u| u.path).collect();
        assert_eq!(
            paths,
            vec![
                orphan_http.to_string_lossy().into_owned(),
                orphan_dropin.to_string_lossy().into_owned(),
            ]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    /// Only a missing file counts as no record. One that can't be read or isn't a plain file may
    /// hold what the owner made on the controller and the host.
    #[test]
    fn a_ledger_or_host_file_that_cant_be_read_is_not_a_missing_one() {
        let dir = tmp_dir("unreadable");
        // A good record, but not at a path of its own.
        let file = dir.join("file");
        StateLedger::new(ManagedOwner::Guard)
            .save_atomic(&file, 0o600)
            .unwrap();
        let written = fs::read(&file).unwrap();
        assert!(StateLedger::load(&file, ManagedOwner::Guard).is_ok());
        // Not found, but for another reason than that it is missing: its parent is a file.
        let below = file.join("unifi-state.json");
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let mut full = StateLedger::new(ManagedOwner::Guard);
        full.backstop_snat_targets.insert("192.0.2.1".parse().unwrap());
        for path in [&below, &link, &dir] {
            assert!(StateLedger::load(path, ManagedOwner::Guard).is_err(), "{path:?}");
            assert!(full.save_atomic(path, 0o600).is_err(), "{path:?}");
            assert!(
                StateLedger::new(ManagedOwner::Guard)
                    .save_or_remove_atomic(path, 0o600)
                    .is_err(),
                "{path:?}"
            );
        }
        assert_eq!(fs::read(&file).unwrap(), written);
        let missing = dir.join("missing.json");
        assert_eq!(
            StateLedger::load(&missing, ManagedOwner::Guard).unwrap(),
            StateLedger::new(ManagedOwner::Guard)
        );

        let entry = |path: &Path| TrackedHostFile {
            logical_key: "nginx:csp".into(),
            path: path.to_string_lossy().into_owned(),
            sha256: sha256_hex(&written),
            lifecycle: FileLifecycle::Persistent,
            extra: BTreeMap::new(),
        };
        assert!(check_tracked_host_file(&entry(&below)).is_err());
        for changed in [&link, &dir] {
            assert_eq!(
                check_tracked_host_file(&entry(changed)).unwrap(),
                TrackedFileStatus::ModifiedExternally { actual_sha256: None }
            );
        }
        let scan = |dir: &Path| {
            let watched = WatchedDir {
                dir,
                filename_prefixes: &["link"],
                scan_service_dropin_dirs: false,
            };
            find_untracked_host_files(&[watched], &[]).map(|found| found.len())
        };
        assert!(scan(&below).is_err());
        assert_eq!(scan(&file).unwrap(), 0);
        assert_eq!(scan(&missing).unwrap(), 0);
        assert_eq!(scan(&dir).unwrap(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Entries are told apart by kind and id, and host files by their path.
    #[test]
    fn a_removal_takes_only_the_named_entry() {
        let mut ledger = StateLedger::new(ManagedOwner::Guard);
        let resource = |key: &str, kind: ResourceKind, id: &str| TrackedResource {
            logical_key: key.into(),
            kind,
            unifi_id: id.into(),
            name: None,
            site: None,
            marker: None,
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        };
        ledger.record_resource(resource("a", ResourceKind::NatRule, "1"));
        ledger.record_resource(resource("a", ResourceKind::FirewallGroup, "1"));
        ledger.record_resource(resource("b", ResourceKind::NatRule, "2"));
        let found = |l: &StateLedger, key, kind| l.find_resource(key, kind).map(|r| r.unifi_id.clone());
        assert_eq!(found(&ledger, "b", ResourceKind::NatRule).as_deref(), Some("2"));
        assert_eq!(found(&ledger, "b", ResourceKind::FirewallGroup), None);
        assert!(!ledger.remove_resource(ResourceKind::FirewallGroup, "2"));
        assert!(ledger.remove_resource(ResourceKind::NatRule, "1"));
        let left: Vec<_> = ledger
            .resources
            .iter()
            .map(|r| (r.kind, r.unifi_id.as_str()))
            .collect();
        assert_eq!(
            left,
            [(ResourceKind::FirewallGroup, "1"), (ResourceKind::NatRule, "2")]
        );

        for path in ["/a", "/b"] {
            ledger.record_host_file(TrackedHostFile {
                logical_key: "nginx".into(),
                path: path.into(),
                sha256: String::new(),
                lifecycle: FileLifecycle::Persistent,
                extra: BTreeMap::new(),
            });
        }
        assert!(!ledger.remove_host_file("/c"));
        assert!(ledger.remove_host_file("/a"));
        assert_eq!(ledger.host_files.len(), 1);
        assert_eq!(ledger.host_files[0].path, "/b");
    }

    #[test]
    fn save_or_remove_deletes_file_when_empty() {
        let dir = tmp_dir("remove-empty");
        let path = dir.join("unifi-state.json");
        let mut ledger = StateLedger::new(ManagedOwner::Edge);
        ledger.record_resource(TrackedResource {
            logical_key: "nat:lan1".into(),
            kind: ResourceKind::NatRule,
            unifi_id: "r1".into(),
            name: Some("PicketEdge:DNS[0123456789abcdef]".into()),
            site: Some("default".into()),
            marker: Some("0123456789abcdef".into()),
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });
        ledger.save_or_remove_atomic(&path, 0o600).unwrap();
        assert!(fs::symlink_metadata(&path).is_ok());

        ledger.remove_resource(ResourceKind::NatRule, "r1");
        assert!(ledger.is_empty());
        ledger.save_or_remove_atomic(&path, 0o600).unwrap();
        assert_eq!(
            fs::symlink_metadata(&path).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_atomic_rejects_oversized_ledger_without_clobbering_existing() {
        let dir = tmp_dir("oversized-save");
        let path = dir.join("unifi-state.json");
        let small = StateLedger::new(ManagedOwner::Guard);
        small.save_atomic(&path, 0o600).unwrap();
        let before = fs::read_to_string(&path).unwrap();

        let mut big = StateLedger::new(ManagedOwner::Guard);
        big.extra.insert(
            "blob".into(),
            serde_json::Value::String("x".repeat(MAX_LEDGER_BYTES as usize + 64)),
        );
        assert!(matches!(
            big.save_atomic(&path, 0o600),
            Err(LedgerError::Invalid(_))
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), before);

        let _ = fs::remove_dir_all(&dir);
    }

    /// Run as root, `picket-edge cleanup-unifi` must leave the edge its ledger.
    #[cfg(unix)]
    #[test]
    fn save_atomic_keeps_the_owner_of_the_ledger_it_replaces() {
        use std::os::unix::fs::{MetadataExt, chown};
        let dir = tmp_dir("keep-owner");
        let path = dir.join("unifi-state.json");
        let mut ledger = StateLedger::new(ManagedOwner::Edge);
        ledger.controller_url = Some("https://192.0.2.1".into());
        ledger.save_atomic(&path, 0o640).unwrap();
        let own = fs::metadata(&path).unwrap().gid();
        let given = if rustix::process::geteuid().is_root() {
            chown(&path, Some(1), Some(1)).is_ok()
        } else {
            let groups = rustix::process::getgroups().unwrap();
            groups
                .into_iter()
                .any(|g| g.as_raw() != own && chown(&path, None, Some(g.as_raw())).is_ok())
        };
        if !given {
            eprintln!("skipped: this user can't give a file another owner");
            return;
        }
        let before = fs::metadata(&path).unwrap();
        ledger.controller_url = Some("https://192.0.2.2".into());
        ledger.save_atomic(&path, 0o640).unwrap();
        let after = fs::metadata(&path).unwrap();
        assert_ne!(after.ino(), before.ino(), "replaced");
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_atomic_is_not_stopped_by_a_file_an_earlier_process_with_the_same_id_left() {
        let dir = tmp_dir("same-id");
        let path = dir.join("state.json");
        // Other tests of this process may take some of the next names first.
        let next = TMP_SEQ.load(Ordering::Relaxed);
        for seq in next..next + 1000 {
            let name = format!(".state.json.tmp.{}.{seq}", std::process::id());
            fs::write(dir.join(name), "cut").unwrap();
        }
        let mut ledger = StateLedger::new(ManagedOwner::Edge);
        ledger.controller_url = Some("https://192.0.2.1".into());
        ledger.save_atomic(&path, 0o640).unwrap();
        assert_eq!(StateLedger::load(&path, ManagedOwner::Edge).unwrap(), ledger);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn save_atomic_skips_disk_write_when_content_and_mode_unchanged() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let dir = tmp_dir("noop-save");
        let path = dir.join("unifi-state.json");
        let mut ledger = StateLedger::new(ManagedOwner::Edge);
        ledger.controller_url = Some("https://127.0.0.1".into());
        ledger.site = Some("default".into());
        ledger.record_resource(TrackedResource {
            logical_key: "nat:lan1:ipv4".into(),
            kind: ResourceKind::NatRule,
            unifi_id: "r1".into(),
            name: Some("PicketEdge:DNS[0123456789abcdef]".into()),
            site: Some("default".into()),
            marker: Some("0123456789abcdef".into()),
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });

        ledger.save_atomic(&path, 0o640).unwrap();
        let meta_initial = fs::symlink_metadata(&path).unwrap();

        // Saving the exact same ledger with the same mode must not replace the file (same inode).
        ledger.save_atomic(&path, 0o640).unwrap();
        let meta_noop = fs::symlink_metadata(&path).unwrap();
        assert_eq!(meta_noop.ino(), meta_initial.ino());

        // Tightening permissions must atomically rewrite to enforce the requested mode.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        ledger.save_atomic(&path, 0o640).unwrap();
        let meta_rechmod = fs::symlink_metadata(&path).unwrap();
        assert_ne!(meta_rechmod.ino(), meta_initial.ino());
        assert_eq!(meta_rechmod.permissions().mode() & 0o7777, 0o640);

        // Changing a resource must rewrite.
        ledger.record_resource(TrackedResource {
            logical_key: "nat:lan2:ipv4".into(),
            kind: ResourceKind::NatRule,
            unifi_id: "r2".into(),
            name: Some("PicketEdge:DNS[fedcba9876543210]".into()),
            site: Some("default".into()),
            marker: Some("fedcba9876543210".into()),
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });
        ledger.save_atomic(&path, 0o640).unwrap();
        let meta_changed = fs::symlink_metadata(&path).unwrap();
        assert_ne!(meta_changed.ino(), meta_rechmod.ino());

        let _ = fs::remove_dir_all(&dir);
    }
}
