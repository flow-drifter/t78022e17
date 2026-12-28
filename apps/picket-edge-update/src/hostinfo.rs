//! Host facts `install` checks: the mount table (for the SSD, edge-unifi.md §1 and §2 step 4),
//! the UniFi OS version against `packaging/firmware.json`, and the device model (§1).

use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;

/// One `/proc/self/mountinfo` line, as far as the updater needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    /// Mount ID (field 1 of `/proc/self/mountinfo`).
    pub id: u32,
    /// Parent mount ID (field 2 of `/proc/self/mountinfo`).
    pub parent_id: u32,
    /// `major:minor` of the mounted filesystem.
    pub dev: String,
    pub mount_point: String,
    /// Filesystem type (first field after ` - `).
    pub fstype: String,
    /// Mount source (second field after ` - `, e.g. `/dev/md3` or `tmpfs`).
    pub source: String,
}

/// Parses `/proc/self/mountinfo` (proc(5)); malformed lines are skipped.
pub fn parse_mountinfo(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split(' ');
            let id: u32 = f.next()?.parse().ok()?;
            let parent_id: u32 = f.next()?.parse().ok()?;
            let dev = f.next()?;
            let _root = f.next()?;
            let mp = f.next()?;
            if !dev.contains(':') || !mp.starts_with('/') {
                return None;
            }
            let (fstype, source) = if f.any(|tok| tok == "-") {
                (
                    f.next().unwrap_or_default().to_string(),
                    f.next().map(unescape_octal).unwrap_or_default(),
                )
            } else {
                (String::new(), String::new())
            };
            Some(Mount {
                id,
                parent_id,
                dev: dev.to_string(),
                mount_point: unescape_octal(mp),
                fstype,
                source,
            })
        })
        .collect()
}

/// Undoes the kernel's `\ooo` escapes (space, tab, newline, backslash).
fn unescape_octal(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            let v = (b[i + 1] - b'0') as u32 * 64 + (b[i + 2] - b'0') as u32 * 8 + (b[i + 3] - b'0') as u32;
            if let Ok(v) = u8::try_from(v) {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Returns a boolean mask marking mounts that are visible (not directly overmounted by a child at
/// the same mount point and not mounted strictly beneath an overmounted ancestor).
fn visible_mask(mounts: &[Mount]) -> Vec<bool> {
    let idx_by_id: HashMap<u32, usize> = mounts.iter().enumerate().map(|(i, m)| (m.id, i)).collect();
    let mut overmounted = vec![false; mounts.len()];
    for (i, m) in mounts.iter().enumerate() {
        if let Some(&parent) = idx_by_id.get(&m.parent_id)
            && parent != i
            && mounts[parent].mount_point == m.mount_point
        {
            overmounted[parent] = true;
        }
    }
    // 0 = unvisited, 1 = visiting (cycle), 2 = reachable, 3 = hidden beneath an overmount.
    let mut state = vec![0u8; mounts.len()];
    let mut trail = Vec::new();
    for start in 0..mounts.len() {
        if state[start] != 0 {
            continue;
        }
        trail.clear();
        let mut cur = start;
        let reachable = loop {
            if state[cur] != 0 {
                break state[cur] == 2;
            }
            state[cur] = 1;
            trail.push(cur);
            let Some(&parent) = idx_by_id.get(&mounts[cur].parent_id) else {
                break true;
            };
            if parent == cur {
                break true;
            }
            // An overmount stacks on its parent at the same mount point (`cur.mp == parent.mp`);
            // any child mounted strictly beneath an overmounted ancestor (`cur.mp != parent.mp`)
            // is hidden behind the overmount.
            if overmounted[parent] && mounts[cur].mount_point != mounts[parent].mount_point {
                break false;
            }
            cur = parent;
        };
        let resolved = if reachable { 2 } else { 3 };
        for idx in trail.drain(..) {
            state[idx] = resolved;
        }
    }
    (0..mounts.len())
        .map(|i| !overmounted[i] && state[i] == 2)
        .collect()
}

/// Looks up one mount entry by its kernel mount ID (field 1 of `mountinfo`).
pub fn mount_by_id(mounts: &[Mount], id: u32) -> Option<&Mount> {
    mounts.iter().rev().find(|m| m.id == id)
}

/// The visible mount at exactly `path` (the last one wins: later mounts hide earlier ones).
pub fn mount_at<'a>(mounts: &'a [Mount], path: &str) -> Option<&'a Mount> {
    let vis = visible_mask(mounts);
    mounts
        .iter()
        .enumerate()
        .rev()
        .find(|&(i, m)| vis[i] && m.mount_point == path)
        .map(|(_, m)| m)
}

/// The visible mount `path` lives on: the deepest non-hidden mount point that contains it.
pub fn mount_containing<'a>(mounts: &'a [Mount], path: &str) -> Option<&'a Mount> {
    let vis = visible_mask(mounts);
    let p = Path::new(path);
    mounts
        .iter()
        .enumerate()
        .filter(|&(i, m)| vis[i] && p.starts_with(&m.mount_point))
        .max_by_key(|(i, m)| (Path::new(&m.mount_point).components().count(), *i))
        .map(|(_, m)| m)
}

/// Pseudo, virtual, or read-only image filesystems that are never a valid SSD storage mount.
const DISALLOWED_SSD_FSTYPES: [&str; 10] = [
    "", "tmpfs", "ramfs", "overlay", "squashfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2",
];

fn is_block_device_source(source: &str) -> bool {
    source
        .strip_prefix("/dev/")
        .is_some_and(|rest| !rest.is_empty() && !rest.starts_with(".."))
}

/// Why [`ssd_mount_usable`] rejected a resolved SSD parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SsdMountError {
    /// Not on a usable storage mount point yet (drive isn't mounted).
    Unmounted(String),
    /// Directly mounted on a disallowed pseudo/virtual filesystem (e.g. `tmpfs`, `overlay`).
    UnsupportedFilesystem(String),
    /// Mounted on the same filesystem as `data_dir`.
    SameFilesystem(String),
    /// A mount `install` doesn't pick on its own ([`auto_ssd_mount_usable`]).
    NotAutomatic(String),
}

impl std::fmt::Display for SsdMountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SsdMountError::Unmounted(s)
            | SsdMountError::UnsupportedFilesystem(s)
            | SsdMountError::SameFilesystem(s)
            | SsdMountError::NotAutomatic(s) => f.write_str(s),
        }
    }
}

/// The SSD rule of `install` step 4: `ssd_parent` (already symlink-resolved) sits on a non-root
/// storage mount point (not a pseudo/virtual/overlay filesystem; for nested parents, backed by a
/// `/dev/...` block-device source) whose filesystem differs from `data_dir`'s. Returns that mount
/// so callers can point systemd's `ReadWritePaths=-…` at the real mount point.
pub fn ssd_mount_usable<'a>(
    mounts: &'a [Mount],
    ssd_parent: &str,
    data_dir: &str,
) -> Result<&'a Mount, SsdMountError> {
    let Some(pm) = mount_containing(mounts, ssd_parent) else {
        return Err(SsdMountError::Unmounted(format!(
            "{ssd_parent} isn't on a mount point (is the SSD mounted?)"
        )));
    };
    if pm.mount_point == "/" {
        return Err(SsdMountError::Unmounted(format!(
            "{ssd_parent} isn't under a separate mount point (is the SSD mounted?)"
        )));
    }
    let nested = ssd_parent != pm.mount_point;
    if DISALLOWED_SSD_FSTYPES.contains(&pm.fstype.as_str()) {
        let msg = format!(
            "{ssd_parent} is on {} ({}), not a storage mount (is the SSD mounted?)",
            if pm.fstype.is_empty() {
                "an unknown filesystem"
            } else {
                &pm.fstype
            },
            pm.mount_point
        );
        return Err(if nested {
            SsdMountError::Unmounted(msg)
        } else {
            SsdMountError::UnsupportedFilesystem(msg)
        });
    }
    if nested && !is_block_device_source(&pm.source) {
        return Err(SsdMountError::Unmounted(format!(
            "{ssd_parent} is under non-block mount {} ({}); mount the SSD directly or on a block device",
            pm.mount_point, pm.source
        )));
    }
    match mount_containing(mounts, data_dir) {
        Some(dm) if dm.dev == pm.dev => Err(SsdMountError::SameFilesystem(format!(
            "{ssd_parent} is on the same filesystem as {data_dir} ({})",
            pm.dev
        ))),
        _ => Ok(pm),
    }
}

/// [`ssd_mount_usable`] for a drive `edge.json` doesn't name: `srv`, the resolved `/srv`, must be
/// `/volume/<uuid>/.srv` on a mount at `/volume/<uuid>` (where UniFi OS mounts its drive), from a
/// block device that isn't internal flash or virtual. Only a `srv` on `/` counts as unmounted; on
/// any other mount it isn't the drive's place, and nothing may be granted there.
pub fn auto_ssd_mount_usable<'a>(
    mounts: &'a [Mount],
    srv: &str,
    data_dir: &str,
) -> Result<&'a Mount, SsdMountError> {
    let m = match ssd_mount_usable(mounts, srv, data_dir) {
        Err(SsdMountError::Unmounted(why))
            if mount_containing(mounts, srv).is_none_or(|m| m.mount_point != "/") =>
        {
            return Err(SsdMountError::NotAutomatic(why));
        }
        r => r?,
    };
    let volume = srv
        .strip_suffix("/.srv")
        .filter(|v| *v == m.mount_point && v.strip_prefix("/volume/").is_some_and(is_uuid));
    if volume.is_none() {
        return Err(SsdMountError::NotAutomatic(format!(
            "/srv is {srv} on the mount {}, not .srv on a /volume/<uuid> mount",
            m.mount_point
        )));
    }
    let device = m.source.strip_prefix("/dev/").unwrap_or_default();
    if !is_block_device_source(&m.source)
        || ["mmcblk", "mtdblock", "loop", "zram"]
            .iter()
            .any(|p| device.starts_with(p))
    {
        return Err(SsdMountError::NotAutomatic(format!(
            "{srv} is on {}, which is internal flash or not a drive",
            m.source
        )));
    }
    Ok(m)
}

/// 8-4-4-4-12 hex digits.
fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// `packaging/firmware.json`: the minimum UniFi OS version per target (edge-unifi.md §1).
pub const FIRMWARE_JSON: &str = include_str!("../../../packaging/firmware.json");

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct FirmwareMin {
    pub target: String,
    pub min: String,
}

pub fn firmware_minimums() -> Vec<FirmwareMin> {
    serde_json::from_str(FIRMWARE_JSON).unwrap_or_default()
}

/// `/usr/lib/version` → (target, version): the first field and the `vX.Y.Z` field
/// (`UCGF.ipq9574.v6.0.17.…` is `UCGF`, `6.0.17`).
pub fn parse_usr_lib_version(text: &str) -> Option<(String, String)> {
    let line = text.lines().next()?.trim();
    let fields: Vec<&str> = line.split('.').collect();
    let target = fields.first().filter(|t| !t.is_empty())?.to_string();
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    for i in 1..fields.len() {
        let Some(major) = fields[i].strip_prefix('v') else {
            continue;
        };
        if digits(major)
            && fields.get(i + 1).is_some_and(|f| digits(f))
            && fields.get(i + 2).is_some_and(|f| digits(f))
        {
            return Some((target, format!("{major}.{}.{}", fields[i + 1], fields[i + 2])));
        }
    }
    None
}

/// `install`'s firmware warning, if any: below the minimum for its target, or unreadable.
pub fn firmware_warning(usr_lib_version: Option<&str>, mins: &[FirmwareMin]) -> Option<String> {
    let Some(text) = usr_lib_version else {
        return Some("can't read /usr/lib/version to check the UniFi OS version".into());
    };
    let Some((target, version)) = parse_usr_lib_version(text) else {
        return Some(format!("can't parse /usr/lib/version ({:?})", text.trim()));
    };
    let Some(min) = mins.iter().find(|m| m.target == target) else {
        return Some(format!(
            "no minimum UniFi OS version is known for target {target}"
        ));
    };
    match crate::api::compare_versions(&version, &min.min) {
        Some(std::cmp::Ordering::Less) => Some(format!(
            "UniFi OS {version} is below the minimum {} for {target}",
            min.min
        )),
        Some(_) => None,
        None => Some(format!(
            "can't compare UniFi OS version {version} with {}",
            min.min
        )),
    }
}

/// The model `install` expects (edge-unifi.md §1).
pub const EXPECTED_MODEL: &str = "UniFi Cloud Gateway Fiber";

#[cfg(test)]
mod tests {
    use super::*;

    const MOUNTINFO: &str = "\
22 1 179:2 / / rw,relatime shared:1 - ext4 /dev/root rw
30 22 179:5 / /data rw,noatime shared:2 - ext4 /dev/mmcblk0p5 rw
31 22 0:25 / /run rw,nosuid shared:3 - tmpfs tmpfs rw
40 22 259:1 / /volume1 rw,relatime shared:9 - ext4 /dev/nvme0n1p1 rw
41 22 259:1 /.srv /srv rw,relatime shared:9 - ext4 /dev/nvme0n1p1 rw
42 22 0:50 / /mnt/with\\040space rw - tmpfs tmpfs rw
garbage line
";

    #[test]
    fn mountinfo() {
        let m = parse_mountinfo(MOUNTINFO);
        assert_eq!(m.len(), 6);
        assert_eq!(m[5].mount_point, "/mnt/with space");
        assert_eq!(mount_at(&m, "/volume1").unwrap().dev, "259:1");
        assert!(mount_at(&m, "/volume2").is_none());
        assert_eq!(mount_containing(&m, "/data/picket/var").unwrap().dev, "179:5");
        assert_eq!(mount_containing(&m, "/datax").unwrap().dev, "179:2");
        assert_eq!(
            ssd_mount_usable(&m, "/volume1", "/data/picket/var")
                .unwrap()
                .mount_point,
            "/volume1"
        );
        // Nested directory under an SSD mount point (e.g. UCG-Fiber `/volume/<uuid>/.srv`).
        assert_eq!(
            ssd_mount_usable(&m, "/volume1/.srv", "/data/picket/var")
                .unwrap()
                .mount_point,
            "/volume1"
        );
        assert!(
            ssd_mount_usable(&m, "/volume2", "/data/picket/var")
                .unwrap_err()
                .to_string()
                .contains("separate mount point")
        );
        assert!(
            ssd_mount_usable(&m, "/data", "/data/picket/var")
                .unwrap_err()
                .to_string()
                .contains("same filesystem")
        );
        assert!(
            ssd_mount_usable(&m, "/data/nested", "/data/picket/var")
                .unwrap_err()
                .to_string()
                .contains("same filesystem")
        );
        // An empty mount hiding a drive (a later mount at the same point) wins.
        let hidden = format!("{MOUNTINFO}50 40 179:5 /picket/var /volume1 rw - ext4 /dev/mmcblk0p5 rw\n");
        let m = parse_mountinfo(&hidden);
        assert!(ssd_mount_usable(&m, "/volume1", "/data/picket/var").is_err());

        // Overmount at `/volume1` hides both the older `/volume1` (40) and its child mount at
        // `/volume1/.srv` (41), so `/volume1/.srv` resolves on the visible overmount (50).
        let overmounted = "\
22 1 179:2 / / rw - ext4 /dev/root rw
30 22 179:5 / /data rw - ext4 /dev/mmcblk0p5 rw
40 22 259:1 / /volume1 rw - ext4 /dev/nvme0n1p1 rw
41 40 259:2 / /volume1/.srv rw - ext4 /dev/nvme0n1p2 rw
50 40 259:3 / /volume1 rw - ext4 /dev/nvme1n1p1 rw
";
        let m = parse_mountinfo(overmounted);
        let got = mount_containing(&m, "/volume1/.srv").unwrap();
        assert_eq!(got.id, 50);
        assert_eq!(got.dev, "259:3");
        assert_eq!(got.mount_point, "/volume1");
        assert_eq!(
            ssd_mount_usable(&m, "/volume1/.srv", "/data/picket/var")
                .unwrap()
                .id,
            50
        );
        // A new child mount attached under the visible overmount (50) IS visible.
        let with_new_child =
            format!("{overmounted}51 50 259:4 / /volume1/.srv rw - ext4 /dev/nvme1n1p2 rw\n");
        let m = parse_mountinfo(&with_new_child);
        let got = mount_containing(&m, "/volume1/.srv").unwrap();
        assert_eq!(got.id, 51);
        assert_eq!(got.dev, "259:4");

        // Linux 6.8+ sorts mountinfo by ascending mnt_id and recycles IDs: a newer overmount (45)
        // listed BEFORE its parent (100) still wins, and hides 100's child (101).
        let recycled_id = "\
22 1 179:2 / / rw - ext4 /dev/root rw
30 22 179:5 / /data rw - ext4 /dev/mmcblk0p5 rw
45 100 259:3 / /volume1 rw - ext4 /dev/nvme1n1p1 rw
100 22 259:1 / /volume1 rw - ext4 /dev/nvme0n1p1 rw
101 100 259:2 / /volume1/.srv rw - ext4 /dev/nvme0n1p2 rw
";
        let m = parse_mountinfo(recycled_id);
        assert_eq!(mount_at(&m, "/volume1").unwrap().id, 45);
        assert_eq!(mount_containing(&m, "/volume1/.srv").unwrap().id, 45);

        // A hidden child of an overmounted ancestor (99) listed AFTER a visible child (12) at the
        // same path must not shadow the visible child.
        let reordered_child = "\
22 1 179:2 / / rw - ext4 /dev/root rw
12 50 259:4 / /volume1/.srv rw - ext4 /dev/nvme1n1p2 rw
40 22 259:1 / /volume1 rw - ext4 /dev/nvme0n1p1 rw
50 40 259:3 / /volume1 rw - ext4 /dev/nvme1n1p1 rw
99 40 259:2 / /volume1/.srv rw - ext4 /dev/nvme0n1p2 rw
";
        let m = parse_mountinfo(reordered_child);
        assert_eq!(mount_at(&m, "/volume1/.srv").unwrap().id, 12);
        assert_eq!(mount_containing(&m, "/volume1/.srv").unwrap().id, 12);

        // Pseudo/virtual/read-only image filesystems are rejected everywhere, and nested parents
        // require a `/dev/...` block-device source.
        for fs in [
            "tmpfs", "ramfs", "overlay", "squashfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2",
        ] {
            let line = format!(
                "22 1 179:2 / / rw - ext4 /dev/root rw\n\
                 31 22 0:25 / /run rw - {fs} {fs} rw\n"
            );
            let parsed = parse_mountinfo(&line);
            assert!(
                matches!(
                    ssd_mount_usable(&parsed, "/run", "/data/picket/var"),
                    Err(SsdMountError::UnsupportedFilesystem(_))
                ),
                "{fs} direct"
            );
            assert!(
                matches!(
                    ssd_mount_usable(&parsed, "/run/media/ssd", "/data/picket/var"),
                    Err(SsdMountError::Unmounted(_))
                ),
                "{fs} nested"
            );
        }
        let non_block = parse_mountinfo(
            "22 1 179:2 / / rw - ext4 /dev/root rw\n\
             40 22 0:90 / /mnt/share rw - nfs4 192.0.2.10:/export rw\n",
        );
        assert!(ssd_mount_usable(&non_block, "/mnt/share", "/data/picket/var").is_ok());
        assert!(matches!(
            ssd_mount_usable(&non_block, "/mnt/share/sub", "/data/picket/var"),
            Err(SsdMountError::Unmounted(_))
        ));
    }

    #[test]
    fn shared_mountinfo_visibility_vectors() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mountinfo-visibility.txt");
        let text = std::fs::read_to_string(&path).expect("shared mountinfo visibility fixture");
        let mut cases = 0;
        for block in text.split("\n===\n") {
            let Some((head, table)) = block.split_once("\n---\n") else {
                continue;
            };
            let mounts = parse_mountinfo(table);
            let mut name = "";
            for line in head.lines().map(str::trim) {
                if let Some(n) = line.strip_prefix("name:") {
                    name = n.trim();
                } else if let Some(q) = line.strip_prefix("query:") {
                    let (p, want) = q.split_once("=>").unwrap();
                    let got = mount_containing(&mounts, p.trim()).map(|m| m.dev.as_str());
                    let want = want.trim();
                    let expect = (want != "NONE").then_some(want);
                    assert_eq!(got, expect, "{name}: {}", p.trim());
                    cases += 1;
                }
            }
        }
        assert!(cases >= 10, "expected shared visibility vectors, got {cases}");
    }

    #[test]
    fn firmware() {
        assert_eq!(
            parse_usr_lib_version("UCGF.ipq9574.v6.0.17.0e5e4e1.250430.1720\n"),
            Some(("UCGF".into(), "6.0.17".into()))
        );
        assert_eq!(
            parse_usr_lib_version("UCGF.ipq9574.v10.2.3"),
            Some(("UCGF".into(), "10.2.3".into()))
        );
        assert_eq!(parse_usr_lib_version("UCGF.ipq9574"), None);
        assert_eq!(parse_usr_lib_version(""), None);
        let mins = firmware_minimums();
        assert_eq!(
            mins,
            vec![
                FirmwareMin {
                    target: "UCGF".into(),
                    min: "6.0.19".into()
                },
                // Core compares it with what the controller says.
                FirmwareMin {
                    target: "UniFi Network".into(),
                    min: "11.1.65".into()
                }
            ]
        );
        assert_eq!(firmware_warning(Some("UCGF.ipq9574.v6.0.19.x"), &mins), None);
        assert_eq!(firmware_warning(Some("UCGF.ipq9574.v6.1.2.x"), &mins), None);
        assert!(
            firmware_warning(Some("UCGF.ipq9574.v6.0.18.x"), &mins)
                .unwrap()
                .contains("below the minimum")
        );
        assert!(
            firmware_warning(Some("UDMPRO.al324.v4.0.0.x"), &mins)
                .unwrap()
                .contains("no minimum")
        );
        assert!(firmware_warning(None, &mins).is_some());
    }

    mod firmware_build_support {
        include!("../../../build-support/firmware.rs");

        #[test]
        fn packaged_firmware_and_rules_match_updater_compare_versions() {
            assert!(validate_firmware(super::FIRMWARE_JSON).is_ok());
            let max = u64::MAX.to_string();
            let over = (u128::from(u64::MAX) + 1).to_string();
            for v in [
                "0.0.0",
                "6.0.17",
                &format!("{max}.0.0"),
                "",
                "6",
                "6.0",
                "6.0.17.1",
                "6..17",
                "v6.0.17",
                "+6.0.17",
                "6.0.17-rc1",
                "6.0.17\n",
                &format!("{over}.0.0"),
                &format!("0.{over}.0"),
                &format!("0.0.{over}"),
            ] {
                let json = serde_json::json!([{"target": "UCGF", "min": v}]).to_string();
                assert_eq!(
                    validate_firmware(&json).is_ok(),
                    crate::api::compare_versions(v, v).is_some(),
                    "{v:?}"
                );
            }
        }
    }
}
