use std::fs;
use std::io::{ErrorKind, Write as _};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};

use crate::command::system_command;
use crate::config::ConsoleCspConfig;

pub const DEFAULT_UNIFI_HTTP_CONFIG_DIR: &str = "/data/unifi-core/config/http";
pub const DEFAULT_UNIFI_VENDOR_HTTP_DIR: &str = "/usr/share/unifi-core/http";
pub const DEFAULT_UNIFI_NETWORK_IMAGES_DIR: &str = "/usr/lib/unifi/webapps/ROOT/app-unifi/react/images";
pub const CSP_CONFIG_FILENAME: &str = "shared-runnable-picket-csp.conf";
pub const MANAGED_HEADER: &str = "# Managed by picket-unifi-guard; do not edit manually.";
const REQUIRED_VENDOR_HTTP_INCLUDES: [&str; 3] = ["cors.conf", "security.conf", "auth.conf"];
const CONSOLE_CSP_TEMPLATE: &str = include_str!("../nginx/console-csp.conf");
const NETWORK_ICON_FALLBACK_TEMPLATE: &str = include_str!("../nginx/network-icon-fallback.conf");
pub const NGINX_PID_PATH: &str = "/run/nginx.pid";
/// `add_header_inherit merge` was introduced in nginx 1.29.3.
pub const MIN_NGINX_VERSION: (u32, u32, u32) = (1, 29, 3);

/// Local-only Content-Security-Policy for the UniFi OS / Network web console.
///
/// Allows inline script/style (used by `window.UNIFI_OS_MANIFEST` and Emotion), WebAssembly and
/// `new Function` (used by Network React bundles), `blob:` Web Workers/downloads, `data:` SVGs and
/// fonts, and same-origin `wss:` WebSockets (`'self'`), while blocking all non-local hosts such as
/// `images.svc.ui.com`, `static.ui.com`, `fonts.googleapis.com`, `api.maptiler.com`, and
/// `statsigapi.net`.
pub const DEFAULT_CONSOLE_CSP: &str = "default-src 'self'; \
script-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval' blob:; \
style-src 'self' 'unsafe-inline' blob:; \
img-src 'self' data: blob:; \
font-src 'self' data:; \
connect-src 'self' data: blob:; \
worker-src 'self' blob:; \
child-src 'self' blob:; \
media-src 'self' data: blob:; \
frame-src 'self' blob:; \
object-src 'none';";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
const TEMP_PREFIX: &str = ".picket-managed.tmp.";

pub trait NginxControl {
    fn is_running(&self) -> bool;
    fn version(&self) -> Result<(u32, u32, u32)>;
    fn supports_sub_filter(&self) -> Result<bool>;
    fn test_config(&self) -> Result<()>;
    fn reload(&self) -> Result<()>;
    /// Whether the running nginx listens on TCP `port` of 127.0.0.1.
    fn listens_on(&self, port: u16) -> Result<bool>;
}

pub struct SystemNginx {
    pid_path: PathBuf,
}

impl Default for SystemNginx {
    fn default() -> Self {
        Self {
            pid_path: PathBuf::from(NGINX_PID_PATH),
        }
    }
}

/// Runs `nginx` with `args`; a failed exit is an error carrying its stderr.
fn run_nginx(args: &[&str]) -> Result<Output> {
    let cmd = format!("nginx {}", args.join(" "));
    let out = system_command("nginx")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("failed executing `{cmd}`"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("`{cmd}` failed ({}): {}", out.status, stderr.trim());
    }
    Ok(out)
}

impl NginxControl for SystemNginx {
    fn is_running(&self) -> bool {
        nginx_pid_is_alive(&self.pid_path)
    }

    fn version(&self) -> Result<(u32, u32, u32)> {
        let out = run_nginx(&["-v"])?;
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        parse_nginx_version(&combined)
            .with_context(|| format!("could not parse nginx version from: {}", combined.trim()))
    }

    fn supports_sub_filter(&self) -> Result<bool> {
        let out = run_nginx(&["-V"])?;
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        Ok(parse_nginx_supports_sub_filter(&combined))
    }

    fn test_config(&self) -> Result<()> {
        run_nginx(&["-t"]).map(drop)
    }

    fn reload(&self) -> Result<()> {
        run_nginx(&["-s", "reload"]).map(drop)
    }

    fn listens_on(&self, port: u16) -> Result<bool> {
        nginx_pid(&self.pid_path).map_or(Ok(false), |pid| process_listens_on(pid, port))
    }
}

/// Whether some process has TCP `port` of 127.0.0.1, so that nginx could not open it. `nginx -t`
/// accepts such a port, and `nginx -s reload` exits 0 although nginx then keeps its old configuration.
pub fn loopback_port_in_use(port: u16) -> Result<bool> {
    match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
        Ok(_) => Ok(false),
        Err(err) if err.kind() == ErrorKind::AddrInUse => Ok(true),
        Err(err) => Err(err).with_context(|| format!("cannot test whether TCP port {port} is free")),
    }
}

/// Whether process `pid` holds a listening IPv4 socket that takes connections to 127.0.0.1:`port`.
fn process_listens_on(pid: u32, port: u16) -> Result<bool> {
    const TCP_TABLE: &str = "/proc/net/tcp";
    let table = fs::read_to_string(TCP_TABLE).with_context(|| format!("cannot read {TCP_TABLE}"))?;
    let sockets: Vec<String> = table
        .lines()
        .filter_map(|line| loopback_listener_inode(line, port))
        .map(|inode| format!("socket:[{inode}]"))
        .collect();
    if sockets.is_empty() {
        return Ok(false);
    }
    let fd_dir = format!("/proc/{pid}/fd");
    let entries = match fs::read_dir(&fd_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err).with_context(|| format!("cannot read {fd_dir}")),
    };
    // A descriptor closed meanwhile is not a listener.
    Ok(entries
        .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
        .any(|target| sockets.iter().any(|socket| target == Path::new(socket))))
}

/// The socket inode in a line of `/proc/net/tcp`, if it listens on `port` of 127.0.0.1 or 0.0.0.0.
fn loopback_listener_inode(line: &str, port: u16) -> Option<&str> {
    const LISTEN: &str = "0A";
    let mut fields = line.split_whitespace();
    let (addr, local_port) = fields.nth(1)?.split_once(':')?;
    // The kernel prints the address as a number in the machine's own byte order.
    let addr = Ipv4Addr::from(u32::from_str_radix(addr, 16).ok()?.to_ne_bytes());
    if fields.nth(1)? != LISTEN
        || u16::from_str_radix(local_port, 16).ok()? != port
        || ![Ipv4Addr::LOCALHOST, Ipv4Addr::UNSPECIFIED].contains(&addr)
    {
        return None;
    }
    fields.nth(5)
}

pub fn csp_config_path(http_config_dir: &Path) -> PathBuf {
    http_config_dir.join(CSP_CONFIG_FILENAME)
}

pub fn parse_nginx_version(text: &str) -> Option<(u32, u32, u32)> {
    let idx = text.find("nginx/")?;
    let rest = &text[idx + "nginx/".len()..];
    let ver_token: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut parts = ver_token.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next()?.parse::<u32>().ok()?;
    Some((major, minor, patch))
}

pub fn supports_add_header_inherit(version: (u32, u32, u32)) -> bool {
    version >= MIN_NGINX_VERSION
}

pub fn parse_nginx_supports_sub_filter(nginx_v_output: &str) -> bool {
    nginx_v_output
        .split_whitespace()
        .any(|tok| tok == "--with-http_sub_module")
}

#[derive(Clone, Copy, Debug)]
pub struct CspPaths<'a> {
    pub http_config_dir: &'a Path,
    pub vendor_http_dir: Option<&'a Path>,
    pub network_images_dir: Option<&'a Path>,
}

impl Default for CspPaths<'static> {
    fn default() -> Self {
        Self {
            http_config_dir: Path::new(DEFAULT_UNIFI_HTTP_CONFIG_DIR),
            vendor_http_dir: Some(Path::new(DEFAULT_UNIFI_VENDOR_HTTP_DIR)),
            network_images_dir: Some(Path::new(DEFAULT_UNIFI_NETWORK_IMAGES_DIR)),
        }
    }
}

/// Renders the managed nginx drop-in from `nginx/console-csp.conf`, appending
/// `nginx/network-icon-fallback.conf` when both the required UniFi nginx include snippets and the
/// bundled `uidb/` icon directory exist on disk.
///
/// Under a local-only CSP, UniFi Network's `DeviceImage` component falls back from
/// `images.svc.ui.com` to bundled local PNGs, exposing two upstream UniFi UI bugs:
/// - `DeviceImage` requests sizes `64`, `192`, or `512` (never `96`), while bundled `topology`
///   and `nopadding` PNGs on disk are only `_96.png` (`default` is `_64.png`).
/// - The dashboard console header (and roaming view) renders an unconnected `DeviceImage`
///   without `imagePath` or `theme`, requesting `/network/<site>/undefined/uidb/..._192.png`
///   and `/network/<site>/undefined/ui_topology_fallback_undefined.png`.
///
/// Each `try_files` checks the exact requested filename first (and ends in `=404`), so any future
/// UniFi update that ships the requested size or updated icon hash is served directly without
/// shadowing.
pub fn render_csp_nginx_conf(cfg: &ConsoleCspConfig, paths: CspPaths<'_>) -> String {
    let header = if cfg.report_only {
        "Content-Security-Policy-Report-Only"
    } else {
        "Content-Security-Policy"
    };
    let mut out = CONSOLE_CSP_TEMPLATE
        .replace("{{CSP_HEADER}}", header)
        .replace("{{CSP_POLICY}}", &cfg.policy);

    let (Some(vendor_dir), Some(images_dir)) = (paths.vendor_http_dir, paths.network_images_dir) else {
        return out;
    };
    let vendor_includes_present = REQUIRED_VENDOR_HTTP_INCLUDES
        .iter()
        .all(|name| fs::metadata(vendor_dir.join(name)).is_ok_and(|meta| meta.is_file()));
    let uidb_dir_present = fs::metadata(images_dir.join("uidb")).is_ok_and(|meta| meta.is_dir());
    if !vendor_includes_present || !uidb_dir_present {
        return out;
    }

    let vendor_dir_str = vendor_dir.display().to_string();
    let images_dir_str = images_dir.display().to_string();
    let fallback = NETWORK_ICON_FALLBACK_TEMPLATE
        .replace("{{VENDOR_HTTP_DIR}}", vendor_dir_str.trim_end_matches('/'))
        .replace("{{IMAGES_DIR}}", images_dir_str.trim_end_matches('/'));
    out.push('\n');
    out.push_str(&fallback);
    out
}

fn nginx_pid(pid_path: &Path) -> Option<u32> {
    let text = fs::read_to_string(pid_path).ok()?;
    text.trim().parse::<u32>().ok().filter(|pid| *pid > 0)
}

fn nginx_pid_is_alive(pid_path: &Path) -> bool {
    nginx_pid(pid_path).is_some_and(|pid| fs::symlink_metadata(format!("/proc/{pid}")).is_ok())
}

pub(crate) fn read_existing_file(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("cannot read {}", path.display())),
    }
}

/// Deletes the files in `dir` that begin with `prefix` and whose rest `left_behind` accepts: temporary
/// ones of a run that was killed before it renamed them.
pub(crate) fn remove_leftovers(dir: &Path, prefix: &str, left_behind: impl Fn(&str) -> bool) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        if name
            .to_str()
            .and_then(|name| name.strip_prefix(prefix))
            .is_some_and(&left_behind)
        {
            drop(fs::remove_file(entry.path()));
        }
    }
}

/// Whether `<pid>.<seq>`, the end of a temporary name, is of a process that is gone.
fn writer_is_gone(end: &str) -> bool {
    end.split_once('.')
        .filter(|(_, seq)| seq.parse::<u64>().is_ok())
        .and_then(|(pid, _)| i32::try_from(pid.parse::<u32>().ok()?).ok())
        .and_then(rustix::process::Pid::from_raw)
        .is_some_and(|pid| rustix::process::test_kill_process(pid) == Err(rustix::io::Errno::SRCH))
}

pub(crate) fn atomic_write_bytes_with_mode(
    path: &Path,
    content: &[u8],
    mode: u32,
    owner: Option<(u32, u32)>,
    before_rename: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("path has no parent directory: {}", path.display()))?;
    // Hidden temp filename that does NOT end in `.conf` or `.yaml`, so nginx, systemd,
    // syslog-ng, and node-config globs never pick it up mid-write.
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!("{TEMP_PREFIX}{}.{seq}", std::process::id()));
    remove_leftovers(parent, TEMP_PREFIX, writer_is_gone);
    // This process uses a name once, so a file there is of an earlier one with the same id.
    drop(fs::remove_file(&tmp));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .with_context(|| format!("cannot create temp file {}", tmp.display()))?;
    if let Err(err) = (|| -> std::io::Result<()> {
        file.set_permissions(fs::Permissions::from_mode(mode & 0o777))?;
        if let Some((uid, gid)) = owner {
            rustix::fs::fchown(
                &file,
                Some(rustix::fs::Uid::from_raw(uid)),
                Some(rustix::fs::Gid::from_raw(gid)),
            )
            .map_err(std::io::Error::from)?;
        }
        file.write_all(content)?;
        file.sync_all()
    })() {
        drop(file);
        drop(fs::remove_file(&tmp));
        return Err(err).with_context(|| format!("cannot write {}", tmp.display()));
    }
    drop(file);
    if let Err(err) = before_rename() {
        drop(fs::remove_file(&tmp));
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        drop(fs::remove_file(&tmp));
        return Err(err).with_context(|| format!("cannot rename {} to {}", tmp.display(), path.display()));
    }
    if let Ok(dir) = fs::File::open(parent) {
        drop(dir.sync_all());
    }
    Ok(())
}

pub(crate) fn atomic_write_bytes_0644(path: &Path, content: &[u8]) -> Result<()> {
    // NOSONAR: managed host integration files must be readable by nginx/unifi-core/systemd/syslog-ng
    atomic_write_bytes_with_mode(path, content, 0o644, None, || Ok(()))
}

pub(crate) fn atomic_write_0644(path: &Path, content: &str) -> Result<()> {
    atomic_write_bytes_0644(path, content.as_bytes())
}

pub(crate) fn rollback_file(path: &Path, prev: Option<&str>, label: &str) {
    match prev {
        Some(old) => {
            if let Err(err) = atomic_write_0644(path, old) {
                eprintln!(
                    "WARNING: failed restoring previous {label} {}: {err:#}",
                    path.display()
                );
            }
        }
        None => {
            if let Err(err) = fs::remove_file(path)
                && err.kind() != ErrorKind::NotFound
            {
                eprintln!(
                    "WARNING: failed removing rolled-back {label} {}: {err}",
                    path.display()
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_csp(enabled: bool, report_only: bool) -> ConsoleCspConfig {
        ConsoleCspConfig {
            enabled,
            report_only,
            policy: DEFAULT_CONSOLE_CSP.to_string(),
        }
    }

    #[test]
    fn a_write_deletes_what_a_killed_run_left_but_no_live_ones_file() {
        let tmp = tempfile::tempdir().unwrap();
        let file = |end: &str| tmp.path().join(format!("{TEMP_PREFIX}{end}"));
        // Above every process id Linux gives.
        let left = file(&format!("{}.0", i32::MAX));
        let kept = [
            // init's, this process's, and one that isn't the guard's.
            file("1.0"),
            file(&format!("{}.123456", std::process::id())),
            file("mine"),
            file(&format!("{}.backup", i32::MAX)),
        ];
        for path in kept.iter().chain([&left]) {
            fs::write(path, "cut").unwrap();
        }
        atomic_write_0644(&tmp.path().join("target"), "whole").unwrap();
        assert!(!left.try_exists().unwrap());
        for path in &kept {
            assert!(path.try_exists().unwrap(), "{}", path.display());
        }
        assert_eq!(fs::read_to_string(tmp.path().join("target")).unwrap(), "whole");
    }

    #[test]
    fn a_file_left_by_an_earlier_process_with_the_same_id_is_no_obstacle() {
        let tmp = tempfile::tempdir().unwrap();
        // Other tests of this process may take some of the next names first.
        let next = TEMP_SEQ.load(Ordering::Relaxed);
        for seq in next..next + 1000 {
            let name = format!("{TEMP_PREFIX}{}.{seq}", std::process::id());
            fs::write(tmp.path().join(name), "cut").unwrap();
        }
        atomic_write_0644(&tmp.path().join("target"), "whole").unwrap();
        assert_eq!(fs::read_to_string(tmp.path().join("target")).unwrap(), "whole");
    }

    #[test]
    fn parses_nginx_versions_and_checks_minimum() {
        assert_eq!(
            parse_nginx_version("nginx version: nginx/1.30.7\n"),
            Some((1, 30, 7))
        );
        assert_eq!(
            parse_nginx_version("nginx version: nginx/1.29.3 (Debian)\n"),
            Some((1, 29, 3))
        );
        assert_eq!(
            parse_nginx_version("nginx version: nginx/1.24.0"),
            Some((1, 24, 0))
        );
        assert_eq!(parse_nginx_version("unexpected output"), None);

        assert!(supports_add_header_inherit((1, 29, 3)));
        assert!(supports_add_header_inherit((1, 30, 7)));
        assert!(supports_add_header_inherit((2, 0, 0)));
        assert!(!supports_add_header_inherit((1, 29, 2)));
        assert!(!supports_add_header_inherit((1, 24, 0)));

        assert!(parse_nginx_supports_sub_filter(
            "nginx version: nginx/1.30.7\nconfigure arguments: --with-http_ssl_module --with-http_sub_module --with-http_v2_module\n"
        ));
        assert!(!parse_nginx_supports_sub_filter(
            "nginx version: nginx/1.30.7\nconfigure arguments: --with-http_ssl_module --with-http_v2_module\n"
        ));
    }

    #[test]
    fn a_port_belongs_to_nginx_only_while_its_process_listens_there() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let tmp = tempfile::tempdir().unwrap();
        let pid_path = tmp.path().join("nginx.pid");
        let nginx = SystemNginx {
            pid_path: pid_path.clone(),
        };

        // Without a running nginx the port is another process's.
        assert!(loopback_port_in_use(port).unwrap());
        assert!(!nginx.listens_on(port).unwrap());

        fs::write(&pid_path, format!("{}\n", std::process::id())).unwrap();
        assert!(nginx.listens_on(port).unwrap());
    }

    #[test]
    fn finds_loopback_listeners_in_the_tcp_table() {
        let line = |addr: [u8; 4], state: &str| {
            format!(
                "   0: {:08X}:2CB0 00000000:0000 {state} 00000000:00000000 00:00000000 00000000     0        0 4711 1 0 100 0 0 10 0",
                u32::from_ne_bytes(addr)
            )
        };
        assert_eq!(
            loopback_listener_inode(&line([127, 0, 0, 1], "0A"), 11440),
            Some("4711")
        );
        assert_eq!(
            loopback_listener_inode(&line([0, 0, 0, 0], "0A"), 11440),
            Some("4711")
        );
        assert_eq!(loopback_listener_inode(&line([127, 0, 0, 1], "0A"), 11441), None);
        assert_eq!(loopback_listener_inode(&line([127, 0, 0, 1], "01"), 11440), None);
        assert_eq!(
            loopback_listener_inode(&line([192, 168, 1, 1], "0A"), 11440),
            None
        );
        let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
        assert_eq!(loopback_listener_inode(header, 11440), None);
    }

    fn test_paths(http_config_dir: &Path) -> CspPaths<'_> {
        CspPaths {
            http_config_dir,
            vendor_http_dir: None,
            network_images_dir: None,
        }
    }

    #[test]
    fn renders_enforce_and_report_only_headers() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = test_paths(tmp.path());
        let enforce = render_csp_nginx_conf(&default_csp(true, false), paths);
        assert!(enforce.contains("add_header_inherit merge;\n"));
        assert!(enforce.contains("add_header Content-Security-Policy \"default-src 'self';"));
        assert!(!enforce.contains("Report-Only"));
        assert!(!enforce.contains("location ~"));
        assert!(!enforce.contains("{{"));

        let report_only = render_csp_nginx_conf(&default_csp(true, true), paths);
        assert!(report_only.contains("add_header_inherit merge;\n"));
        assert!(report_only.contains("add_header Content-Security-Policy-Report-Only \"default-src 'self';"));
        assert!(!report_only.contains("{{"));
    }

    #[test]
    fn renders_local_icon_fallback_locations_only_when_includes_and_uidb_exist() {
        let cfg = default_csp(true, false);
        let tmp = tempfile::tempdir().unwrap();
        let vendor_dir = tmp.path().join("vendor-http");
        let images_dir = tmp.path().join("images");
        let paths = CspPaths {
            http_config_dir: tmp.path(),
            vendor_http_dir: Some(&vendor_dir),
            network_images_dir: Some(&images_dir),
        };

        // Missing vendor includes and uidb directory: emits CSP header only
        assert!(!render_csp_nginx_conf(&cfg, paths).contains("location ~"));

        // Present uidb directory without required vendor includes: degrades to CSP header only
        let uidb_dir = images_dir.join("uidb");
        fs::create_dir_all(&uidb_dir).unwrap();
        assert!(!render_csp_nginx_conf(&cfg, paths).contains("location ~"));

        // Partial vendor includes (missing auth.conf): still degrades to CSP header only
        fs::create_dir_all(&vendor_dir).unwrap();
        fs::write(vendor_dir.join("cors.conf"), b"").unwrap();
        fs::write(vendor_dir.join("security.conf"), b"").unwrap();
        assert!(!render_csp_nginx_conf(&cfg, paths).contains("location ~"));

        // All required vendor includes present, but uidb removed: degrades to CSP header only
        fs::write(vendor_dir.join("auth.conf"), b"").unwrap();
        fs::remove_dir(&uidb_dir).unwrap();
        assert!(!render_csp_nginx_conf(&cfg, paths).contains("location ~"));

        // All required vendor includes + uidb directory present: emits exact expected nginx output
        fs::create_dir_all(&uidb_dir).unwrap();
        let rendered = render_csp_nginx_conf(&cfg, paths);
        let expected = format!(
            "# Managed by picket-unifi-guard; do not edit manually.\n\
             add_header_inherit merge;\n\
             add_header Content-Security-Policy \"{DEFAULT_CONSOLE_CSP}\" always;\n\
             \n\
             location ~ \"^/(?:app-assets/network/react/images|network/[^/]+/undefined)/uidb/(?<uidb_base>[0-9a-f-]+_(?:default|nopadding|topology|left-nopadding|right-nopadding)_[0-9a-f]+)_(?<uidb_size>[0-9]{{2,4}})\\.png$\" {{\n\
             \x20   include {vendor}/cors.conf;\n\
             \x20   include {vendor}/security.conf;\n\
             \x20   include {vendor}/auth.conf;\n\
             \n\
             \x20   root {images}/uidb;\n\
             \x20   expires -1;\n\
             \x20   try_files /${{uidb_base}}_${{uidb_size}}.png /${{uidb_base}}_96.png /${{uidb_base}}_64.png =404;\n\
             }}\n\
             \n\
             location ~ \"^/network/[^/]+/undefined/ui_topology_fallback_undefined\\.png$\" {{\n\
             \x20   include {vendor}/cors.conf;\n\
             \x20   include {vendor}/security.conf;\n\
             \x20   include {vendor}/auth.conf;\n\
             \n\
             \x20   root {images};\n\
             \x20   expires -1;\n\
             \x20   try_files /ui_topology_fallback_undefined.png /ui_topology_fallback_dark.png =404;\n\
             }}\n",
            vendor = vendor_dir.display(),
            images = images_dir.display(),
        );
        assert_eq!(rendered, expected);

        // Trailing slashes on input directories do not introduce double slashes
        let vendor_slash = PathBuf::from(format!("{}/", vendor_dir.display()));
        let images_slash = PathBuf::from(format!("{}/", images_dir.display()));
        let slash_paths = CspPaths {
            http_config_dir: tmp.path(),
            vendor_http_dir: Some(&vendor_slash),
            network_images_dir: Some(&images_slash),
        };
        assert_eq!(render_csp_nginx_conf(&cfg, slash_paths), expected);
    }
}
