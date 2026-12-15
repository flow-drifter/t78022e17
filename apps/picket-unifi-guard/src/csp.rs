use std::fs;
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};

use crate::config::ConsoleCspConfig;

pub const DEFAULT_UNIFI_HTTP_CONFIG_DIR: &str = "/data/unifi-core/config/http";
pub const DEFAULT_UNIFI_VENDOR_HTTP_DIR: &str = "/usr/share/unifi-core/http";
pub const DEFAULT_UNIFI_NETWORK_IMAGES_DIR: &str = "/usr/lib/unifi/webapps/ROOT/app-unifi/react/images";
pub const CSP_CONFIG_FILENAME: &str = "shared-runnable-picket-csp.conf";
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CspApplyOutcome {
    DryRun,
    Unchanged,
    Written,
    Removed,
    SkippedNginxNotRunning,
}

pub trait NginxControl {
    fn is_running(&self) -> bool;
    fn version(&self) -> Result<(u32, u32, u32)>;
    fn test_config(&self) -> Result<()>;
    fn reload(&self) -> Result<()>;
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

impl NginxControl for SystemNginx {
    fn is_running(&self) -> bool {
        nginx_pid_is_alive(&self.pid_path)
    }

    fn version(&self) -> Result<(u32, u32, u32)> {
        let out = Command::new("nginx")
            .arg("-v")
            .stdin(Stdio::null())
            .output()
            .context("failed executing `nginx -v`")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!("`nginx -v` failed ({}): {}", out.status, stderr.trim());
        }
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        parse_nginx_version(&combined)
            .with_context(|| format!("could not parse nginx version from: {}", combined.trim()))
    }

    fn test_config(&self) -> Result<()> {
        let out = Command::new("nginx")
            .arg("-t")
            .stdin(Stdio::null())
            .output()
            .context("failed executing `nginx -t`")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!("`nginx -t` failed ({}): {}", out.status, stderr.trim());
        }
        Ok(())
    }

    fn reload(&self) -> Result<()> {
        let out = Command::new("nginx")
            .args(["-s", "reload"])
            .stdin(Stdio::null())
            .output()
            .context("failed executing `nginx -s reload`")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!("`nginx -s reload` failed ({}): {}", out.status, stderr.trim());
        }
        Ok(())
    }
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

fn nginx_pid_is_alive(pid_path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(pid_path) else {
        return false;
    };
    let Ok(pid) = text.trim().parse::<u32>() else {
        return false;
    };
    pid > 0 && fs::symlink_metadata(format!("/proc/{pid}")).is_ok()
}

fn read_existing_file(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("cannot read {}", path.display())),
    }
}

fn atomic_write_0644(path: &Path, content: &str) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("path has no parent directory: {}", path.display()))?;
    // Hidden temp filename that does NOT end in `.conf`, so nginx's `shared-runnable-*.conf`
    // glob never picks it up mid-write.
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".picket-csp.tmp.{}.{seq}", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .with_context(|| format!("cannot create temp CSP file {}", tmp.display()))?;
    if let Err(err) = file
        .set_permissions(fs::Permissions::from_mode(0o644)) // NOSONAR: nginx config snippet must be readable by nginx/unifi-core
        .and_then(|()| file.write_all(content.as_bytes()))
        .and_then(|()| file.sync_all())
    {
        drop(file);
        drop(fs::remove_file(&tmp));
        return Err(err).with_context(|| format!("cannot write {}", tmp.display()));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp, path) {
        drop(fs::remove_file(&tmp));
        return Err(err).with_context(|| format!("cannot rename {} to {}", tmp.display(), path.display()));
    }
    Ok(())
}

fn rollback_csp_file(path: &Path, prev: Option<&str>) {
    match prev {
        Some(old) => {
            if let Err(err) = atomic_write_0644(path, old) {
                eprintln!(
                    "WARNING: failed restoring previous CSP config {}: {err:#}",
                    path.display()
                );
            }
        }
        None => {
            if let Err(err) = fs::remove_file(path)
                && err.kind() != ErrorKind::NotFound
            {
                eprintln!(
                    "WARNING: failed removing rolled-back CSP config {}: {err}",
                    path.display()
                );
            }
        }
    }
}

pub fn apply_console_csp_with(
    cfg: &ConsoleCspConfig,
    paths: CspPaths<'_>,
    nginx: &dyn NginxControl,
    dry_run: bool,
    reload: bool,
) -> Result<CspApplyOutcome> {
    let target = csp_config_path(paths.http_config_dir);

    if dry_run {
        if cfg.enabled {
            println!(
                "=== Console CSP nginx snippet ({}) ===\n{}",
                target.display(),
                render_csp_nginx_conf(cfg, paths).trim_end()
            );
        } else {
            println!("=== Console CSP disabled (would remove {}) ===", target.display());
        }
        return Ok(CspApplyOutcome::DryRun);
    }

    if !cfg.enabled {
        let prev = read_existing_file(&target)?;
        let Some(old_text) = prev else {
            return Ok(CspApplyOutcome::Unchanged);
        };
        fs::remove_file(&target)
            .with_context(|| format!("failed removing console CSP config {}", target.display()))?;
        if reload && nginx.is_running() {
            if let Err(err) = nginx.test_config() {
                rollback_csp_file(&target, Some(&old_text));
                return Err(
                    err.context("nginx rejected config after removing console CSP; restored prior file")
                );
            }
            if let Err(err) = nginx.reload() {
                rollback_csp_file(&target, Some(&old_text));
                return Err(
                    err.context("nginx reload failed after removing console CSP; restored prior file")
                );
            }
        }
        return Ok(CspApplyOutcome::Removed);
    }

    if reload && !nginx.is_running() {
        return Ok(CspApplyOutcome::SkippedNginxNotRunning);
    }

    let version = nginx.version()?;
    if !supports_add_header_inherit(version) {
        if let Err(err) = fs::remove_file(&target)
            && err.kind() != ErrorKind::NotFound
        {
            eprintln!(
                "WARNING: failed removing stale CSP config {}: {err}",
                target.display()
            );
        }
        bail!(
            "console_csp requires nginx >= {}.{}.{} for `add_header_inherit merge`, found {}.{}.{} \
             (set console_csp.enabled=false to disable)",
            MIN_NGINX_VERSION.0,
            MIN_NGINX_VERSION.1,
            MIN_NGINX_VERSION.2,
            version.0,
            version.1,
            version.2
        );
    }

    let desired = render_csp_nginx_conf(cfg, paths);
    let prev = read_existing_file(&target)?;
    if prev.as_deref() == Some(desired.as_str()) {
        return Ok(CspApplyOutcome::Unchanged);
    }

    if !fs::metadata(paths.http_config_dir).is_ok_and(|meta| meta.is_dir()) {
        bail!(
            "UniFi nginx HTTP config directory does not exist: {} \
             (set console_csp.enabled=false on non-UniFi hosts)",
            paths.http_config_dir.display()
        );
    }

    atomic_write_0644(&target, &desired)?;
    if reload {
        if let Err(err) = nginx.test_config() {
            rollback_csp_file(&target, prev.as_deref());
            return Err(err.context("nginx rejected console CSP config; rolled back"));
        }
        if let Err(err) = nginx.reload() {
            rollback_csp_file(&target, prev.as_deref());
            return Err(err.context("nginx reload failed after writing console CSP config; rolled back"));
        }
    }
    Ok(CspApplyOutcome::Written)
}

pub fn apply_console_csp(cfg: &ConsoleCspConfig, dry_run: bool, reload: bool) -> Result<CspApplyOutcome> {
    let nginx = SystemNginx::default();
    apply_console_csp_with(cfg, CspPaths::default(), &nginx, dry_run, reload)
}

pub fn remove_console_csp_with(http_config_dir: &Path, nginx: &dyn NginxControl) -> Result<bool> {
    let disabled = ConsoleCspConfig {
        enabled: false,
        report_only: false,
        policy: DEFAULT_CONSOLE_CSP.to_string(),
    };
    let paths = CspPaths {
        http_config_dir,
        vendor_http_dir: None,
        network_images_dir: None,
    };
    Ok(matches!(
        apply_console_csp_with(&disabled, paths, nginx, false, true)?,
        CspApplyOutcome::Removed
    ))
}

pub fn remove_console_csp() -> Result<bool> {
    let nginx = SystemNginx::default();
    remove_console_csp_with(Path::new(DEFAULT_UNIFI_HTTP_CONFIG_DIR), &nginx)
}

pub fn verify_console_csp_with(
    cfg: &ConsoleCspConfig,
    paths: CspPaths<'_>,
    nginx: &dyn NginxControl,
) -> Vec<String> {
    let target = csp_config_path(paths.http_config_dir);
    let mut failures = Vec::new();
    match read_existing_file(&target) {
        Ok(Some(actual)) if cfg.enabled => {
            let expected = render_csp_nginx_conf(cfg, paths);
            if actual != expected {
                failures.push(format!(
                    "console CSP config drifted at {} (run 'apply' or 'check --repair')",
                    target.display()
                ));
            }
        }
        Ok(None) if cfg.enabled => {
            failures.push(format!(
                "console CSP config missing at {} (run 'apply' or 'check --repair')",
                target.display()
            ));
        }
        Ok(Some(_)) => {
            failures.push(format!(
                "stale console CSP config present at {} while console_csp.enabled=false (run 'apply' or 'check --repair')",
                target.display()
            ));
        }
        Ok(None) => {}
        Err(err) => {
            failures.push(format!(
                "cannot read console CSP config {}: {err:#}",
                target.display()
            ));
        }
    }
    if cfg.enabled && !nginx.is_running() {
        failures.push("console CSP enabled, but nginx is not running".to_string());
    }
    failures
}

pub fn print_console_csp_status(cfg: &ConsoleCspConfig) {
    let paths = CspPaths::default();
    let target = csp_config_path(paths.http_config_dir);
    let nginx = SystemNginx::default();
    let mode_label = if !cfg.enabled {
        "disabled"
    } else if cfg.report_only {
        "report-only"
    } else {
        "enforce"
    };
    let expected = render_csp_nginx_conf(cfg, paths);
    let state = match read_existing_file(&target) {
        Ok(Some(actual)) if cfg.enabled && actual == expected => "active (in sync)",
        Ok(Some(_)) if cfg.enabled => "drifted",
        Ok(Some(_)) => "stale file present",
        Ok(None) if cfg.enabled => "missing",
        Ok(None) => "absent (OK)",
        Err(_) => "unreadable",
    };
    println!("\n=== Console CSP ===");
    println!("mode: {mode_label}");
    println!("nginx snippet: {} ({state})", target.display());
    println!("nginx running: {}", if nginx.is_running() { "yes" } else { "no" });
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    struct FakeNginx {
        running: bool,
        version: Result<(u32, u32, u32), String>,
        test_ok: bool,
        reload_ok: bool,
        calls: RefCell<Vec<&'static str>>,
    }

    impl FakeNginx {
        fn healthy(running: bool) -> Self {
            Self {
                running,
                version: Ok((1, 30, 7)),
                test_ok: true,
                reload_ok: true,
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl NginxControl for FakeNginx {
        fn is_running(&self) -> bool {
            self.running
        }

        fn version(&self) -> Result<(u32, u32, u32)> {
            self.calls.borrow_mut().push("version");
            match &self.version {
                Ok(v) => Ok(*v),
                Err(msg) => bail!("{msg}"),
            }
        }

        fn test_config(&self) -> Result<()> {
            self.calls.borrow_mut().push("test");
            if self.test_ok {
                Ok(())
            } else {
                bail!("simulated nginx -t failure")
            }
        }

        fn reload(&self) -> Result<()> {
            self.calls.borrow_mut().push("reload");
            if self.reload_ok {
                Ok(())
            } else {
                bail!("simulated nginx -s reload failure")
            }
        }
    }

    fn default_csp(enabled: bool, report_only: bool) -> ConsoleCspConfig {
        ConsoleCspConfig {
            enabled,
            report_only,
            policy: DEFAULT_CONSOLE_CSP.to_string(),
        }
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

    #[test]
    fn apply_writes_verifies_is_idempotent_and_removes() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = test_paths(tmp.path());
        let nginx = FakeNginx::healthy(true);
        let cfg = default_csp(true, false);

        assert_eq!(
            apply_console_csp_with(&cfg, paths, &nginx, false, true).unwrap(),
            CspApplyOutcome::Written
        );
        assert_eq!(*nginx.calls.borrow(), vec!["version", "test", "reload"]);
        assert!(verify_console_csp_with(&cfg, paths, &nginx).is_empty());

        // Second apply with identical config must be a no-op (no nginx -t / reload)
        nginx.calls.borrow_mut().clear();
        assert_eq!(
            apply_console_csp_with(&cfg, paths, &nginx, false, true).unwrap(),
            CspApplyOutcome::Unchanged
        );
        assert_eq!(*nginx.calls.borrow(), vec!["version"]);

        // Disabling removes the file and reloads nginx
        nginx.calls.borrow_mut().clear();
        let disabled = default_csp(false, false);
        assert_eq!(
            apply_console_csp_with(&disabled, paths, &nginx, false, true).unwrap(),
            CspApplyOutcome::Removed
        );
        assert_eq!(*nginx.calls.borrow(), vec!["test", "reload"]);
        assert!(!csp_config_path(tmp.path()).try_exists().unwrap());
        assert!(verify_console_csp_with(&disabled, paths, &nginx).is_empty());
    }

    #[test]
    fn skips_at_early_boot_when_nginx_not_running_but_writes_for_no_reload() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = test_paths(tmp.path());
        let nginx = FakeNginx::healthy(false);
        let cfg = default_csp(true, false);

        // `apply` with reload=true skips cleanly before nginx has started
        assert_eq!(
            apply_console_csp_with(&cfg, paths, &nginx, false, true).unwrap(),
            CspApplyOutcome::SkippedNginxNotRunning
        );
        assert!(!csp_config_path(tmp.path()).try_exists().unwrap());
        assert!(nginx.calls.borrow().is_empty());

        // `apply-console-csp --no-reload` (unifi-core ExecStartPre) writes without reloading
        assert_eq!(
            apply_console_csp_with(&cfg, paths, &nginx, false, false).unwrap(),
            CspApplyOutcome::Written
        );
        assert!(csp_config_path(tmp.path()).try_exists().unwrap());
        assert_eq!(*nginx.calls.borrow(), vec!["version"]);
    }

    #[test]
    fn rolls_back_on_nginx_test_failure_and_rejects_old_nginx() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = test_paths(tmp.path());
        let cfg_v1 = default_csp(true, false);
        let cfg_v2 = default_csp(true, true);

        // First install v1 cleanly
        let ok_nginx = FakeNginx::healthy(true);
        apply_console_csp_with(&cfg_v1, paths, &ok_nginx, false, true).unwrap();
        let v1_text = fs::read_to_string(csp_config_path(tmp.path())).unwrap();

        // Failing nginx -t on update to v2 must restore v1 verbatim
        let mut bad_test = FakeNginx::healthy(true);
        bad_test.test_ok = false;
        assert!(apply_console_csp_with(&cfg_v2, paths, &bad_test, false, true).is_err());
        assert_eq!(fs::read_to_string(csp_config_path(tmp.path())).unwrap(), v1_text);

        // Failing nginx -t on fresh install must remove the newly written file
        let fresh_tmp = tempfile::tempdir().unwrap();
        assert!(
            apply_console_csp_with(&cfg_v1, test_paths(fresh_tmp.path()), &bad_test, false, true).is_err()
        );
        assert!(!csp_config_path(fresh_tmp.path()).try_exists().unwrap());

        // Old nginx (< 1.29.3) must be rejected and any stale file cleaned up
        let mut old_nginx = FakeNginx::healthy(true);
        old_nginx.version = Ok((1, 24, 0));
        let err = apply_console_csp_with(&cfg_v1, paths, &old_nginx, false, true).unwrap_err();
        assert!(format!("{err:#}").contains("1.29.3"));
        assert!(!csp_config_path(tmp.path()).try_exists().unwrap());
    }

    #[test]
    fn rolls_back_on_nginx_reload_failure_for_write_and_remove() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = test_paths(tmp.path());
        let ok_nginx = FakeNginx::healthy(true);
        let cfg_v1 = default_csp(true, true);
        let cfg_v2 = default_csp(true, false);
        let disabled = default_csp(false, false);

        // Fresh install where nginx -s reload fails must remove the new file so a retry activates it
        let mut bad_reload = FakeNginx::healthy(true);
        bad_reload.reload_ok = false;
        assert!(apply_console_csp_with(&cfg_v1, paths, &bad_reload, false, true).is_err());
        assert!(!csp_config_path(tmp.path()).try_exists().unwrap());

        // Succeed with v1 (report-only)
        assert_eq!(
            apply_console_csp_with(&cfg_v1, paths, &ok_nginx, false, true).unwrap(),
            CspApplyOutcome::Written
        );
        let v1_text = fs::read_to_string(csp_config_path(tmp.path())).unwrap();

        // Update v1 -> v2 where nginx -s reload fails must restore v1 so retry applies v2
        assert!(apply_console_csp_with(&cfg_v2, paths, &bad_reload, false, true).is_err());
        assert_eq!(fs::read_to_string(csp_config_path(tmp.path())).unwrap(), v1_text);
        assert_eq!(
            apply_console_csp_with(&cfg_v2, paths, &ok_nginx, false, true).unwrap(),
            CspApplyOutcome::Written
        );
        let v2_text = fs::read_to_string(csp_config_path(tmp.path())).unwrap();

        // Removal where nginx -s reload fails must restore v2 so retry unloads it
        assert!(apply_console_csp_with(&disabled, paths, &bad_reload, false, true).is_err());
        assert_eq!(fs::read_to_string(csp_config_path(tmp.path())).unwrap(), v2_text);
        assert_eq!(
            apply_console_csp_with(&disabled, paths, &ok_nginx, false, true).unwrap(),
            CspApplyOutcome::Removed
        );
        assert!(!csp_config_path(tmp.path()).try_exists().unwrap());
    }

    #[test]
    fn verify_detects_missing_drifted_stale_and_stopped_nginx() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = test_paths(tmp.path());
        let running = FakeNginx::healthy(true);
        let stopped = FakeNginx::healthy(false);
        let enabled = default_csp(true, false);
        let disabled = default_csp(false, false);

        // Missing file when enabled
        let fails = verify_console_csp_with(&enabled, paths, &running);
        assert_eq!(fails.len(), 1);
        assert!(fails[0].contains("missing"));

        // Drifted file when enabled
        fs::write(csp_config_path(tmp.path()), "# modified\n").unwrap();
        let fails = verify_console_csp_with(&enabled, paths, &running);
        assert_eq!(fails.len(), 1);
        assert!(fails[0].contains("drifted"));

        // Stale file when disabled
        let fails = verify_console_csp_with(&disabled, paths, &running);
        assert_eq!(fails.len(), 1);
        assert!(fails[0].contains("stale"));

        // File in sync, but nginx stopped
        fs::write(
            csp_config_path(tmp.path()),
            render_csp_nginx_conf(&enabled, paths),
        )
        .unwrap();
        let fails = verify_console_csp_with(&enabled, paths, &stopped);
        assert_eq!(fails.len(), 1);
        assert!(fails[0].contains("nginx is not running"));
    }
}
