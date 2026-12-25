use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::command::system_command;
use crate::csp::MANAGED_HEADER;

pub const DEFAULT_MODPROBE_DIR: &str = "/etc/modprobe.d";
pub const DEFAULT_UDEV_RULES_DIR: &str = "/etc/udev/rules.d";
pub const DEFAULT_SYS_BUS_USB_DEVICES: &str = "/sys/bus/usb/devices";
pub const DEFAULT_SYS_USB_BTUSB_UNBIND: &str = "/sys/bus/usb/drivers/btusb/unbind";
pub const DEFAULT_SYS_CLASS_BLUETOOTH: &str = "/sys/class/bluetooth";
pub const DEFAULT_SYS_CLASS_RFKILL: &str = "/sys/class/rfkill";
pub const DEFAULT_SYS_CLASS_REMOTEPROC: &str = "/sys/class/remoteproc";
pub const DEFAULT_PROC_MODULES: &str = "/proc/modules";
const DEFAULT_UDEV_CONTROL_SOCKET: &str = "/run/udev/control";

pub const MODPROBE_BLUETOOTH_FILENAME: &str = "picket-unifi-guard-bluetooth.conf";
pub const UDEV_BLUETOOTH_FILENAME: &str = "90-picket-unifi-guard-bluetooth.rules";
pub const SYSTEMD_BLUETOOTH_DROPIN: &str = "picket-unifi-guard-bluetooth.conf";

pub const KEY_BLUETOOTH_MODPROBE: &str = "bluetooth_modprobe:conf";
pub const KEY_BLUETOOTH_UDEV: &str = "bluetooth_udev:rules";

pub fn bluetooth_systemd_key(unit: &str) -> String {
    format!("bluetooth_systemd:{unit}")
}

/// UniFi OS and BlueZ Bluetooth systemd units blocked via add-only `ConditionPathExists=` drop-ins.
///
/// `bluetooth.target` itself is intentionally left unblocked because `udapi-server.service`
/// declares `Wants=bluetooth.target` and `After=bluetooth.target`; blocking the individual
/// services lets `bluetooth.target` complete cleanly with zero warnings or boot disruption.
pub const BLUETOOTH_SYSTEMD_UNITS: [&str; 5] = [
    "bluetooth.service",
    "ble-http-transport.service",
    "bluetooth-controller@.service",
    "bt_hci.service",
    "bt.service",
];

/// Loadable Bluetooth kernel modules ordered leaf-first (dependents before `bluetooth`) so
/// `rmmod` can unload them cleanly in a single pass.
///
/// Qualcomm's `bt_rproc` is intentionally NOT blacklisted here: UniFi OS loads it via
/// `/lib/modules-load.d/ubnt.conf` (blacklisting it fails `systemd-modules-load.service`) and
/// `bt_rproc_driver` is the only kernel interface that exposes `/sys/class/remoteproc/remoteprocN`
/// to power down a bootloader-started Bluetooth M0 subsystem (`m0_btss_stop`).
pub const BLUETOOTH_KERNEL_MODULES: [&str; 16] = [
    "bnep",
    "rfcomm",
    "hidp",
    "hci_uart",
    "hci_vhci",
    "btusb",
    "btsdio",
    "btmtksdio",
    "btmtkuart",
    "ath3k",
    "btbcm",
    "btintel",
    "btrtl",
    "btqca",
    "btmtk",
    "bluetooth",
];

/// Before 5.4.274 the kernel hangs for good when one process writes `0` to the `authorized` file of
/// a USB interface while another one switches off its device: the second holds the device's lock and
/// waits until nobody uses the files of the interfaces, the first uses one and waits for that lock.
///
/// [`enforce_bluetooth_runtime`] switches off a device whose own class is Bluetooth as a whole, so
/// the rules must do the same from the events of its interfaces and never write to those. Two
/// writers to the file of the device only wait for each other's turn: nobody removes that file while
/// holding the lock. On any other device the rules and the guard both write to the interface alone,
/// which keeps its other interfaces and removes nothing.
///
/// When `../bDeviceClass` can't be read, the rules for a single interface still apply.
const UDEV_BLUETOOTH_RULES: &str = "\
# Managed by picket-unifi-guard; do not edit manually.
ACTION==\"add|change\", SUBSYSTEM==\"usb\", ENV{DEVTYPE}==\"usb_device\", ATTR{bDeviceClass}==\"e0\", ATTR{bDeviceSubClass}==\"01\", ATTR{bDeviceProtocol}==\"01|04\", ATTR{authorized}==\"1\", ATTR{authorized}=\"0\"
# Never write to an interface of a Bluetooth device: older kernels hang if the device is switched off meanwhile.
ACTION==\"add|change|bind\", SUBSYSTEM==\"usb\", ENV{DEVTYPE}==\"usb_interface\", ATTR{../bDeviceClass}==\"e0\", ATTR{../bDeviceSubClass}==\"01\", ATTR{../bDeviceProtocol}==\"01|04\", ATTR{../authorized}=\"0\", GOTO=\"picket_bluetooth_usb_end\"
ACTION==\"add|change\", SUBSYSTEM==\"usb\", ENV{DEVTYPE}==\"usb_interface\", ATTR{bInterfaceClass}==\"e0\", ATTR{bInterfaceSubClass}==\"01\", ATTR{bInterfaceProtocol}==\"01|04\", ATTR{authorized}==\"1\", ATTR{authorized}=\"0\"
ACTION==\"add|change|bind\", SUBSYSTEM==\"usb\", ENV{DEVTYPE}==\"usb_interface\", DRIVER==\"btusb\", ATTR{authorized}==\"1\", ATTR{authorized}=\"0\"
LABEL=\"picket_bluetooth_usb_end\"
ACTION==\"add|change\", SUBSYSTEM==\"rfkill\", ATTR{type}==\"bluetooth\", ATTR{state}!=\"0\", ATTR{state}=\"0\"
ACTION==\"add|change\", SUBSYSTEM==\"remoteproc\", DRIVERS==\"bt_rproc_driver\", ATTR{state}==\"running\", ATTR{state}=\"stop\"
";

#[derive(Clone, Copy, Debug)]
pub struct BluetoothPaths<'a> {
    pub modprobe_dir: &'a Path,
    pub udev_rules_dir: &'a Path,
    pub sys_bus_usb_devices: &'a Path,
    pub sys_usb_btusb_unbind: &'a Path,
    pub sys_class_bluetooth: &'a Path,
    pub sys_class_rfkill: &'a Path,
    pub sys_class_remoteproc: &'a Path,
    pub proc_modules: &'a Path,
}

impl Default for BluetoothPaths<'static> {
    fn default() -> Self {
        Self {
            modprobe_dir: Path::new(DEFAULT_MODPROBE_DIR),
            udev_rules_dir: Path::new(DEFAULT_UDEV_RULES_DIR),
            sys_bus_usb_devices: Path::new(DEFAULT_SYS_BUS_USB_DEVICES),
            sys_usb_btusb_unbind: Path::new(DEFAULT_SYS_USB_BTUSB_UNBIND),
            sys_class_bluetooth: Path::new(DEFAULT_SYS_CLASS_BLUETOOTH),
            sys_class_rfkill: Path::new(DEFAULT_SYS_CLASS_RFKILL),
            sys_class_remoteproc: Path::new(DEFAULT_SYS_CLASS_REMOTEPROC),
            proc_modules: Path::new(DEFAULT_PROC_MODULES),
        }
    }
}

pub fn modprobe_bluetooth_path(modprobe_dir: &Path) -> PathBuf {
    modprobe_dir.join(MODPROBE_BLUETOOTH_FILENAME)
}

pub fn udev_bluetooth_path(udev_rules_dir: &Path) -> PathBuf {
    udev_rules_dir.join(UDEV_BLUETOOTH_FILENAME)
}

pub fn bluetooth_systemd_dropin_path(systemd_dir: &Path, unit: &str) -> PathBuf {
    systemd_dir
        .join(format!("{unit}.d"))
        .join(SYSTEMD_BLUETOOTH_DROPIN)
}

pub fn render_modprobe_bluetooth_conf() -> String {
    let mut out = format!("{MANAGED_HEADER}\nalias net-pf-31 off\n");
    for module in BLUETOOTH_KERNEL_MODULES.iter().rev() {
        out.push_str(&format!("blacklist {module}\ninstall {module} /bin/false\n"));
    }
    out
}

pub fn render_udev_bluetooth_rules() -> &'static str {
    UDEV_BLUETOOTH_RULES
}

pub fn render_bluetooth_systemd_dropin(dropin_path: &Path) -> String {
    format!(
        "{MANAGED_HEADER}\n\
         [Unit]\n\
         ConditionPathExists=!{}\n",
        dropin_path.display()
    )
}

pub trait BluetoothControl {
    /// Returns currently active/activating/reloading Bluetooth systemd units managed by the block.
    fn active_services(&self) -> Result<Vec<String>>;
    /// Stops an active Bluetooth systemd unit cleanly.
    fn stop_service(&self, unit: &str) -> Result<()>;
    /// Reloads udev rules (`udevadm control --reload-rules`).
    fn reload_udev_rules(&self) -> Result<()>;
    /// Unloads a dynamically loaded Bluetooth kernel module (`rmmod <module>`).
    fn unload_module(&self, module: &str) -> Result<()>;
    /// Returns `true` if the given HCI adapter (e.g. `hci0`) is currently UP/powered.
    fn is_hci_up(&self, hci: &str) -> Result<bool>;
    /// Brings the given HCI adapter down (`hciconfig <hci> down` or `btmgmt`).
    fn bring_hci_down(&self, hci: &str) -> Result<()>;
    /// Stops a Qualcomm `bt_rproc_driver` Bluetooth remoteproc by writing `stop` to its sysfs `state`.
    fn stop_remoteproc(&self, entry: &RemoteprocBluetoothEntry) -> Result<()> {
        let state_path = entry.path.join("state");
        match fs::write(&state_path, b"stop") {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err).with_context(|| {
                format!(
                    "failed stopping Bluetooth remoteproc {} at {}",
                    entry.name,
                    state_path.display()
                )
            }),
        }
    }
}

#[derive(Default)]
pub struct SystemBluetooth;

fn is_managed_bluetooth_service(unit: &str) -> bool {
    matches!(
        unit,
        "bluetooth.service" | "ble-http-transport.service" | "bt_hci.service" | "bt.service"
    ) || (unit.starts_with("bluetooth-controller@")
        && unit.ends_with(".service")
        && unit.len() > "bluetooth-controller@.service".len())
}

pub fn parse_active_bluetooth_units(stdout: &str) -> Vec<String> {
    let mut units = BTreeSet::new();
    for line in stdout.lines() {
        let Some(unit) = line.split_whitespace().next() else {
            continue;
        };
        if is_managed_bluetooth_service(unit) {
            units.insert(unit.to_string());
        }
    }
    units.into_iter().collect()
}

pub fn parse_hci_index(hci: &str) -> Option<u32> {
    let suffix = hci.strip_prefix("hci")?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    suffix.parse::<u32>().ok()
}

pub fn parse_hciconfig_is_up(stdout: &str) -> bool {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains(':') {
            continue;
        }
        if trimmed.split_whitespace().any(|tok| tok == "UP") {
            return true;
        }
    }
    false
}

pub fn parse_btmgmt_is_powered(stdout: &str) -> bool {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("current settings:") {
            return rest.split_whitespace().any(|tok| tok == "powered");
        }
    }
    false
}

fn stderr_or_stdout(out: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stderr.trim().is_empty() {
        stderr.trim().to_string()
    } else {
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }
}

fn is_no_such_device_error(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    lower.contains("no such device") || lower.contains("invalid index")
}

impl BluetoothControl for SystemBluetooth {
    fn active_services(&self) -> Result<Vec<String>> {
        let out = match system_command("systemctl")
            .args([
                "list-units",
                "--type=service",
                "--state=active,activating,reloading",
                "--no-legend",
                "--plain",
                "--no-pager",
                "bluetooth.service",
                "ble-http-transport.service",
                "bt_hci.service",
                "bt.service",
                "bluetooth-controller@*.service",
            ])
            .stdin(Stdio::null())
            .output()
        {
            Ok(out) => out,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err).context("failed executing `systemctl list-units` for Bluetooth"),
        };
        if !out.status.success() {
            bail!(
                "`systemctl list-units` for Bluetooth failed ({}): {}",
                out.status,
                stderr_or_stdout(&out)
            );
        }
        Ok(parse_active_bluetooth_units(&String::from_utf8_lossy(
            &out.stdout,
        )))
    }

    fn stop_service(&self, unit: &str) -> Result<()> {
        if !is_managed_bluetooth_service(unit) {
            bail!("refusing to stop unexpected systemd unit {unit:?}");
        }
        let out = system_command("systemctl")
            .args(["stop", unit])
            // Longer than the 90 s systemd gives a service to stop.
            .limit(Duration::from_secs(100))
            .output()
            .with_context(|| format!("failed executing `systemctl stop {unit}`"))?;
        if out.status.success() {
            return Ok(());
        }
        // `bluetooth-controller@hciN.service` runs `ExecStop=/bin/hciconfig hciN down`, which can
        // exit non-zero if the HCI device was already removed before the service was stopped.
        // If the unit is no longer active, clear the failed state so `systemctl --failed` stays clean.
        if unit.starts_with("bluetooth-controller@") {
            let inactive = system_command("systemctl")
                .args(["is-active", "--quiet", unit])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| !s.success());
            if inactive {
                drop(
                    system_command("systemctl")
                        .args(["reset-failed", unit])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status(),
                );
                return Ok(());
            }
        }
        bail!(
            "`systemctl stop {unit}` failed ({}): {}",
            out.status,
            stderr_or_stdout(&out)
        );
    }

    fn reload_udev_rules(&self) -> Result<()> {
        if fs::symlink_metadata(DEFAULT_UDEV_CONTROL_SOCKET).is_err() {
            return Ok(());
        }
        let out = match system_command("udevadm")
            .args(["control", "--reload-rules"])
            .stdin(Stdio::null())
            .output()
        {
            Ok(out) => out,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err).context("failed executing `udevadm control --reload-rules`"),
        };
        if !out.status.success() {
            bail!(
                "`udevadm control --reload-rules` failed ({}): {}",
                out.status,
                stderr_or_stdout(&out)
            );
        }
        Ok(())
    }

    fn unload_module(&self, module: &str) -> Result<()> {
        if !BLUETOOTH_KERNEL_MODULES.contains(&module) {
            bail!("refusing to unload non-Bluetooth kernel module {module:?}");
        }
        let out = system_command("rmmod")
            .arg(module)
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("failed executing `rmmod {module}`"))?;
        if out.status.success() {
            return Ok(());
        }
        let detail = stderr_or_stdout(&out);
        if detail.to_ascii_lowercase().contains("is not currently loaded") {
            return Ok(());
        }
        bail!("`rmmod {module}` failed ({}): {detail}", out.status);
    }

    fn is_hci_up(&self, hci: &str) -> Result<bool> {
        let Some(idx) = parse_hci_index(hci) else {
            bail!("invalid Bluetooth HCI adapter name: {hci:?}");
        };
        match system_command("hciconfig").arg(hci).stdin(Stdio::null()).output() {
            Ok(out) if out.status.success() => {
                Ok(parse_hciconfig_is_up(&String::from_utf8_lossy(&out.stdout)))
            }
            Ok(out) => {
                let detail = stderr_or_stdout(&out);
                if is_no_such_device_error(&detail) {
                    return Ok(false);
                }
                bail!("`hciconfig {hci}` failed ({}): {detail}", out.status);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let idx_arg = idx.to_string();
                let out = system_command("btmgmt")
                    .args(["--index", &idx_arg, "info"])
                    .stdin(Stdio::null())
                    .output()
                    .with_context(|| {
                        format!(
                            "neither `hciconfig` nor `btmgmt` is available to inspect Bluetooth adapter {hci}"
                        )
                    })?;
                if out.status.success() {
                    Ok(parse_btmgmt_is_powered(&String::from_utf8_lossy(&out.stdout)))
                } else {
                    let detail = stderr_or_stdout(&out);
                    if is_no_such_device_error(&detail) {
                        return Ok(false);
                    }
                    bail!("`btmgmt --index {idx} info` failed ({}): {detail}", out.status);
                }
            }
            Err(err) => Err(err).with_context(|| format!("failed executing `hciconfig {hci}`")),
        }
    }

    fn bring_hci_down(&self, hci: &str) -> Result<()> {
        let Some(idx) = parse_hci_index(hci) else {
            bail!("invalid Bluetooth HCI adapter name: {hci:?}");
        };
        match system_command("hciconfig")
            .args([hci, "down"])
            .stdin(Stdio::null())
            .output()
        {
            Ok(out) if out.status.success() => Ok(()),
            Ok(out) => {
                let detail = stderr_or_stdout(&out);
                if is_no_such_device_error(&detail) {
                    return Ok(());
                }
                bail!("`hciconfig {hci} down` failed ({}): {detail}", out.status);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let idx_arg = idx.to_string();
                let out = system_command("btmgmt")
                    .args(["--index", &idx_arg, "power", "off"])
                    .stdin(Stdio::null())
                    .output()
                    .with_context(|| {
                        format!(
                            "neither `hciconfig` nor `btmgmt` is available to bring down Bluetooth adapter {hci}"
                        )
                    })?;
                if out.status.success() {
                    Ok(())
                } else {
                    let detail = stderr_or_stdout(&out);
                    if is_no_such_device_error(&detail) {
                        return Ok(());
                    }
                    bail!(
                        "`btmgmt --index {idx} power off` failed ({}): {detail}",
                        out.status
                    );
                }
            }
            Err(err) => Err(err).with_context(|| format!("failed executing `hciconfig {hci} down`")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsbBluetoothKind {
    Device,
    Interface,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsbBluetoothEntry {
    pub name: String,
    pub path: PathBuf,
    pub kind: UsbBluetoothKind,
    /// `Some(true)` if sysfs `authorized` is non-zero, `Some(false)` if `"0"`, `None` if absent.
    pub authorized: Option<bool>,
    pub bound_to_btusb: bool,
}

impl UsbBluetoothEntry {
    pub fn is_active(&self) -> bool {
        match self.authorized {
            Some(auth) => auth,
            None => self.bound_to_btusb,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RfkillBluetoothEntry {
    pub name: String,
    pub path: PathBuf,
    pub blocked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteprocBluetoothEntry {
    pub name: String,
    pub path: PathBuf,
    pub state: String,
}

impl RemoteprocBluetoothEntry {
    pub fn is_active(&self) -> bool {
        self.state != "offline"
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BluetoothRuntimeSnapshot {
    pub active_services: Vec<String>,
    pub usb_entries: Vec<UsbBluetoothEntry>,
    pub rfkill_entries: Vec<RfkillBluetoothEntry>,
    pub remoteproc_entries: Vec<RemoteprocBluetoothEntry>,
    pub hci_adapters: Vec<String>,
    pub up_hci_adapters: Vec<String>,
    pub loaded_modules: Vec<String>,
    pub inspection_errors: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BluetoothEnforceSummary {
    pub services_stopped: Vec<String>,
    pub rfkill_blocked: Vec<String>,
    pub remoteproc_stopped: Vec<String>,
    pub usb_deauthorized: Vec<String>,
    pub hci_downed: Vec<String>,
    pub modules_unloaded: Vec<String>,
}

fn read_sysfs_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn is_usb_bluetooth_class(class: &str, subclass: &str, protocol: &str) -> bool {
    class.eq_ignore_ascii_case("e0")
        && subclass.eq_ignore_ascii_case("01")
        && (protocol.eq_ignore_ascii_case("01") || protocol.eq_ignore_ascii_case("04"))
}

fn driver_link_name(entry_path: &Path) -> Option<String> {
    fs::read_link(entry_path.join("driver")).ok().and_then(|target| {
        target
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .map(str::to_string)
    })
}

fn read_authorized_flag(entry_path: &Path) -> Option<bool> {
    read_sysfs_trimmed(&entry_path.join("authorized")).map(|v| v != "0")
}

fn sorted_dir_entries(dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err).with_context(|| format!("cannot read directory {}", dir.display())),
    };
    let mut out = BTreeMap::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("cannot iterate directory {}", dir.display()))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        out.insert(name, entry.path());
    }
    Ok(out.into_iter().collect())
}

pub fn scan_hci_adapters(sys_class_bluetooth: &Path) -> Result<Vec<String>> {
    let entries = sorted_dir_entries(sys_class_bluetooth)?;
    Ok(entries
        .into_iter()
        .filter_map(|(name, _)| parse_hci_index(&name).map(|_| name))
        .collect())
}

/// The USB device `name` at `path`, if its own class is Bluetooth.
fn usb_bluetooth_device(name: &str, path: &Path) -> Option<UsbBluetoothEntry> {
    let class = read_sysfs_trimmed(&path.join("bDeviceClass"))?;
    let subclass = read_sysfs_trimmed(&path.join("bDeviceSubClass"))?;
    let protocol = read_sysfs_trimmed(&path.join("bDeviceProtocol"))?;
    if !is_usb_bluetooth_class(&class, &subclass, &protocol) {
        return None;
    }
    Some(UsbBluetoothEntry {
        name: name.to_string(),
        path: path.to_path_buf(),
        kind: UsbBluetoothKind::Device,
        authorized: Some(read_authorized_flag(path)?),
        bound_to_btusb: false,
    })
}

/// What to switch off for the Bluetooth interface `name` at `path`: its device, if that is itself
/// Bluetooth (one plugged in during the scan is missing from the list of devices), as the udev
/// rules do. See [`UDEV_BLUETOOTH_RULES`].
fn usb_bluetooth_interface(name: &str, path: &Path) -> UsbBluetoothEntry {
    let device = fs::canonicalize(path).ok().and_then(|dir| {
        let parent = dir.parent()?;
        usb_bluetooth_device(parent.file_name()?.to_str()?, parent)
    });
    device.unwrap_or_else(|| UsbBluetoothEntry {
        name: name.to_string(),
        path: path.to_path_buf(),
        kind: UsbBluetoothKind::Interface,
        authorized: read_authorized_flag(path),
        bound_to_btusb: driver_link_name(path).as_deref() == Some("btusb"),
    })
}

pub fn scan_usb_bluetooth(
    sys_bus_usb_devices: &Path,
    sys_class_bluetooth: &Path,
) -> Result<Vec<UsbBluetoothEntry>> {
    let entries = sorted_dir_entries(sys_bus_usb_devices)?;
    let mut pure_bt_devices = BTreeSet::new();
    let mut result = Vec::new();
    let mut seen_names = BTreeSet::new();

    // Pass 1: pure USB Bluetooth devices (class 0xE0, subclass 0x01, protocol 0x01/0x04).
    for (name, path) in &entries {
        if name.contains(':') {
            continue;
        }
        if let Some(device) = usb_bluetooth_device(name, path) {
            pure_bt_devices.insert(name.clone());
            seen_names.insert(name.clone());
            result.push(device);
        }
    }

    // Pass 2: Bluetooth USB interfaces on composite or vendor-specific (0xFF) USB devices.
    for (name, path) in &entries {
        let Some((parent_dev, _)) = name.split_once(':') else {
            continue;
        };
        if pure_bt_devices.contains(parent_dev) {
            continue;
        }
        let class_match = matches!(
            (
                read_sysfs_trimmed(&path.join("bInterfaceClass")),
                read_sysfs_trimmed(&path.join("bInterfaceSubClass")),
                read_sysfs_trimmed(&path.join("bInterfaceProtocol")),
            ),
            (Some(c), Some(s), Some(p)) if is_usb_bluetooth_class(&c, &s, &p)
        );
        let bound_to_btusb = driver_link_name(path).as_deref() == Some("btusb");
        if class_match || bound_to_btusb {
            let entry = usb_bluetooth_interface(name, path);
            if seen_names.insert(entry.name.clone()) {
                result.push(entry);
            }
        }
    }

    // Pass 3: USB interfaces backing any live /sys/class/bluetooth/hci* adapter that uses a
    // non-btusb vendor-specific USB driver (e.g. ath3k, bfusb).
    for hci in scan_hci_adapters(sys_class_bluetooth)? {
        let dev_link = sys_class_bluetooth.join(&hci).join("device");
        let Ok(dev_dir) = fs::canonicalize(&dev_link) else {
            continue;
        };
        if read_sysfs_trimmed(&dev_dir.join("bInterfaceClass")).is_none() {
            continue;
        }
        let Some(iface_name) = dev_dir.file_name().and_then(std::ffi::OsStr::to_str) else {
            continue;
        };
        let entry = usb_bluetooth_interface(iface_name, &dev_dir);
        if seen_names.insert(entry.name.clone()) {
            result.push(entry);
        }
    }

    Ok(result)
}

pub fn scan_rfkill_bluetooth(sys_class_rfkill: &Path) -> Result<Vec<RfkillBluetoothEntry>> {
    let entries = sorted_dir_entries(sys_class_rfkill)?;
    let mut result = Vec::new();
    for (name, path) in entries {
        if read_sysfs_trimmed(&path.join("type")).as_deref() != Some("bluetooth") {
            continue;
        }
        let blocked = match read_sysfs_trimmed(&path.join("soft")).as_deref() {
            Some("1") => true,
            Some(_) => false,
            None => matches!(
                read_sysfs_trimmed(&path.join("state")).as_deref(),
                Some("0" | "2")
            ),
        };
        result.push(RfkillBluetoothEntry { name, path, blocked });
    }
    Ok(result)
}

fn is_bt_remoteproc_device(entry_path: &Path) -> Result<bool> {
    let dev_dir = entry_path.join("device");
    let driver = driver_link_name(&dev_dir);
    if driver.as_deref() == Some("bt_rproc_driver") {
        return Ok(true);
    }
    let uevent = fs::read_to_string(dev_dir.join("uevent"));
    if let Ok(ref text) = uevent
        && text
            .lines()
            .any(|line| matches!(line.trim(), "DRIVER=bt_rproc_driver" | "OF_NAME=bt"))
    {
        return Ok(true);
    }
    // If both driver link and uevent failed to read and device/ exists, surface the error rather
    // than silently treating an unreadable remoteproc entry as non-Bluetooth.
    if driver.is_none()
        && let Err(err) = uevent
        && err.kind() != std::io::ErrorKind::NotFound
    {
        return Err(err).with_context(|| format!("cannot inspect remoteproc {}", entry_path.display()));
    }
    Ok(false)
}

/// Scans `/sys/class/remoteproc/remoteproc*` strictly for Qualcomm Bluetooth M0 remoteprocs
/// bound to `bt_rproc_driver` (or OF node `bt`), leaving Wi-Fi WCSS remoteprocs
/// (`qcom-q6v5-wcss-pil`) untouched.
pub fn scan_remoteproc_bluetooth(sys_class_remoteproc: &Path) -> Result<Vec<RemoteprocBluetoothEntry>> {
    let entries = sorted_dir_entries(sys_class_remoteproc)?;
    let mut result = Vec::new();
    for (name, path) in entries {
        if !name.starts_with("remoteproc") || !is_bt_remoteproc_device(&path)? {
            continue;
        }
        let state = read_sysfs_trimmed(&path.join("state")).unwrap_or_else(|| "unknown".to_string());
        result.push(RemoteprocBluetoothEntry { name, path, state });
    }
    Ok(result)
}

pub fn parse_loaded_bluetooth_modules(proc_modules_text: &str) -> Vec<String> {
    let loaded: BTreeSet<&str> = proc_modules_text
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    BLUETOOTH_KERNEL_MODULES
        .iter()
        .filter(|m| loaded.contains(**m))
        .map(|m| (*m).to_string())
        .collect()
}

pub fn scan_loaded_bluetooth_modules(proc_modules: &Path) -> Result<Vec<String>> {
    let text = match fs::read_to_string(proc_modules) {
        Ok(s) => s,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err).with_context(|| format!("cannot read {}", proc_modules.display())),
    };
    Ok(parse_loaded_bluetooth_modules(&text))
}

fn deauthorize_usb_entry(entry: &UsbBluetoothEntry, btusb_unbind: &Path) -> Result<bool> {
    if !entry.is_active() {
        return Ok(false);
    }
    if entry.authorized == Some(true) {
        let auth_path = entry.path.join("authorized");
        match fs::write(&auth_path, b"0") {
            Ok(()) => return Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                if entry.kind == UsbBluetoothKind::Interface && entry.bound_to_btusb {
                    fs::write(btusb_unbind, entry.name.as_bytes()).with_context(|| {
                        format!(
                            "failed deauthorizing {} ({err}) and unbinding via {}",
                            auth_path.display(),
                            btusb_unbind.display()
                        )
                    })?;
                    return Ok(true);
                }
                return Err(err).with_context(|| {
                    format!(
                        "failed deauthorizing USB Bluetooth {} at {}",
                        entry.name,
                        auth_path.display()
                    )
                });
            }
        }
    }
    if entry.kind == UsbBluetoothKind::Interface && entry.bound_to_btusb {
        match fs::write(btusb_unbind, entry.name.as_bytes()) {
            Ok(()) => return Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed unbinding USB Bluetooth interface {} via {}",
                        entry.name,
                        btusb_unbind.display()
                    )
                });
            }
        }
    }
    Ok(false)
}

fn block_rfkill_entry(entry: &RfkillBluetoothEntry) -> Result<bool> {
    if entry.blocked {
        return Ok(false);
    }
    let soft_path = entry.path.join("soft");
    match fs::write(&soft_path, b"1") {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let state_path = entry.path.join("state");
            match fs::write(&state_path, b"0") {
                Ok(()) => Ok(true),
                Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
                Err(err) => Err(err).with_context(|| {
                    format!(
                        "failed soft-blocking Bluetooth rfkill {} at {}",
                        entry.name,
                        state_path.display()
                    )
                }),
            }
        }
        Err(err) => Err(err).with_context(|| {
            format!(
                "failed soft-blocking Bluetooth rfkill {} at {}",
                entry.name,
                soft_path.display()
            )
        }),
    }
}

/// Applies live runtime Bluetooth blocking in dependency-safe order:
/// 1. Stop active Bluetooth systemd units (while `hci*` still exists so `ExecStop` exits 0).
/// 2. Soft-block any unblocked Bluetooth `rfkill` switches.
/// 3. Deauthorize USB Bluetooth devices/interfaces (and unbind `btusb` fallback).
/// 4. Bring down any remaining UP non-USB `hci*` adapters.
/// 5. Unload dynamically loaded Bluetooth kernel modules (leaf-first before `bluetooth`).
fn enforce_bt_services(
    control: &dyn BluetoothControl,
    summary: &mut BluetoothEnforceSummary,
    errors: &mut Vec<String>,
) {
    match control.active_services() {
        Ok(units) => {
            for unit in units {
                match control.stop_service(&unit) {
                    Ok(()) => summary.services_stopped.push(unit),
                    Err(err) => errors.push(format!("{err:#}")),
                }
            }
        }
        Err(err) => errors.push(format!("{err:#}")),
    }
}

fn enforce_bt_rfkill(
    sys_class_rfkill: &Path,
    summary: &mut BluetoothEnforceSummary,
    errors: &mut Vec<String>,
) {
    match scan_rfkill_bluetooth(sys_class_rfkill) {
        Ok(entries) => {
            for entry in entries {
                match block_rfkill_entry(&entry) {
                    Ok(true) => summary.rfkill_blocked.push(entry.name),
                    Ok(false) => {}
                    Err(err) => errors.push(format!("{err:#}")),
                }
            }
        }
        Err(err) => errors.push(format!("{err:#}")),
    }
}

fn enforce_bt_remoteproc(
    sys_class_remoteproc: &Path,
    control: &dyn BluetoothControl,
    summary: &mut BluetoothEnforceSummary,
    errors: &mut Vec<String>,
) {
    match scan_remoteproc_bluetooth(sys_class_remoteproc) {
        Ok(entries) => {
            for entry in entries.into_iter().filter(RemoteprocBluetoothEntry::is_active) {
                match control.stop_remoteproc(&entry) {
                    Ok(()) => summary.remoteproc_stopped.push(entry.name),
                    Err(err) => errors.push(format!("{err:#}")),
                }
            }
        }
        Err(err) => errors.push(format!("{err:#}")),
    }
}

fn enforce_bt_usb(
    paths: BluetoothPaths<'_>,
    summary: &mut BluetoothEnforceSummary,
    errors: &mut Vec<String>,
) {
    match scan_usb_bluetooth(paths.sys_bus_usb_devices, paths.sys_class_bluetooth) {
        Ok(entries) => {
            for entry in entries {
                match deauthorize_usb_entry(&entry, paths.sys_usb_btusb_unbind) {
                    Ok(true) => summary.usb_deauthorized.push(entry.name),
                    Ok(false) => {}
                    Err(err) => errors.push(format!("{err:#}")),
                }
            }
        }
        Err(err) => errors.push(format!("{err:#}")),
    }
}

fn enforce_bt_hci(
    sys_class_bluetooth: &Path,
    control: &dyn BluetoothControl,
    summary: &mut BluetoothEnforceSummary,
    errors: &mut Vec<String>,
) {
    match scan_hci_adapters(sys_class_bluetooth) {
        Ok(adapters) => {
            for hci in adapters {
                match control.is_hci_up(&hci) {
                    Ok(true) => match control.bring_hci_down(&hci) {
                        Ok(()) => summary.hci_downed.push(hci),
                        Err(err) => errors.push(format!("{err:#}")),
                    },
                    Ok(false) => {}
                    Err(err) => errors.push(format!("{err:#}")),
                }
            }
        }
        Err(err) => errors.push(format!("{err:#}")),
    }
}

fn enforce_bt_modules(
    proc_modules: &Path,
    control: &dyn BluetoothControl,
    summary: &mut BluetoothEnforceSummary,
    errors: &mut Vec<String>,
) {
    match scan_loaded_bluetooth_modules(proc_modules) {
        Ok(modules) => {
            for module in modules {
                match control.unload_module(&module) {
                    Ok(()) => summary.modules_unloaded.push(module),
                    Err(err) => errors.push(format!("{err:#}")),
                }
            }
        }
        Err(err) => errors.push(format!("{err:#}")),
    }
}

pub fn enforce_bluetooth_runtime(
    paths: BluetoothPaths<'_>,
    systemd_running: bool,
    control: &dyn BluetoothControl,
) -> Result<BluetoothEnforceSummary> {
    let mut summary = BluetoothEnforceSummary::default();
    let mut errors = Vec::new();

    if systemd_running {
        enforce_bt_services(control, &mut summary, &mut errors);
    }
    enforce_bt_rfkill(paths.sys_class_rfkill, &mut summary, &mut errors);
    enforce_bt_remoteproc(paths.sys_class_remoteproc, control, &mut summary, &mut errors);
    enforce_bt_usb(paths, &mut summary, &mut errors);
    enforce_bt_hci(paths.sys_class_bluetooth, control, &mut summary, &mut errors);
    enforce_bt_modules(paths.proc_modules, control, &mut summary, &mut errors);

    if !errors.is_empty() {
        bail!(
            "runtime Bluetooth blocking encountered errors:\n- {}",
            errors.join("\n- ")
        );
    }

    Ok(summary)
}

pub fn inspect_bluetooth_runtime(
    paths: BluetoothPaths<'_>,
    systemd_running: bool,
    control: &dyn BluetoothControl,
) -> BluetoothRuntimeSnapshot {
    let mut snap = BluetoothRuntimeSnapshot::default();

    if systemd_running {
        match control.active_services() {
            Ok(units) => snap.active_services = units,
            Err(err) => snap
                .inspection_errors
                .push(format!("cannot check active Bluetooth services: {err:#}")),
        }
    }

    match scan_usb_bluetooth(paths.sys_bus_usb_devices, paths.sys_class_bluetooth) {
        Ok(entries) => snap.usb_entries = entries,
        Err(err) => snap
            .inspection_errors
            .push(format!("cannot inspect USB Bluetooth devices: {err:#}")),
    }

    match scan_rfkill_bluetooth(paths.sys_class_rfkill) {
        Ok(entries) => snap.rfkill_entries = entries,
        Err(err) => snap
            .inspection_errors
            .push(format!("cannot inspect Bluetooth rfkill switches: {err:#}")),
    }

    match scan_remoteproc_bluetooth(paths.sys_class_remoteproc) {
        Ok(entries) => snap.remoteproc_entries = entries,
        Err(err) => snap
            .inspection_errors
            .push(format!("cannot inspect Bluetooth remoteproc devices: {err:#}")),
    }

    match scan_hci_adapters(paths.sys_class_bluetooth) {
        Ok(adapters) => {
            for hci in &adapters {
                match control.is_hci_up(hci) {
                    Ok(true) => snap.up_hci_adapters.push(hci.clone()),
                    Ok(false) => {}
                    Err(err) => snap
                        .inspection_errors
                        .push(format!("cannot inspect Bluetooth adapter {hci}: {err:#}")),
                }
            }
            snap.hci_adapters = adapters;
        }
        Err(err) => snap
            .inspection_errors
            .push(format!("cannot inspect Bluetooth HCI adapters: {err:#}")),
    }

    match scan_loaded_bluetooth_modules(paths.proc_modules) {
        Ok(modules) => snap.loaded_modules = modules,
        Err(err) => snap
            .inspection_errors
            .push(format!("cannot inspect loaded kernel modules: {err:#}")),
    }

    snap
}

pub fn verify_bluetooth_runtime(
    paths: BluetoothPaths<'_>,
    systemd_running: bool,
    control: &dyn BluetoothControl,
) -> Vec<String> {
    let snap = inspect_bluetooth_runtime(paths, systemd_running, control);
    let mut failures = snap.inspection_errors;

    for unit in snap.active_services {
        failures.push(format!(
            "Bluetooth systemd service {unit} is active (run 'apply-files' or 'check --repair')"
        ));
    }
    for entry in snap.usb_entries {
        if entry.is_active() {
            let kind = match entry.kind {
                UsbBluetoothKind::Device => "device",
                UsbBluetoothKind::Interface => "interface",
            };
            failures.push(format!(
                "USB Bluetooth {kind} {} is still authorized (run 'apply-files' or 'check --repair')",
                entry.name
            ));
        }
    }
    for entry in snap.rfkill_entries {
        if !entry.blocked {
            failures.push(format!(
                "Bluetooth rfkill switch {} is unblocked (run 'apply-files' or 'check --repair')",
                entry.name
            ));
        }
    }
    for entry in snap.remoteproc_entries {
        if entry.is_active() {
            failures.push(format!(
                "Bluetooth remoteproc {} is {} (run 'apply-files' or 'check --repair')",
                entry.name, entry.state
            ));
        }
    }
    for hci in snap.up_hci_adapters {
        failures.push(format!(
            "Bluetooth HCI adapter {hci} is UP (run 'apply-files' or 'check --repair')"
        ));
    }
    for module in snap.loaded_modules {
        failures.push(format!(
            "Bluetooth kernel module {module} is loaded (run 'apply-files' or 'check --repair')"
        ));
    }

    failures
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::os::unix::fs::symlink;

    use super::*;

    struct FakeBluetooth {
        active_services: RefCell<Vec<String>>,
        up_hcis: RefCell<BTreeSet<String>>,
        calls: RefCell<Vec<String>>,
        stop_fails: bool,
        unload_fails: bool,
        proc_modules_path: Option<PathBuf>,
    }

    impl FakeBluetooth {
        fn new() -> Self {
            Self {
                active_services: RefCell::new(Vec::new()),
                up_hcis: RefCell::new(BTreeSet::new()),
                calls: RefCell::new(Vec::new()),
                stop_fails: false,
                unload_fails: false,
                proc_modules_path: None,
            }
        }
    }

    impl BluetoothControl for FakeBluetooth {
        fn active_services(&self) -> Result<Vec<String>> {
            Ok(self.active_services.borrow().clone())
        }

        fn stop_service(&self, unit: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("stop:{unit}"));
            if self.stop_fails {
                bail!("simulated stop failure for {unit}");
            }
            self.active_services.borrow_mut().retain(|u| u != unit);
            Ok(())
        }

        fn reload_udev_rules(&self) -> Result<()> {
            self.calls.borrow_mut().push("udev-reload".to_string());
            Ok(())
        }

        fn unload_module(&self, module: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("rmmod:{module}"));
            if self.unload_fails {
                bail!("simulated rmmod failure for {module}");
            }
            if let Some(ref proc_path) = self.proc_modules_path
                && let Ok(text) = fs::read_to_string(proc_path)
            {
                let remaining: String = text
                    .lines()
                    .filter(|l| l.split_whitespace().next() != Some(module))
                    .map(|l| format!("{l}\n"))
                    .collect();
                fs::write(proc_path, remaining).unwrap();
            }
            Ok(())
        }

        fn is_hci_up(&self, hci: &str) -> Result<bool> {
            Ok(self.up_hcis.borrow().contains(hci))
        }

        fn bring_hci_down(&self, hci: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("hci-down:{hci}"));
            self.up_hcis.borrow_mut().remove(hci);
            Ok(())
        }

        fn stop_remoteproc(&self, entry: &RemoteprocBluetoothEntry) -> Result<()> {
            self.calls.borrow_mut().push(format!("rproc-stop:{}", entry.name));
            fs::write(entry.path.join("state"), "offline\n")?;
            Ok(())
        }
    }

    #[test]
    fn renders_modprobe_udev_and_systemd_templates_with_managed_headers() {
        let modprobe = render_modprobe_bluetooth_conf();
        assert_eq!(modprobe.lines().next(), Some(MANAGED_HEADER));
        assert!(modprobe.contains("alias net-pf-31 off\n"));
        for module in BLUETOOTH_KERNEL_MODULES {
            assert!(
                modprobe.contains(&format!("blacklist {module}\ninstall {module} /bin/false\n")),
                "missing blacklist/install for {module}"
            );
        }

        let udev = render_udev_bluetooth_rules();
        assert_eq!(udev.lines().next(), Some(MANAGED_HEADER));
        assert!(udev.contains(r#"ATTR{bDeviceClass}=="e0""#));
        assert!(udev.contains(r#"ATTR{bInterfaceClass}=="e0""#));
        assert!(udev.contains(r#"DRIVER=="btusb""#));
        assert!(udev.contains(r#"SUBSYSTEM=="rfkill""#));
        assert!(udev.contains(r#"SUBSYSTEM=="remoteproc", DRIVERS=="bt_rproc_driver""#));

        let dropin_path = Path::new(
            "/etc/systemd/system/bluetooth-controller@.service.d/picket-unifi-guard-bluetooth.conf",
        );
        let dropin = render_bluetooth_systemd_dropin(dropin_path);
        assert_eq!(dropin.lines().next(), Some(MANAGED_HEADER));
        assert!(dropin.contains("ConditionPathExists=!/etc/systemd/system/bluetooth-controller@.service.d/picket-unifi-guard-bluetooth.conf\n"));
    }

    #[test]
    fn parses_hciconfig_btmgmt_systemctl_and_proc_modules() {
        let up = "\
hci0:\tType: Primary  Bus: USB
\tBD Address: 02:00:00:00:00:01  ACL MTU: 310:10  SCO MTU: 64:8
\tUP RUNNING
\tRX bytes:1154 acl:0 sco:0 events:61 errors:0
";
        let down = "\
hci0:\tType: Primary  Bus: USB
\tBD Address: 02:00:00:00:00:01  ACL MTU: 310:10  SCO MTU: 64:8
\tDOWN
";
        assert!(parse_hciconfig_is_up(up));
        assert!(!parse_hciconfig_is_up(down));

        let powered = "\
hci0:\tPrimary controller
\tcurrent settings: powered br/edr
";
        let unpowered = "\
hci0:\tPrimary controller
\tcurrent settings: br/edr
";
        assert!(parse_btmgmt_is_powered(powered));
        assert!(!parse_btmgmt_is_powered(unpowered));

        let units = "\
bluetooth-controller@hci0.service loaded active exited bluetooth-controller@hci0.service
ble-http-transport.service loaded active running Bluetooth proxy
bt.service loaded active exited Qualcomm Bluetopia Bluetooth Stack
unrelated.service loaded active running Something else
";
        assert_eq!(
            parse_active_bluetooth_units(units),
            vec![
                "ble-http-transport.service".to_string(),
                "bluetooth-controller@hci0.service".to_string(),
                "bt.service".to_string(),
            ]
        );

        let proc_mods = "\
xhci_hcd 151552 1 xhci_plat_hcd, Live 0x0
bluetooth 500000 2 hci_uart,bnep, Live 0x0
hci_uart 80000 0 - Live 0x0
bnep 24000 0 - Live 0x0
";
        assert_eq!(
            parse_loaded_bluetooth_modules(proc_mods),
            vec![
                "bnep".to_string(),
                "hci_uart".to_string(),
                "bluetooth".to_string(),
            ]
        );

        assert_eq!(parse_hci_index("hci0"), Some(0));
        assert_eq!(parse_hci_index("hci12"), Some(12));
        assert_eq!(parse_hci_index("hci"), None);
        assert_eq!(parse_hci_index("hci0;id"), None);
        assert_eq!(parse_hci_index("eth0"), None);
    }

    #[test]
    fn scans_and_enforces_usb_composite_rfkill_hci_services_and_modules() {
        let tmp = tempfile::tempdir().unwrap();
        let usb_dir = tmp.path().join("sys/bus/usb/devices");
        let drivers_dir = tmp.path().join("sys/bus/usb/drivers/btusb");
        let bt_class = tmp.path().join("sys/class/bluetooth");
        let rfkill_dir = tmp.path().join("sys/class/rfkill");
        let proc_mods = tmp.path().join("proc/modules");

        // Non-Bluetooth USB root hub (must never be touched!)
        let hub = usb_dir.join("usb1");
        fs::create_dir_all(&hub).unwrap();
        fs::write(hub.join("bDeviceClass"), "09\n").unwrap();
        fs::write(hub.join("bDeviceSubClass"), "00\n").unwrap();
        fs::write(hub.join("bDeviceProtocol"), "01\n").unwrap();
        fs::write(hub.join("authorized"), "1\n").unwrap();

        // Pure USB Bluetooth device 1-1 (like UCG-Fiber CSR chip) + child interface 1-1:1.0
        let bt_dev = usb_dir.join("1-1");
        fs::create_dir_all(&bt_dev).unwrap();
        fs::write(bt_dev.join("bDeviceClass"), "e0\n").unwrap();
        fs::write(bt_dev.join("bDeviceSubClass"), "01\n").unwrap();
        fs::write(bt_dev.join("bDeviceProtocol"), "01\n").unwrap();
        fs::write(bt_dev.join("authorized"), "1\n").unwrap();

        let bt_dev_iface = usb_dir.join("1-1:1.0");
        fs::create_dir_all(&bt_dev_iface).unwrap();
        fs::write(bt_dev_iface.join("bInterfaceClass"), "e0\n").unwrap();
        fs::write(bt_dev_iface.join("bInterfaceSubClass"), "01\n").unwrap();
        fs::write(bt_dev_iface.join("bInterfaceProtocol"), "01\n").unwrap();
        fs::write(bt_dev_iface.join("authorized"), "1\n").unwrap();

        // Composite USB device 1-2 (e.g. Wi-Fi + BT): parent must stay authorized, only BT iface deauthorized
        let combo = usb_dir.join("1-2");
        fs::create_dir_all(&combo).unwrap();
        fs::write(combo.join("bDeviceClass"), "ef\n").unwrap();
        fs::write(combo.join("bDeviceSubClass"), "02\n").unwrap();
        fs::write(combo.join("bDeviceProtocol"), "01\n").unwrap();
        fs::write(combo.join("authorized"), "1\n").unwrap();

        let combo_wifi = usb_dir.join("1-2:1.0");
        fs::create_dir_all(&combo_wifi).unwrap();
        fs::write(combo_wifi.join("bInterfaceClass"), "ff\n").unwrap();
        fs::write(combo_wifi.join("bInterfaceSubClass"), "00\n").unwrap();
        fs::write(combo_wifi.join("bInterfaceProtocol"), "00\n").unwrap();
        fs::write(combo_wifi.join("authorized"), "1\n").unwrap();

        let combo_bt = usb_dir.join("1-2:1.1");
        fs::create_dir_all(&combo_bt).unwrap();
        fs::write(combo_bt.join("bInterfaceClass"), "ff\n").unwrap();
        fs::write(combo_bt.join("bInterfaceSubClass"), "01\n").unwrap();
        fs::write(combo_bt.join("bInterfaceProtocol"), "01\n").unwrap();
        fs::write(combo_bt.join("authorized"), "1\n").unwrap();
        fs::create_dir_all(&drivers_dir).unwrap();
        symlink(&drivers_dir, combo_bt.join("driver")).unwrap();

        // rfkill: one bluetooth (unblocked) and one wlan (must never be touched!)
        let rf_bt = rfkill_dir.join("rfkill0");
        fs::create_dir_all(&rf_bt).unwrap();
        fs::write(rf_bt.join("type"), "bluetooth\n").unwrap();
        fs::write(rf_bt.join("soft"), "0\n").unwrap();

        let rf_wlan = rfkill_dir.join("rfkill1");
        fs::create_dir_all(&rf_wlan).unwrap();
        fs::write(rf_wlan.join("type"), "wlan\n").unwrap();
        fs::write(rf_wlan.join("soft"), "0\n").unwrap();

        // Non-USB HCI adapter (e.g. UART)
        fs::create_dir_all(bt_class.join("hci0")).unwrap();

        // Loaded kernel modules
        fs::create_dir_all(proc_mods.parent().unwrap()).unwrap();
        fs::write(
            &proc_mods,
            "xhci_hcd 100 0 - Live 0x0\nbluetooth 200 1 hci_uart, Live 0x0\nhci_uart 50 0 - Live 0x0\n",
        )
        .unwrap();

        let paths = BluetoothPaths {
            modprobe_dir: &tmp.path().join("etc/modprobe.d"),
            udev_rules_dir: &tmp.path().join("etc/udev/rules.d"),
            sys_bus_usb_devices: &usb_dir,
            sys_usb_btusb_unbind: &drivers_dir.join("unbind"),
            sys_class_bluetooth: &bt_class,
            sys_class_rfkill: &rfkill_dir,
            sys_class_remoteproc: &tmp.path().join("sys/class/remoteproc"),
            proc_modules: &proc_mods,
        };

        let fake = FakeBluetooth::new();
        fake.active_services
            .borrow_mut()
            .push("bluetooth-controller@hci0.service".to_string());
        fake.up_hcis.borrow_mut().insert("hci0".to_string());
        let fake = FakeBluetooth {
            proc_modules_path: Some(proc_mods.clone()),
            ..fake
        };

        // Pre-enforcement verification catches every active Bluetooth surface.
        let before = verify_bluetooth_runtime(paths, true, &fake);
        assert_eq!(before.len(), 7, "expected 7 runtime findings, got: {before:?}");

        // Enforcement blocks everything while leaving non-Bluetooth hardware untouched.
        let summary = enforce_bluetooth_runtime(paths, true, &fake).unwrap();
        assert_eq!(
            summary.services_stopped,
            vec!["bluetooth-controller@hci0.service"]
        );
        assert_eq!(summary.rfkill_blocked, vec!["rfkill0"]);
        assert_eq!(summary.usb_deauthorized, vec!["1-1", "1-2:1.1"]);
        assert_eq!(summary.hci_downed, vec!["hci0"]);
        assert_eq!(summary.modules_unloaded, vec!["hci_uart", "bluetooth"]);

        // Verify non-Bluetooth devices/switches were untouched.
        assert_eq!(fs::read_to_string(hub.join("authorized")).unwrap().trim(), "1");
        assert_eq!(fs::read_to_string(combo.join("authorized")).unwrap().trim(), "1");
        assert_eq!(
            fs::read_to_string(combo_wifi.join("authorized")).unwrap().trim(),
            "1"
        );
        assert_eq!(fs::read_to_string(rf_wlan.join("soft")).unwrap().trim(), "0");

        // Verify Bluetooth devices/switches were blocked.
        assert_eq!(fs::read_to_string(bt_dev.join("authorized")).unwrap().trim(), "0");
        assert_eq!(
            fs::read_to_string(combo_bt.join("authorized")).unwrap().trim(),
            "0"
        );
        assert_eq!(fs::read_to_string(rf_bt.join("soft")).unwrap().trim(), "1");

        // Verify order: service stopped before hci-down, leaf module unloaded before bluetooth.
        let calls = fake.calls.borrow();
        let stop_pos = calls
            .iter()
            .position(|c| c == "stop:bluetooth-controller@hci0.service")
            .unwrap();
        let hci_pos = calls.iter().position(|c| c == "hci-down:hci0").unwrap();
        let uart_pos = calls.iter().position(|c| c == "rmmod:hci_uart").unwrap();
        let bt_pos = calls.iter().position(|c| c == "rmmod:bluetooth").unwrap();
        assert!(stop_pos < hci_pos);
        assert!(uart_pos < bt_pos);

        // Post-enforcement verification passes cleanly!
        let after = verify_bluetooth_runtime(paths, true, &fake);
        assert!(after.is_empty(), "expected clean verification, got: {after:?}");
    }

    #[test]
    fn stops_qualcomm_bt_remoteproc_without_touching_wifi_remoteprocs() {
        let tmp = tempfile::tempdir().unwrap();
        let rproc_dir = tmp.path().join("sys/class/remoteproc");

        // Wi-Fi remoteproc0 (must NEVER be touched!)
        let wifi0 = rproc_dir.join("remoteproc0");
        fs::create_dir_all(wifi0.join("device")).unwrap();
        fs::write(wifi0.join("state"), "running\n").unwrap();
        fs::write(
            wifi0.join("device/uevent"),
            "DRIVER=qcom-q6v5-wcss-pil\nOF_NAME=qcom_q6v5_wcss\n",
        )
        .unwrap();

        // Wi-Fi userpd remoteproc1 (must NEVER be touched!)
        let wifi1 = rproc_dir.join("remoteproc1");
        fs::create_dir_all(wifi1.join("device")).unwrap();
        fs::write(wifi1.join("state"), "running\n").unwrap();
        fs::write(wifi1.join("device/uevent"), "OF_NAME=q6v5_wcss_userpd1\n").unwrap();

        // Bluetooth M0 remoteproc3 (bound to bt_rproc_driver)
        let bt3 = rproc_dir.join("remoteproc3");
        fs::create_dir_all(bt3.join("device")).unwrap();
        fs::write(bt3.join("state"), "running\n").unwrap();
        fs::write(
            bt3.join("device/uevent"),
            "DRIVER=bt_rproc_driver\nMODALIAS=platform:bt_rproc_driver\n",
        )
        .unwrap();

        let paths = BluetoothPaths {
            modprobe_dir: &tmp.path().join("missing-modprobe"),
            udev_rules_dir: &tmp.path().join("missing-udev"),
            sys_bus_usb_devices: &tmp.path().join("missing-usb"),
            sys_usb_btusb_unbind: &tmp.path().join("missing-unbind"),
            sys_class_bluetooth: &tmp.path().join("missing-bt"),
            sys_class_rfkill: &tmp.path().join("missing-rfkill"),
            sys_class_remoteproc: &rproc_dir,
            proc_modules: &tmp.path().join("missing-modules"),
        };

        let fake = FakeBluetooth::new();
        fake.active_services.borrow_mut().push("bt.service".to_string());

        let before = verify_bluetooth_runtime(paths, true, &fake);
        assert_eq!(before.len(), 2, "expected bt.service + remoteproc3: {before:?}");
        assert!(before.iter().any(|m| m.contains("bt.service")));
        assert!(before.iter().any(|m| m.contains("remoteproc3")));

        let summary = enforce_bluetooth_runtime(paths, true, &fake).unwrap();
        assert_eq!(summary.services_stopped, vec!["bt.service"]);
        assert_eq!(summary.remoteproc_stopped, vec!["remoteproc3"]);

        // Wi-Fi remoteprocs untouched; Bluetooth remoteproc offline.
        assert_eq!(fs::read_to_string(wifi0.join("state")).unwrap().trim(), "running");
        assert_eq!(fs::read_to_string(wifi1.join("state")).unwrap().trim(), "running");
        assert_eq!(fs::read_to_string(bt3.join("state")).unwrap().trim(), "offline");
        assert!(verify_bluetooth_runtime(paths, true, &fake).is_empty());
    }

    #[test]
    fn empty_host_without_bluetooth_hardware_passes_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = BluetoothPaths {
            modprobe_dir: &tmp.path().join("missing-modprobe"),
            udev_rules_dir: &tmp.path().join("missing-udev"),
            sys_bus_usb_devices: &tmp.path().join("missing-usb"),
            sys_usb_btusb_unbind: &tmp.path().join("missing-unbind"),
            sys_class_bluetooth: &tmp.path().join("missing-bt"),
            sys_class_rfkill: &tmp.path().join("missing-rfkill"),
            sys_class_remoteproc: &tmp.path().join("missing-remoteproc"),
            proc_modules: &tmp.path().join("missing-modules"),
        };
        let fake = FakeBluetooth::new();
        assert!(verify_bluetooth_runtime(paths, false, &fake).is_empty());
        let summary = enforce_bluetooth_runtime(paths, false, &fake).unwrap();
        assert_eq!(summary, BluetoothEnforceSummary::default());
    }

    /// Applies the rules for the event `action` of the USB device or interface at `dir` to files
    /// laid out as in sysfs, where an interface's directory is inside its device's. Returns the
    /// files written. Knows only the keys the USB rules use.
    fn run_usb_rules(action: &str, dir: &Path) -> Vec<PathBuf> {
        let devtype = if dir.join("bInterfaceClass").try_exists().unwrap() {
            "usb_interface"
        } else {
            "usb_device"
        };
        let mut written = Vec::new();
        let mut skip_to: Option<String> = None;
        'rules: for line in render_udev_bluetooth_rules().lines() {
            if line.starts_with('#') {
                continue;
            }
            let mut goto = None;
            for token in line.split(", ") {
                let (rest, value) = token.strip_suffix('"').unwrap().split_once('"').unwrap();
                if rest == "LABEL=" {
                    if skip_to.as_deref() == Some(value) {
                        skip_to = None;
                    }
                    continue;
                }
                if skip_to.is_some() {
                    continue 'rules;
                }
                let (key, op) = rest.split_at(rest.find(['=', '!']).unwrap());
                let attr = key.strip_prefix("ATTR{").and_then(|k| k.strip_suffix('}'));
                let actual = match (key, attr) {
                    ("GOTO", _) => {
                        goto = Some(value.to_string());
                        continue;
                    }
                    (_, Some(attr)) if op == "=" => {
                        let file = dir.join(attr);
                        fs::write(&file, value).unwrap();
                        written.push(fs::canonicalize(file).unwrap());
                        continue;
                    }
                    (_, Some(attr)) => read_sysfs_trimmed(&dir.join(attr)),
                    ("ACTION", _) => Some(action.to_string()),
                    ("SUBSYSTEM", _) => Some("usb".to_string()),
                    ("ENV{DEVTYPE}", _) => Some(devtype.to_string()),
                    ("DRIVER", _) => driver_link_name(dir),
                    ("DRIVERS", _) => None,
                    _ => panic!("unknown key in {token}"),
                };
                let is_match = actual.is_some_and(|actual| value.split('|').any(|v| v == actual));
                if is_match != (op == "==") {
                    continue 'rules;
                }
            }
            skip_to = goto;
        }
        assert_eq!(skip_to, None, "GOTO without its LABEL");
        written
    }

    fn write_usb_dir(dir: &Path, prefix: &str, class: [&str; 3]) {
        fs::create_dir_all(dir).unwrap();
        for (name, value) in ["Class", "SubClass", "Protocol"].iter().zip(class) {
            fs::write(dir.join(format!("{prefix}{name}")), format!("{value}\n")).unwrap();
        }
        fs::write(dir.join("authorized"), "1\n").unwrap();
    }

    #[test]
    fn udev_rules_and_guard_write_to_the_same_usb_level() {
        const BT: [&str; 3] = ["e0", "01", "01"];
        const VENDOR: [&str; 3] = ["ff", "00", "00"];
        const COMPOSITE: [&str; 3] = ["ef", "02", "01"];

        // Device class, whether its class can be read, interface class, bound to btusb: what an
        // event of the interface switches off.
        for (device, readable, interface, btusb, expected) in [
            (BT, true, BT, false, Some("1-1")),
            (BT, true, BT, true, Some("1-1")),
            (["e0", "01", "04"], true, VENDOR, true, Some("1-1")),
            (COMPOSITE, true, BT, false, Some("1-1:1.0")),
            (COMPOSITE, true, VENDOR, true, Some("1-1:1.0")),
            (COMPOSITE, true, VENDOR, false, None),
            (["00", "00", "00"], true, BT, false, Some("1-1:1.0")),
            // Another wireless device (class e0, but no Bluetooth protocol).
            (["e0", "01", "02"], true, BT, false, Some("1-1:1.0")),
            // Still blocked when the class of the device can't be read.
            (BT, false, BT, false, Some("1-1:1.0")),
        ] {
            for action in ["add", "change", "bind"] {
                let case = format!("{action}: {device:?} {readable} {interface:?} {btusb}");
                let tmp = tempfile::tempdir().unwrap();
                let root = fs::canonicalize(tmp.path()).unwrap();
                let dev = root.join("1-1");
                let iface = dev.join("1-1:1.0");
                write_usb_dir(&dev, "bDevice", device);
                write_usb_dir(&iface, "bInterface", interface);
                if btusb {
                    symlink("/sys/bus/usb/drivers/btusb", iface.join("driver")).unwrap();
                }
                let bus = root.join("bus");
                fs::create_dir(&bus).unwrap();
                symlink(&dev, bus.join("1-1")).unwrap();
                symlink(&iface, bus.join("1-1:1.0")).unwrap();
                let guard: Vec<String> = scan_usb_bluetooth(&bus, &root.join("no-class"))
                    .unwrap()
                    .into_iter()
                    .map(|entry| entry.name)
                    .collect();
                if !readable {
                    fs::remove_file(dev.join("bDeviceClass")).unwrap();
                }

                let written: Vec<String> = run_usb_rules(action, &iface)
                    .iter()
                    .map(|file| {
                        assert_eq!(file.file_name().unwrap(), "authorized");
                        assert_eq!(fs::read_to_string(file).unwrap(), "0");
                        file.parent()
                            .unwrap()
                            .file_name()
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_string()
                    })
                    .collect();
                // The kernel sends "bind" only once a driver is bound.
                if action == "bind" && !btusb && expected == Some("1-1:1.0") {
                    assert_eq!(written, Vec::<String>::new(), "{case}");
                    continue;
                }
                let expected: Vec<String> = expected.map(str::to_string).into_iter().collect();
                assert_eq!(written, expected, "{case}");
                if readable {
                    assert_eq!(guard, expected, "{case}");
                }
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let dev = tmp.path().join("1-1");
        write_usb_dir(&dev, "bDevice", BT);
        assert_eq!(run_usb_rules("add", &dev).len(), 1);
        write_usb_dir(&dev, "bDevice", COMPOSITE);
        assert!(run_usb_rules("add", &dev).is_empty());
    }

    #[test]
    fn a_bluetooth_device_plugged_in_during_the_scan_is_switched_off_as_a_whole() {
        // Missing from the list of USB devices, which was read before, but already an adapter.
        for (device, expected) in [
            (["e0", "01", "01"], ("1-1", UsbBluetoothKind::Device)),
            (["ef", "02", "01"], ("1-1:1.0", UsbBluetoothKind::Interface)),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let dev = tmp.path().join("1-1");
            let iface = dev.join("1-1:1.0");
            write_usb_dir(&dev, "bDevice", device);
            write_usb_dir(&iface, "bInterface", ["e0", "01", "01"]);
            let bus = tmp.path().join("bus");
            fs::create_dir(&bus).unwrap();
            let class = tmp.path().join("class");
            for hci in ["hci0", "hci1"] {
                fs::create_dir_all(class.join(hci)).unwrap();
                symlink(&iface, class.join(hci).join("device")).unwrap();
            }
            let scan = || -> Vec<(String, UsbBluetoothKind)> {
                let entries = scan_usb_bluetooth(&bus, &class).unwrap();
                entries.into_iter().map(|e| (e.name, e.kind)).collect()
            };
            let expected = vec![(expected.0.to_string(), expected.1)];
            assert_eq!(scan(), expected);
            // The list has the interface, but not the device.
            symlink(&iface, bus.join("1-1:1.0")).unwrap();
            assert_eq!(scan(), expected);
        }
    }
}
