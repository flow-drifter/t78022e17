#!/usr/bin/env python3
"""Semantic validator for Plan 153 §7 campaign outputs.

Invoked by both `run_campaign.sh` and `run_unifi_arm.sh` after each step and across the whole
staging directory before `machine.txt` is published. Standard library only.

Schema modes:
- `current` (default; publication gate used by both runners): enforces every current producer and
  consumer invariant, including whole-process `clock_getcpuclockid` CPU evidence, non-definitive
  (`null`) sampled `/proc` RSS coverage verdicts with observational relations, exact linearized
  `PeakAlloc` live-heap verdicts recomputed from per-batch observations, runtime `ObjectPlan`
  provenance and complete non-empty `planned_batches` entries, strict JSON-type-aware stream
  equivalence (`LIVE_ROW` vs `LIVE_SUMMARY.rows` and `OVERRIDES_REVERT_CASE` vs
  `OVERRIDES_REVERT_SUMMARY.cases`), complete per-repeat arrays, per-variant budget and companion
  contracts, production binary SHA-256 parity across `machine.txt` and all live-edge logs, runner
  architecture matching, and physical block-device lineage + sector-granular write counters on
  `unifi-arm64`.
- `legacy-archive`: explicit compatibility mode for historical archived runs (e.g. `2026-12-05-*`
  before #108/#117). Never used by the campaign publication runners.
"""

import argparse
import fcntl
import json
import math
import os
import re
import stat
import struct
import sys
import uuid
from pathlib import Path

SCHEMAS = ("current", "legacy-archive")

RUNNER_EXPECTED_ARCH = {
    "hosted-x86": "x86_64",
    "hosted-arm64": "aarch64",
    "unifi-arm64": "aarch64",
}
VALID_ARCHS = ("x86_64", "aarch64")

SECTOR_BYTES = 512
U64_MAX = (1 << 64) - 1

# Supported physical block filesystems with complete filesystem-specific physical-write evidence:
# - ext2/ext3/ext4: verified via on-disk superblock (offset 1024, magic 0xEF53) proving no
#   external journal (internal journal or no journal) plus absence of external journal mount opts.
# - btrfs: verified via complete `/sys/fs/btrfs/<fsid>/devices` + mandatory `devinfo/*/missing==0`
#   enumeration proving every member device is healthy and backed solely by `block_dev`.
# All other filesystems (including f2fs, xfs, zfs, bcachefs) fail closed conservatively because
# single-disk physical-write containment cannot be proved without filesystem-specific enumeration.
EXT_BLOCK_FSTYPES = frozenset({"ext2", "ext3", "ext4"})
BTRFS_BLOCK_FSTYPES = frozenset({"btrfs"})
SUPPORTED_BLOCK_FSTYPES = EXT_BLOCK_FSTYPES | BTRFS_BLOCK_FSTYPES
EXTERNAL_BLOCK_MOUNT_OPTS = ("journal_dev=", "journal_path=", "logdev=", "rtdev=")

EXT_SUPERBLOCK_OFFSET = 1024
EXT_SUPERBLOCK_SIZE = 1024
EXT_SUPER_MAGIC = 0xEF53
EXT_FEATURE_COMPAT_HAS_JOURNAL = 0x0004
EXT_FEATURE_INCOMPAT_JOURNAL_DEV = 0x0008
BTRFS_IOC_FS_INFO = 0x8400941F
BTRFS_FS_INFO_SIZE = 1024

# Non-disk / virtual / network filesystems that cannot back physical block-device SSD accounting.
VIRTUAL_NON_BLOCK_FSTYPES = frozenset(
    {
        "9p",
        "autofs",
        "binfmt_misc",
        "bpf",
        "cgroup",
        "cgroup2",
        "cifs",
        "debugfs",
        "devpts",
        "devtmpfs",
        "efivarfs",
        "hugetlbfs",
        "mqueue",
        "nfs",
        "nfs4",
        "none",
        "overlay",
        "overlayfs",
        "proc",
        "pstore",
        "ramfs",
        "securityfs",
        "smb3",
        "squashfs",
        "sysfs",
        "tmpfs",
        "tracefs",
        "virtiofs",
    }
)

IP_DELTA_CASES = (
    "control_gate_v4_4100",
    "control_gate_v6_4100",
    "real_hagezi_tif_v4",
    "real_rir_us_v4_cidr",
    "real_rir_us_v6_cidr",
)
IP_DELTA_DECODERS = (
    "json_unlisted",
    "json_production_listed",
    "binary_production_listed",
)

RICH_RULE_FIXTURES = (
    "adguard_dns_filter",
    "custom_10k_shared_with_psl_entities",
    "custom_10k_shared_no_entities",
    "custom_10k_unique_da_with_psl_entities",
    "custom_10k_unique_da_no_entities",
)
OVERRIDE_BUNDLES = RICH_RULE_FIXTURES + (
    "hagezi_ultimate_plus_adguard_exc",
    "hagezi_ultimate_plus_custom_10k",
)

COMPACTION_SIM_TUPLES = tuple(
    (mode, budget, copies)
    for budget, copies in ((0.0, 1), (16.0, 1), (4.0, 1), (2.0, 1), (1.0, 1), (16.0, 4), (4.0, 4))
    for mode in ("exact_overlay", "legacy_slot_only")
)
COMPACTION_CHURN_RUNS = (
    ("16mib_1bundle_unifi_default", "exact_codec2"),
    ("16mib_1bundle_unifi_default", "legacy_codec1"),
    ("1mib_1bundle", "exact_codec2"),
    ("1mib_1bundle", "legacy_codec1"),
    ("4mib_4bundle", "exact_codec2"),
    ("4mib_4bundle", "legacy_codec1"),
    ("whole_base_by_default_1bundle", "exact_codec2"),
)
COMPACTION_IDENTICAL_LABELS = tuple(
    f"identical_{codec}_rep{rep}" for codec in ("c1", "c2") for rep in range(3)
)

COLD_PROBE_LAYOUTS = (
    "scale1_1shard",
    "scale1_16shard_dir",
    "old_1shard",
)

RICH_ACTIVATION_FIXTURES = (
    "adguard_dns_filter_plus_1_rich",
    "custom_10k_shared_with_psl_entities",
    "custom_10k_shared_no_entities",
    "custom_10k_unique_da_with_psl_entities",
    "custom_10k_unique_da_no_entities",
)
RICH_ACTIVATION_UPDATE_KINDS = ("delta_update", "base_replacement")
RICH_ACTIVATION_PAIRS = tuple(
    (fixture, kind) for fixture in RICH_ACTIVATION_FIXTURES for kind in RICH_ACTIVATION_UPDATE_KINDS
)

HEAP_VERIFY_CASES = (
    "hagezi_delta_layered_tight",
    "hagezi_delta_layered_128mib",
    "hagezi_delta_layered_384mib",
    "hagezi_base_layered_tight",
    "adguard_delta_tight",
    "adguard_base_tight",
)
HEAP_FIXED_BUDGETS = {
    "hagezi_delta_layered_128mib": 128,
    "hagezi_delta_layered_384mib": 384,
}

REVERT_CASE_SPECS = {
    f"{bundle}_{mode}_{budget}": (bundle, mode, 384 if budget == "384mib" else None)
    for bundle in ("adguard_dns_filter", "hagezi_plus_adguard_exc")
    for mode in ("delta_update", "base_replacement")
    for budget in ("tight", "384mib")
}
REVERT_CASES = tuple(REVERT_CASE_SPECS.keys())

LIVE_CONTROL_VARIANTS = (
    "no_update_384",
    "no_update_tight",
    "no_update_128_companions",
    "no_update_384_companions",
)
LIVE_UPDATE_VARIANTS = (
    "delta_fast_384",
    "delta_layered_tight",
    "base_layered_tight",
    "delta_layered_128_companions",
    "delta_layered_384_companions",
)
LIVE_VARIANTS = LIVE_CONTROL_VARIANTS + LIVE_UPDATE_VARIANTS
LIVE_COMPANION_PAIRS = (
    ("no_update_tight", "delta_layered_tight"),
    ("no_update_128_companions", "delta_layered_128_companions"),
    ("no_update_384_companions", "delta_layered_384_companions"),
)

ACTIVATION_COUNTER_KEYS = (
    "by_mode",
    "batches",
    "taints",
    "reverts",
    "unstaged",
    "resumes",
    "recovery_unavailable",
)

BASE_STAGE_FILES = (
    "machine.txt",
    "ip_deltas.json",
    "rich_and_overrides.json",
    "compaction_ssd_x86.json",
    "rich_activation_cpu.log",
    "heap_verify.log",
    "revert_verify.log",
    "live_window.log",
    "overrides_revert.log",
    "activations_counts.log",
)

RSS_VERDICT_NOTE = "unbounded_proc_rss_endpoint_error_no_definitive_verdict"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class ValidationError(ValueError):
    """Raised when a Plan 153 campaign artifact fails syntactic or semantic validation."""


def _check_schema(schema):
    if schema not in SCHEMAS:
        raise ValidationError(f"unknown schema mode: {schema!r} (expected one of {SCHEMAS!r})")


def _check_arch_arg(expected_arch):
    if expected_arch is not None and expected_arch not in VALID_ARCHS:
        raise ValidationError(
            f"unknown architecture: {expected_arch!r} (expected one of {VALID_ARCHS!r})"
        )


def _check_edge_sha_arg(expected_edge_sha256, context="edge_prod_sha256"):
    if expected_edge_sha256 is not None and (
        not isinstance(expected_edge_sha256, str) or not HEX64_RE.match(expected_edge_sha256)
    ):
        raise ValidationError(f"{context}: expected 64-character lowercase hex SHA-256")


def _check_block_dev_name(dev, context):
    if not isinstance(dev, str) or not dev or "/" in dev or dev in (".", ".."):
        raise ValidationError(f"{context}: invalid canonical block device name")
    if any(ch.isspace() for ch in dev):
        raise ValidationError(f"{context}: invalid canonical block device name")
    return dev


VIRTUAL_OR_STACKED_DEV_RE = re.compile(
    r"^(dm-[0-9]+|md[0-9]+|md_d[0-9]+|loop[0-9]+|zram[0-9]+|ram[0-9]+|"
    r"nullb[0-9]+|brd[0-9]+|vd[a-z]+|xvd[a-z]+|"
    r"nbd[0-9]+|bcache[0-9]+|drbd[0-9]+|rbd[0-9]+|zd[0-9]+)(p[0-9]+)?$"
)
PHYSICAL_WHOLE_DISK_RE = re.compile(
    r"^(nvme[0-9]+n[0-9]+|mmcblk[0-9]+|sd[a-z]+|hd[a-z]+)$"
)
PHYSICAL_DISK_ALLOWED_BUSES = {
    "nvme": frozenset({"nvme", "pci"}),
    "mmcblk": frozenset({"mmc"}),
    "sd": frozenset({"scsi"}),
    "hd": frozenset({"ide", "ata"}),
}
PHYSICAL_DISK_ALLOWED_CONTROLLERS = {
    "nvme": frozenset({"nvme:pcie:pci"}),
    "mmcblk": frozenset({"mmc:platform", "mmc:pci", "mmc:acpi", "mmc:amba"}),
    "sd": frozenset(
        {
            "scsi:ata:pci",
            "scsi:ata:platform",
            "scsi:ata:acpi",
        }
    ),
    "hd": frozenset(
        {
            "ide:pci",
            "ide:platform",
            "ide:acpi",
            "ata:pci",
            "ata:platform",
            "ata:acpi",
        }
    ),
}
PUBLIC_STORAGE_KEYS = frozenset(
    {
        "storage_block_dev",
        "storage_block_bus",
        "storage_block_controller",
        "storage_mount_source",
        "storage_mount_resolved",
        "storage_mount_source_kind",
        "storage_mount_fstype",
        "storage_logical_block_size",
        "storage_fs_evidence",
        "storage_fs_members",
        "storage_block_lineage",
        "storage_size_gib",
    }
)
PUBLIC_MACHINE_COMMON_KEYS = frozenset(
    {
        "date_utc",
        "product_sha",
        "uname",
        "edge_prod_sha256",
        "edge_prod_features",
    }
)
PUBLIC_MACHINE_OPTIONAL_KEYS = frozenset(
    {
        "rustc",
        "nproc",
        "cgroup_cpu_max",
        "cgroup_memory_max",
        "cpu0_governor",
        "cpu0_freq_khz",
    }
)
ALLOWED_MACHINE_KV_KEYS = PUBLIC_MACHINE_COMMON_KEYS | PUBLIC_MACHINE_OPTIONAL_KEYS
MACHINE_DATE_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
MACHINE_PRODUCT_SHA_RE = re.compile(r"^([0-9a-f]{7,64}|unknown)$")
MACHINE_UNAME_RE = re.compile(r"^Linux [0-9A-Za-z._+-]+ (x86_64|aarch64) (GNU/Linux|Linux)$")
MACHINE_RUSTC_RE = re.compile(
    r"^rustc [0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z._-]+)? \([0-9A-Za-z._ -]+\)$"
)
MACHINE_POS_INT_RE = re.compile(r"^[1-9][0-9]*$")
MACHINE_CGROUP_CPU_MAX_RE = re.compile(r"^(none|(max|[1-9][0-9]*)( [1-9][0-9]*)?)$")
MACHINE_CGROUP_MEM_MAX_RE = re.compile(r"^(none|max|[1-9][0-9]*)$")
MACHINE_CPU_GOV_RE = re.compile(r"^[a-zA-Z0-9_-]+$")
MACHINE_CPU_FREQ_RE = re.compile(r"^([0-9]+|unknown)$")
MACHINE_CRATE_OR_FEAT_RE = re.compile(r"^[a-zA-Z0-9_-]+$")
MACHINE_CPU_COLON_LINE_RE = re.compile(
    r"^(Architecture|Vendor ID|Model name|CPU\(s\)|model name|Model)[ \t]*:[ \t]*([^\r\n=]+)$"
)
MACHINE_CPU_VENDOR_VAL_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9 _.-]{0,63}|-)$")
MACHINE_CPU_MODEL_VAL_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9 .,_()+@-]{0,127}|-)$")
UUID_SUBSTR_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
ALLOWED_FREE_HEADER_RE = re.compile(
    r"^[ \t]*total[ \t]+used[ \t]+free[ \t]+shared[ \t]+(buff/cache[ \t]+available|buffers[ \t]+cached)[ \t]*$"
)
ALLOWED_FREE_MEM_RE = re.compile(r"^(Mem|Swap):[ \t]+[0-9]+([ \t]+[0-9]+)*[ \t]*$")
PCI_VENDOR_RE = re.compile(r"^0x[0-9a-f]{4}$")
PCI_CLASS_RE = re.compile(r"^0x[0-9a-f]{6}$")
VIRTUAL_OR_CLOUD_PCI_VENDORS = frozenset(
    {
        "0x1234",  # QEMU / Bochs
        "0x1414",  # Microsoft Hyper-V / Azure virtual PCIe
        "0x15ad",  # VMware
        "0x1ab8",  # Parallels
        "0x1ae0",  # Google Cloud (GCE virtual NVMe / Persistent Disk)
        "0x1af4",  # Red Hat Virtio
        "0x1b36",  # Red Hat QEMU PCIe
        "0x1d0f",  # Amazon.com / AWS Nitro (Elastic Block Store / EC2 virtual NVMe)
        "0x1ded",  # Alibaba Cloud virtual PCIe
        "0x5853",  # XenSource
        "0x80ee",  # Oracle VirtualBox / InnoTek
    }
)
VIRTUAL_OR_INDETERMINATE_DISK_IDENTITY_RE = re.compile(
    r"(?:^|[^a-z0-9])("
    r"elastic[ _-]+block[ _-]+store|amazon(?:[ _-]+ec2|[ _-]+elastic)?|aws|ebs|"
    r"google[ _-]+(?:persistent|ephemeral)|persistent[ _-]*disk|ephemeral[ _-]*disk|"
    r"msft[ _-]+virtual|microsoft[ _-]+virtual|hyper[ _-]*v|azure|"
    r"qemu|vmware|vbox|virtualbox|bochs|parallels|xen|kvm|virtual|"
    r"file[ _-]*stor|file[ _-]*backed|gadget|ramdisk|loopback|null_blk|scsi_debug|tcm_loop|"
    r"iscsi|ceph|rbd|nbd|drbd|"
    r"megaraid|logical[ _-]+volume|smart[ _-]+array|perc|raid"
    r")(?:[^a-z0-9]|$)",
    re.IGNORECASE,
)
VIRTUAL_SCSI_VENDORS = frozenset(
    {
        "amazon",
        "aws",
        "bochs",
        "google",
        "iet",
        "linux",
        "lio-org",
        "msft",
        "qemu",
        "scst",
        "vbox",
        "virtual",
        "vmware",
        "xen",
    }
)
PCI_BRIDGE_OR_STUB_DRIVERS = frozenset(
    {
        "pcieport",
        "pci-bridge",
        "pci_bridge",
        "pci-stub",
        "vfio-pci",
        "uio_pci_generic",
        "igb_uio",
        "pciback",
        "xen-pciback",
        "shpchp",
        "acpiphp",
        "portdrv",
        "simple-pm-bus",
        "simple-bus",
    }
)
HARDWARE_RAID_OR_SAN_DRIVERS = frozenset(
    {
        "megaraid_sas",
        "megaraid_mbox",
        "megaraid",
        "megasas",
        "aacraid",
        "hpsa",
        "smartpqi",
        "cciss",
        "3w-9xxx",
        "3w-sas",
        "3w-xxxx",
        "arcmsr",
        "ips",
        "mvumi",
        "pmcraid",
        "mpt3sas",
        "mpt2sas",
        "mptsas",
        "mptspi",
        "qla2xxx",
        "lpfc",
        "bfa",
        "fcoe",
        "bnx2fc",
        "qedf",
        "fnic",
    }
)
NVME_ENDPOINT_DRIVERS = frozenset({"nvme"})
USB_STORAGE_DRIVERS = frozenset({"usb-storage", "uas"})
USB_HOST_CONTROLLER_DRIVERS = frozenset(
    {
        "xhci_hcd",
        "xhci-hcd",
        "xhci_pci",
        "xhci-pci",
        "xhci-plat-hcd",
        "ehci-pci",
        "ehci_hcd",
        "ehci-platform",
        "ehci-orion",
        "ehci-exynos",
        "ehci-msm",
        "ohci-pci",
        "ohci_hcd",
        "ohci-platform",
        "uhci_hcd",
        "dwc3",
        "dwc2",
        "musb-hdrc",
        "cdns3",
        "cdnsp-pci",
        "chipidea",
        "fotg210-hcd",
        "isp1760",
        "oxu210hp-hcd",
        "sl811-hcd",
    }
)
IDE_CONTROLLER_DRIVERS = frozenset(
    {
        "piix",
        "ide-pci-generic",
        "ide_generic",
        "amd74xx",
        "via82cxxx",
        "atiixp",
        "sis5513",
        "pdc202xx_new",
        "pdc202xx_old",
        "cmd64x",
    }
)
MMC_HOST_DRIVER_PREFIXES = (
    "sdhci",
    "dw_mmc",
    "dwmmc",
    "mmci",
    "bcm2835",
    "brcmstb",
    "meson-gx-mmc",
    "mtk-sd",
    "sunxi-mmc",
    "mxs-mmc",
    "omap_hsmmc",
    "rtsx_pci_sdmmc",
    "rtsx_usb_sdmmc",
    "tifm_sd",
    "via-sdmmc",
    "cb710-mmc",
    "toshsd",
    "vub300",
    "ushc",
    "renesas_sdhi",
    "uniphier-sd",
    "owl-mmc",
    "litex_mmc",
    "atmel-mci",
    "cavium-mmc",
    "alcor_sdmmc",
    "cqhci",
    "rockchip-dw-mmc",
    "pxamci",
    "esdhc",
    "arasan",
)
VIRTUAL_CONTROLLER_SUBSYSTEMS = frozenset(
    {
        "virtual",
        "virtio",
        "vmbus",
        "xen",
        "uml",
        "pseudo",
        "iscsi_transport",
        "iscsi_session",
        "fc_transport",
        "srp_transport",
        "vhost",
    }
)
VIRTUAL_STORAGE_DRIVERS = frozenset(
    {
        "virtio_scsi",
        "virtio_blk",
        "virtio-pci",
        "virtio_mmio",
        "scsi_debug",
        "hv_storvsc",
        "vmw_pvscsi",
        "xen_blkfront",
        "xen_scsifront",
        "xen-scsifront",
        "ibmvscsi",
        "tcm_loop",
        "iscsi_tcp",
        "libiscsi",
        "be2iscsi",
        "qla4xxx",
        "cxgb3i",
        "cxgb4i",
        "bnx2i",
        "qedi",
        "vhost_scsi",
        "vhci_hcd",
        "dummy_hcd",
        "nvme-loop",
        "nvme-tcp",
        "nvme-rdma",
        "nvme-fc",
        "null_blk",
        "loop",
        "brd",
        "zram",
        "nbd",
        "mmc_test",
    }
)
VIRTUAL_ANCESTOR_PREFIXES = (
    "pseudo_",
    "tcm_loop",
    "virtio",
    "vmbus",
    "session",
    "connection",
    "iscsi_",
    "rport-",
)
ATA_CONTROLLER_DRIVERS = frozenset(
    {
        "ahci",
        "ahci_platform",
        "sata_mv",
        "sata_sil",
        "sata_sil24",
        "sata_nv",
        "sata_via",
        "ata_piix",
        "ata_generic",
        "pata_platform",
        "libata",
    }
)
HARDWARE_HOST_SUBSYSTEMS = frozenset({"pci", "platform", "acpi"})
MMC_HOST_SUBSYSTEMS = frozenset({"platform", "pci", "acpi", "amba"})
STORAGE_SIZE_GIB_RE = re.compile(r"^[0-9]+(\.[0-9]+)?$")
STACKED_WHOLE_DEV_RE = re.compile(
    r"^(dm-[0-9]+|md[0-9]+|md_d[0-9]+|bcache[0-9]+|drbd[0-9]+|rbd[0-9]+)$"
)
STACKED_PART_DEV_RE = re.compile(
    r"^(dm-[0-9]+|md[0-9]+|md_d[0-9]+|bcache[0-9]+|drbd[0-9]+|rbd[0-9]+)p([0-9]+)$"
)
PARTITION_SHAPED_DEV_RE = re.compile(
    r"^(nvme[0-9]+n[0-9]+p[0-9]+|mmcblk[0-9]+p[0-9]+|loop[0-9]+p[0-9]+|"
    r"(sd|vd|hd|xvd|dasd)[a-z]+[0-9]+|"
    r"(dm-[0-9]+|md[0-9]+|md_d[0-9]+|bcache[0-9]+|drbd[0-9]+|rbd[0-9]+)p[0-9]+)$"
)
DISK_ALIAS_SUBDIRS = ("by-uuid", "by-partuuid", "by-id", "by-path", "by-label", "by-partlabel")
GENERIC_MOUNT_SOURCE_KINDS = frozenset(
    {
        "direct",
        "dev_block",
        *(f"disk_{sub.replace('-', '_')}" for sub in DISK_ALIAS_SUBDIRS),
    }
)
STACKED_ONLY_MOUNT_SOURCE_KINDS = frozenset({"dev_mapper", "dev_md", "dev_lvm"})
ALL_MOUNT_SOURCE_KINDS = GENERIC_MOUNT_SOURCE_KINDS | STACKED_ONLY_MOUNT_SOURCE_KINDS
NON_LVM_DEV_SUBDIRS = frozenset(
    {
        "disk",
        "block",
        "mapper",
        "md",
        "pts",
        "shm",
        "fd",
        "snd",
        "bus",
        "input",
        "dri",
        "char",
        "cpu",
        "net",
        "vfio",
    }
)


def _physical_disk_class(dev):
    if dev.startswith("nvme"):
        return "nvme"
    if dev.startswith("mmcblk"):
        return "mmcblk"
    if dev.startswith("sd"):
        return "sd"
    if dev.startswith("hd"):
        return "hd"
    return None


def _check_physical_whole_disk_name(dev, context):
    _check_block_dev_name(dev, context)
    if VIRTUAL_OR_STACKED_DEV_RE.match(dev):
        raise ValidationError(
            f"{context}: virtual/stacked block device is not a single physical backing disk"
        )
    if PARTITION_SHAPED_DEV_RE.match(dev):
        raise ValidationError(
            f"{context}: partition name is not a physical whole disk"
        )
    if not PHYSICAL_WHOLE_DISK_RE.match(dev):
        raise ValidationError(
            f"{context}: unrecognized block device name "
            "(expected a physical whole disk such as nvme0n1, mmcblk0, or sda)"
        )
    return dev


def _read_symlink_or_dir_basename(path, label, context):
    """Return resolved basename if `path` exists; raise if dangling/unreadable; None if absent."""
    try:
        is_sym = path.is_symlink()
        exists = path.exists()
    except OSError as exc:
        raise ValidationError(
            f"{context}: cannot inspect {label} ({_sanitize_os_error(exc)})"
        ) from exc
    if not exists:
        if is_sym:
            raise ValidationError(
                f"{context}: {label} is dangling symlink; cannot prove physical storage backing"
            )
        return None
    try:
        return Path(os.path.realpath(path)).name
    except OSError as exc:
        raise ValidationError(
            f"{context}: cannot resolve {label} ({_sanitize_os_error(exc)})"
        ) from exc


def _collect_controller_ancestry(real_device_dir, block_dev, context):
    """Walk sysfs device ancestry upward from `real_device_dir`, stopping at sysfs devices root."""
    ancestors = []
    seen = set()
    cur = real_device_dir
    for _ in range(32):
        cur_str = str(cur)
        if cur_str in seen:
            break
        seen.add(cur_str)
        if cur.name in ("", "devices", "sys") or cur == cur.parent:
            break
        sub = _read_symlink_or_dir_basename(
            cur / "subsystem", f"/sys/block/{block_dev} controller subsystem", context
        )
        drv = _read_symlink_or_dir_basename(
            cur / "driver", f"/sys/block/{block_dev} controller driver", context
        )
        proc_name = None
        if re.fullmatch(r"host[0-9]+", cur.name):
            pn_path = cur / "scsi_host" / cur.name / "proc_name"
            pn_txt = _read_text_safe(
                pn_path, "SCSI host proc_name", context, missing_ok=True
            )
            if pn_txt is not None:
                proc_name = pn_txt.strip()
        ancestors.append((cur, cur.name, sub, drv, proc_name))

        # Follow explicit controller `device` symlink first if it points outside the current subtree
        # (e.g. NVMe controller `device` -> PCIe function), otherwise step to parent directory.
        dev_link = cur / "device"
        try:
            follow_link = dev_link.is_symlink() and dev_link.exists()
        except OSError as exc:
            raise ValidationError(
                f"{context}: cannot inspect controller device link ({_sanitize_os_error(exc)})"
            ) from exc
        if follow_link:
            try:
                linked = Path(os.path.realpath(dev_link))
            except OSError as exc:
                raise ValidationError(
                    f"{context}: cannot resolve controller device link ({_sanitize_os_error(exc)})"
                ) from exc
            if str(linked) not in seen and linked != cur and linked.name not in ("", "devices", "sys"):
                cur = linked
                continue
        cur = cur.parent
    return ancestors


def _list_dir_names_safe(path, label, context, *, missing_ok=False):
    """List directory entry names safely without leaking private host paths or tracebacks."""
    try:
        entries = list(path.iterdir())
    except (FileNotFoundError, NotADirectoryError) as exc:
        if missing_ok:
            return []
        raise ValidationError(
            f"{context}: {label} is missing or not a directory"
        ) from exc
    except OSError as exc:
        raise ValidationError(
            f"{context}: cannot list {label} ({_sanitize_os_error(exc)})"
        ) from exc
    return sorted(p.name for p in entries)


def _read_text_safe(path, label, context, *, missing_ok=False):
    """Read a small sysfs text file safely without leaking private host paths or tracebacks."""
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise ValidationError(f"{context}: {label} is not valid UTF-8") from None
    except FileNotFoundError as exc:
        if missing_ok:
            return None
        raise ValidationError(f"{context}: {label} is missing") from exc
    except OSError as exc:
        raise ValidationError(
            f"{context}: cannot read {label} ({_sanitize_os_error(exc)})"
        ) from exc


def _is_positive_ata_driver(drv):
    if not drv or drv in VIRTUAL_STORAGE_DRIVERS or drv in PCI_BRIDGE_OR_STUB_DRIVERS:
        return False
    return drv in ATA_CONTROLLER_DRIVERS or drv.startswith(("ahci_", "sata_", "pata_"))


def _is_positive_usb_host_driver(drv):
    if not drv or drv in VIRTUAL_STORAGE_DRIVERS or drv in PCI_BRIDGE_OR_STUB_DRIVERS:
        return False
    return drv in USB_HOST_CONTROLLER_DRIVERS or drv.startswith(("xhci", "ehci", "ohci", "uhci"))


def _is_positive_mmc_host_driver(drv):
    if not drv or drv in VIRTUAL_STORAGE_DRIVERS or drv in PCI_BRIDGE_OR_STUB_DRIVERS:
        return False
    return drv.startswith(MMC_HOST_DRIVER_PREFIXES)


def _find_nearest_host_endpoint(
    ancestors,
    allowed_subsystems,
    context,
    label,
    *,
    required_pci_class_prefixes=None,
):
    """Return the nearest hardware controller endpoint ancestor, never skipping past an unbound
    endpoint to an upstream bridge (such as `pcieport`), and rejecting cloud/virtual PCI vendors
    or bridge/RAID PCI classes."""
    endpoint = next((a for a in ancestors if a[2] in allowed_subsystems), None)
    if endpoint is None:
        raise ValidationError(
            f"{context}: {label} lacks verified local hardware controller endpoint ancestry"
        )
    anc_path, _anc_name, anc_sub, anc_drv, _anc_proc = endpoint
    if anc_drv is None:
        raise ValidationError(
            f"{context}: {label} hardware controller endpoint is unbound (no driver); "
            "upstream bridges cannot certify single physical disk backing"
        )
    if anc_drv in PCI_BRIDGE_OR_STUB_DRIVERS:
        raise ValidationError(
            f"{context}: {label} controller endpoint bound to bridge or stub driver "
            "cannot certify a physical storage controller"
        )
    if anc_sub == "pci":
        pci_class_raw = _read_text_safe(
            anc_path / "class", "PCI controller class", context
        ).strip().lower()
        if not PCI_CLASS_RE.match(pci_class_raw):
            raise ValidationError(
                f"{context}: {label} has invalid PCI controller class; "
                "cannot certify a physical storage controller endpoint"
            )
        if pci_class_raw.startswith("0x06"):
            raise ValidationError(
                f"{context}: {label} PCI bridge device class cannot certify a storage controller endpoint"
            )
        if pci_class_raw.startswith("0x0104"):
            raise ValidationError(
                f"{context}: {label} PCI hardware RAID controller class cannot certify single physical disk backing"
            )
        if required_pci_class_prefixes is not None and not pci_class_raw.startswith(
            required_pci_class_prefixes
        ):
            raise ValidationError(
                f"{context}: {label} PCI controller class does not match expected physical storage controller"
            )
        pci_vendor_raw = _read_text_safe(
            anc_path / "vendor", "PCI controller vendor", context
        ).strip().lower()
        if not PCI_VENDOR_RE.match(pci_vendor_raw):
            raise ValidationError(
                f"{context}: {label} has invalid PCI controller vendor; "
                "cannot prove non-virtual physical storage backing"
            )
        if pci_vendor_raw in VIRTUAL_OR_CLOUD_PCI_VENDORS:
            raise ValidationError(
                f"{context}: {label} cloud, virtual, or emulated PCI storage vendor "
                "cannot prove single physical local disk backing"
            )
        pci_subsys_vendor = _read_text_safe(
            anc_path / "subsystem_vendor",
            "PCI controller subsystem_vendor",
            context,
            missing_ok=True,
        )
        if pci_subsys_vendor is not None:
            sub_v = pci_subsys_vendor.strip().lower()
            if not PCI_VENDOR_RE.match(sub_v) or sub_v in VIRTUAL_OR_CLOUD_PCI_VENDORS:
                raise ValidationError(
                    f"{context}: {label} cloud, virtual, or emulated PCI subsystem vendor "
                    "cannot prove single physical local disk backing"
                )
    return endpoint


def _check_physical_disk_identity(real_device_dir, block_dev, disk_cls, context):
    """Inspect kernel device identity attributes internally (never echoing raw values) to reject
    cloud/virtual/network/emulated/RAID/gadget disks such as AWS Elastic Block Store or QEMU."""
    if disk_cls in ("nvme", "sd", "hd"):
        model_raw = _read_text_safe(
            real_device_dir / "model",
            f"/sys/block/{block_dev}/device/model",
            context,
        ).strip()
        if not model_raw:
            raise ValidationError(
                f"{context}: empty storage device model; "
                "cannot prove single physical local disk backing"
            )
        if VIRTUAL_OR_INDETERMINATE_DISK_IDENTITY_RE.search(model_raw):
            raise ValidationError(
                f"{context}: cloud, virtual, emulated, or indeterminate storage device identity "
                "cannot prove single physical local disk backing"
            )
    if disk_cls == "nvme":
        subsysnqn = _read_text_safe(
            real_device_dir / "subsysnqn",
            f"/sys/block/{block_dev}/device/subsysnqn",
            context,
            missing_ok=True,
        )
        if subsysnqn is not None and VIRTUAL_OR_INDETERMINATE_DISK_IDENTITY_RE.search(subsysnqn):
            raise ValidationError(
                f"{context}: cloud, virtual, or non-local NVMe subsystem identity "
                "cannot prove single physical local disk backing"
            )
    elif disk_cls == "sd":
        scsi_vendor = _read_text_safe(
            real_device_dir / "vendor",
            f"/sys/block/{block_dev}/device/vendor",
            context,
            missing_ok=True,
        )
        if scsi_vendor is not None:
            v_low = scsi_vendor.strip().lower()
            if v_low in VIRTUAL_SCSI_VENDORS or VIRTUAL_OR_INDETERMINATE_DISK_IDENTITY_RE.search(
                v_low
            ):
                raise ValidationError(
                    f"{context}: cloud, virtual, emulated, or gadget SCSI vendor "
                    "cannot prove single physical local disk backing"
                )
    elif disk_cls == "mmcblk":
        card_name = _read_text_safe(
            real_device_dir / "name",
            f"/sys/block/{block_dev}/device/name",
            context,
            missing_ok=True,
        )
        if card_name is not None and VIRTUAL_OR_INDETERMINATE_DISK_IDENTITY_RE.search(card_name):
            raise ValidationError(
                f"{context}: virtual or simulated MMC device identity "
                "cannot prove single physical local disk backing"
            )


def _verify_physical_block_sysfs_backing(dev_sys, block_dev, context):
    """Require positive kernel sysfs bus + single-physical endpoint controller evidence.

    Rejects virtual, memory-backed, loopback, paravirtual, network, hardware RAID, SAN, generic
    indeterminate SCSI HBA, and unbound/bridge-only controller topologies, and returns sanitized
    `(block_bus, block_controller)` tokens containing zero host identifiers.
    """
    disk_cls = _physical_disk_class(block_dev)
    allowed_buses = PHYSICAL_DISK_ALLOWED_BUSES.get(disk_cls, frozenset())
    try:
        real_dev_sys = Path(os.path.realpath(dev_sys))
    except OSError as exc:
        raise ValidationError(
            f"{context}: cannot resolve /sys/block/{block_dev} ({_sanitize_os_error(exc)})"
        ) from exc
    if "virtual" in real_dev_sys.parts or "nvme-fabrics" in real_dev_sys.parts:
        raise ValidationError(
            f"{context}: /sys/block/{block_dev} resolves to a virtual block device, "
            "not a physical backing disk"
        )

    device_dir = dev_sys / "device"
    try:
        has_device_dir = device_dir.is_dir()
    except OSError as exc:
        raise ValidationError(
            f"{context}: cannot inspect /sys/block/{block_dev}/device ({_sanitize_os_error(exc)})"
        ) from exc
    if not has_device_dir:
        raise ValidationError(
            f"{context}: /sys/block/{block_dev}/device missing; "
            "cannot prove physical hardware backing"
        )

    bus = _read_symlink_or_dir_basename(
        device_dir / "subsystem", f"/sys/block/{block_dev}/device/subsystem", context
    )
    if bus is None:
        raise ValidationError(
            f"{context}: /sys/block/{block_dev}/device/subsystem is missing; "
            "cannot prove physical storage bus backing"
        )
    if bus not in allowed_buses:
        raise ValidationError(
            f"{context}: /sys/block/{block_dev}/device/subsystem is not a supported physical "
            f"storage bus for {disk_cls} (expected one of {sorted(allowed_buses)!r})"
        )

    try:
        real_device_dir = Path(os.path.realpath(device_dir))
    except OSError as exc:
        raise ValidationError(
            f"{context}: cannot resolve /sys/block/{block_dev}/device ({_sanitize_os_error(exc)})"
        ) from exc
    if "virtual" in real_device_dir.parts or "nvme-fabrics" in real_device_dir.parts:
        raise ValidationError(
            f"{context}: /sys/block/{block_dev}/device resolves to a virtual controller, "
            "not a physical backing disk"
        )

    ancestors = _collect_controller_ancestry(real_device_dir, block_dev, context)
    for _anc_path, anc_name, anc_sub, anc_drv, anc_proc in ancestors:
        low_name = anc_name.lower()
        if low_name in ("virtual", "nvme-fabrics") or low_name.startswith(VIRTUAL_ANCESTOR_PREFIXES):
            raise ValidationError(
                f"{context}: virtual or non-local controller ancestry cannot prove physical disk backing"
            )
        if anc_sub in VIRTUAL_CONTROLLER_SUBSYSTEMS:
            raise ValidationError(
                f"{context}: virtual or non-local storage transport subsystem cannot prove physical disk backing"
            )
        if anc_drv is not None and (
            anc_drv in VIRTUAL_STORAGE_DRIVERS or anc_drv.startswith(("virtio", "iscsi", "xen"))
        ):
            raise ValidationError(
                f"{context}: virtual or simulated storage controller driver cannot prove physical disk backing"
            )
        if anc_proc is not None and (
            anc_proc in VIRTUAL_STORAGE_DRIVERS
            or anc_proc.startswith(("iscsi", "virtio", "tcm_loop", "scsi_debug", "hv_storvsc", "vmw_pvscsi", "xen"))
        ):
            raise ValidationError(
                f"{context}: virtual or simulated SCSI host transport cannot prove physical disk backing"
            )

    if disk_cls == "nvme":
        transport_txt = _read_text_safe(
            real_device_dir / "transport",
            f"/sys/block/{block_dev}/device/transport",
            context,
            missing_ok=(bus == "pci"),
        )
        if transport_txt is not None and transport_txt.strip().lower() != "pcie":
            raise ValidationError(
                f"{context}: NVMe controller transport is not local PCIe; "
                "cannot prove single physical NVMe backing disk"
            )
        pci_ctrl = _find_nearest_host_endpoint(
            ancestors,
            frozenset({"pci"}),
            context,
            "NVMe disk",
            required_pci_class_prefixes=("0x0108",),
        )
        if pci_ctrl[3] not in NVME_ENDPOINT_DRIVERS:
            raise ValidationError(
                f"{context}: NVMe PCI endpoint controller lacks positive local nvme driver evidence"
            )
        _check_physical_disk_identity(real_device_dir, block_dev, disk_cls, context)
        controller_evidence = "nvme:pcie:pci"
    elif disk_cls == "mmcblk":
        card_type = _read_text_safe(
            real_device_dir / "type",
            f"/sys/block/{block_dev}/device/type",
            context,
            missing_ok=True,
        )
        if card_type is not None and card_type.strip().upper() not in ("MMC", "SD"):
            raise ValidationError(
                f"{context}: MMC device type is not a physical MMC/SD block card"
            )
        mmc_ctrl = _find_nearest_host_endpoint(
            ancestors,
            MMC_HOST_SUBSYSTEMS,
            context,
            "MMC/eMMC disk",
            required_pci_class_prefixes=("0x0805",),
        )
        if not _is_positive_mmc_host_driver(mmc_ctrl[3]):
            raise ValidationError(
                f"{context}: MMC/eMMC host controller lacks positive physical MMC host driver evidence"
            )
        _check_physical_disk_identity(real_device_dir, block_dev, disk_cls, context)
        controller_evidence = f"mmc:{mmc_ctrl[2]}"
    elif disk_cls == "sd":
        sd_drv = _read_symlink_or_dir_basename(
            real_device_dir / "driver", f"/sys/block/{block_dev}/device/driver", context
        )
        if sd_drv is not None and sd_drv != "sd":
            raise ValidationError(
                f"{context}: SCSI device is not bound to direct-access sd disk driver"
            )
        scsi_type = _read_text_safe(
            real_device_dir / "type",
            f"/sys/block/{block_dev}/device/type",
            context,
            missing_ok=True,
        )
        if scsi_type is not None and scsi_type.strip() != "0":
            raise ValidationError(
                f"{context}: SCSI device type is not a direct-access disk (TYPE_DISK)"
            )
        try:
            has_raid_level = (real_device_dir / "raid_level").exists()
        except OSError as exc:
            raise ValidationError(
                f"{context}: cannot inspect SCSI device RAID attributes ({_sanitize_os_error(exc)})"
            ) from exc
        if has_raid_level:
            raise ValidationError(
                f"{context}: SCSI hardware RAID logical volume cannot prove single physical disk backing"
            )
        for _anc_path, _anc_name, anc_sub, anc_drv, anc_proc in ancestors:
            if (
                anc_sub == "usb"
                or (anc_drv is not None and (anc_drv in USB_STORAGE_DRIVERS or _is_positive_usb_host_driver(anc_drv)))
                or (anc_proc is not None and anc_proc in USB_STORAGE_DRIVERS)
            ):
                raise ValidationError(
                    f"{context}: USB mass-storage or USB gadget device cannot prove single physical "
                    "local disk backing (may be file-backed or bridged)"
                )
            if (anc_drv is not None and anc_drv in HARDWARE_RAID_OR_SAN_DRIVERS) or (
                anc_proc is not None and anc_proc in HARDWARE_RAID_OR_SAN_DRIVERS
            ):
                raise ValidationError(
                    f"{context}: hardware RAID, SAN, or indeterminate SCSI HBA topology cannot prove "
                    "single physical disk backing"
                )

        hw_ctrl = _find_nearest_host_endpoint(
            ancestors,
            HARDWARE_HOST_SUBSYSTEMS,
            context,
            "SCSI disk",
            required_pci_class_prefixes=("0x0106", "0x0101"),
        )
        ctrl_sub = hw_ctrl[2]
        ctrl_drv = hw_ctrl[3]

        has_ata_port = any(
            re.fullmatch(r"ata[0-9]+", a[1]) is not None
            or (a[4] is not None and _is_positive_ata_driver(a[4]))
            for a in ancestors
        )
        if has_ata_port and _is_positive_ata_driver(ctrl_drv):
            _check_physical_disk_identity(real_device_dir, block_dev, disk_cls, context)
            controller_evidence = f"scsi:ata:{ctrl_sub}"
        else:
            raise ValidationError(
                f"{context}: indeterminate SCSI controller topology cannot prove single physical "
                "disk backing (require positive direct local ATA/libata endpoint)"
            )
    elif disk_cls == "hd":
        hw_ctrl = _find_nearest_host_endpoint(
            ancestors,
            HARDWARE_HOST_SUBSYSTEMS,
            context,
            "IDE/ATA disk",
            required_pci_class_prefixes=("0x0101", "0x0106"),
        )
        if not (_is_positive_ata_driver(hw_ctrl[3]) or hw_ctrl[3] in IDE_CONTROLLER_DRIVERS):
            raise ValidationError(
                f"{context}: IDE/ATA endpoint controller lacks positive physical ATA/IDE driver evidence"
            )
        _check_physical_disk_identity(real_device_dir, block_dev, disk_cls, context)
        controller_evidence = f"{bus}:{hw_ctrl[2]}"
    else:
        raise ValidationError(f"{context}: unsupported physical disk class")

    _check_physical_block_controller(block_dev, bus, controller_evidence, context)
    return bus, controller_evidence


def _check_physical_block_bus(block_dev, block_bus, context):
    disk_cls = _physical_disk_class(block_dev)
    allowed_buses = PHYSICAL_DISK_ALLOWED_BUSES.get(disk_cls, frozenset())
    if not isinstance(block_bus, str) or not block_bus.strip():
        raise ValidationError(f"{context}: missing storage_block_bus")
    bus = block_bus.strip()
    if bus not in allowed_buses:
        raise ValidationError(
            f"{context}: invalid storage_block_bus for {disk_cls} physical backing disk "
            f"(expected one of {sorted(allowed_buses)!r})"
        )
    return bus


def _check_physical_block_controller(block_dev, block_bus, block_controller, context):
    disk_cls = _physical_disk_class(block_dev)
    allowed_ctrls = PHYSICAL_DISK_ALLOWED_CONTROLLERS.get(disk_cls, frozenset())
    if not isinstance(block_controller, str) or not block_controller.strip():
        raise ValidationError(f"{context}: missing storage_block_controller")
    ctrl = block_controller.strip()
    if ctrl not in allowed_ctrls:
        raise ValidationError(
            f"{context}: invalid storage_block_controller for {disk_cls} physical backing disk "
            f"(expected one of {sorted(allowed_ctrls)!r})"
        )
    if disk_cls == "hd" and not ctrl.startswith(f"{block_bus}:"):
        raise ValidationError(
            f"{context}: storage_block_controller disagrees with storage_block_bus"
        )
    return ctrl


def _unescape_mountinfo_bytes(raw_bytes):
    out = bytearray()
    i = 0
    n = len(raw_bytes)
    while i < n:
        if (
            raw_bytes[i] == 0x5C
            and i + 3 < n
            and all(0x30 <= b <= 0x37 for b in raw_bytes[i + 1 : i + 4])
        ):
            val = (
                ((raw_bytes[i + 1] - 0x30) << 6)
                | ((raw_bytes[i + 2] - 0x30) << 3)
                | (raw_bytes[i + 3] - 0x30)
            )
            out.append(val)
            i += 4
        else:
            out.append(raw_bytes[i])
            i += 1
    return bytes(out)


def _parse_maj_min_str(text, label, context):
    if not isinstance(text, str) or ":" not in text:
        raise ValidationError(f"{context}: invalid {label} major:minor")
    maj_s, min_s = text.strip().split(":", 1)
    if not (maj_s.isascii() and maj_s.isdigit() and min_s.isascii() and min_s.isdigit()):
        raise ValidationError(f"{context}: invalid {label} major:minor")
    return int(maj_s), int(min_s)


def _read_fd_mount_id(fd, context):
    """Read kernel `mnt_id` for an opened directory fd from `/proc/self/fdinfo/<fd>`."""
    fdinfo_txt = _read_text_safe(
        Path(f"/proc/self/fdinfo/{fd}"),
        "opened target directory fdinfo",
        context,
    )
    for line in fdinfo_txt.splitlines():
        if line.startswith("mnt_id:"):
            raw = line.split(":", 1)[1].strip()
            if not (raw.isascii() and raw.isdigit()):
                raise ValidationError(f"{context}: invalid mnt_id in opened target directory fdinfo")
            return int(raw)
    raise ValidationError(f"{context}: missing mnt_id in opened target directory fdinfo")


def _find_visible_mount(canonical_target, mountinfo_path, context, *, target_mount_id):
    """Bind the opened directory fd's kernel `mount_id` directly to `/proc/self/mountinfo`.

    Tolerates unrelated non-UTF-8 mount paths and valid visible mounts whose parent lies outside a
    chroot (including mountinfo tables with no `/` record and no-root chroots where `/work`
    covers an older hidden `/work/sub`), while rejecting absent, out-of-prefix, child-shadowed, or
    overmount-hidden mount IDs.
    """
    if not _is_int(target_mount_id) or target_mount_id < 0:
        raise ValidationError(f"{context}: invalid target mount_id")
    try:
        raw = Path(mountinfo_path).read_bytes()
    except OSError as exc:
        raise ValidationError(
            f"{context}: cannot read mountinfo ({_sanitize_os_error(exc)})"
        ) from exc

    entries = []
    by_id = {}
    for lineno, raw_line in enumerate(raw.split(b"\n"), 1):
        line = raw_line.rstrip(b"\r")
        if not line.strip():
            continue
        fields = line.split(b" ")
        try:
            sep = fields.index(b"-")
        except ValueError as exc:
            raise ValidationError(f"{context}: malformed mountinfo line {lineno}") from exc
        if sep < 6 or len(fields) < sep + 4:
            raise ValidationError(f"{context}: malformed mountinfo line {lineno}")
        if not (
            fields[0].isascii()
            and fields[0].isdigit()
            and fields[1].isascii()
            and fields[1].isdigit()
        ):
            raise ValidationError(f"{context}: malformed mountinfo line {lineno}")
        mount_id = int(fields[0])
        parent_id = int(fields[1])
        try:
            dev_str = fields[2].decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValidationError(f"{context}: malformed mountinfo line {lineno}") from exc
        maj, minor = _parse_maj_min_str(dev_str, "mountinfo dev", context)
        mp = Path(os.fsdecode(_unescape_mountinfo_bytes(fields[4])))
        vfs_opts = fields[5].decode("utf-8", errors="surrogateescape")
        fstype = fields[sep + 1].decode("utf-8", errors="surrogateescape")
        mount_source = os.fsdecode(_unescape_mountinfo_bytes(fields[sep + 2]))
        super_opts = fields[sep + 3].decode("utf-8", errors="surrogateescape")
        if mount_id in by_id:
            raise ValidationError(f"{context}: duplicate mount_id in mountinfo")
        by_id[mount_id] = len(entries)
        entries.append(
            {
                "mount_id": mount_id,
                "parent_id": parent_id,
                "major": maj,
                "minor": minor,
                "mount_point": mp,
                "vfs_opts": vfs_opts,
                "fstype": fstype,
                "mount_source": mount_source,
                "super_opts": super_opts,
            }
        )

    def _is_prefix(parent_mp, child_path):
        p_parts = parent_mp.parts
        c_parts = child_path.parts
        return len(c_parts) >= len(p_parts) and c_parts[: len(p_parts)] == p_parts

    target_p = Path(canonical_target)
    if target_mount_id not in by_id:
        raise ValidationError(
            f"{context}: opened directory mount_id is not present in mountinfo"
        )
    target_idx = by_id[target_mount_id]
    target_entry = entries[target_idx]
    if not _is_prefix(target_entry["mount_point"], target_p):
        raise ValidationError(
            f"{context}: opened directory path does not lie under its mountinfo mount point"
        )

    children = {}
    seen_mp = set()
    overmount_indices = []
    for idx, entry in enumerate(entries):
        mp_key = entry["mount_point"]
        if mp_key in seen_mp:
            overmount_indices.append(idx)
        else:
            seen_mp.add(mp_key)
        pid = entry["parent_id"]
        if pid != entry["mount_id"] and pid in by_id:
            children.setdefault(pid, []).append(idx)

    ancestors_set = set()
    walk = target_idx
    while True:
        if walk in ancestors_set:
            raise ValidationError(f"{context}: cycle in mountinfo parent chain")
        ancestors_set.add(walk)
        pid = entries[walk]["parent_id"]
        if pid == entries[walk]["mount_id"] or pid not in by_id:
            break
        walk = by_id[pid]

    # 1) Reject if `target_idx` is directly overmounted or has a deeper in-table child mount along
    #    `target_p` (indicating `target_mount_id` disagrees with the visible mount at `target_p`).
    t_mp = target_entry["mount_point"]
    direct_kids = children.get(target_entry["mount_id"], ())
    if any(entries[k]["mount_point"] == t_mp for k in direct_kids):
        raise ValidationError(
            f"{context}: opened directory mount_id is shadowed by an overmount"
        )
    for k in direct_kids:
        kmp = entries[k]["mount_point"]
        if _is_prefix(t_mp, kmp) and _is_prefix(kmp, target_p):
            raise ValidationError(
                f"{context}: opened directory mount_id disagrees with visible child mount along target path"
            )

    # 2) Reject if any ancestor of `target_idx` (including `target_idx`) is shadowed by an
    #    overmount that is not itself an ancestor of `target_idx`.
    for anc_idx in ancestors_set:
        anc = entries[anc_idx]
        anc_mp = anc["mount_point"]
        for k in children.get(anc["mount_id"], ()):
            if entries[k]["mount_point"] == anc_mp and k not in ancestors_set:
                raise ValidationError(
                    f"{context}: opened directory mount_id is hidden beneath an overmount"
                )
        for other_idx in range(anc_idx + 1, len(entries)):
            if entries[other_idx]["mount_point"] == anc_mp and other_idx not in ancestors_set:
                raise ValidationError(
                    f"{context}: opened directory mount_id is hidden beneath an overmount"
                )

    # 3) Reject if a later overmount (e.g. an external-parent overmount in a chroot) shadows a
    #    prefix of `target_idx`'s mount point without being an ancestor of `target_idx`.
    for ov_idx in overmount_indices:
        if (
            ov_idx > target_idx
            and ov_idx not in ancestors_set
            and _is_prefix(entries[ov_idx]["mount_point"], t_mp)
        ):
            raise ValidationError(
                f"{context}: opened directory mount_id is hidden beneath an overmount"
            )

    return target_entry


def _query_btrfs_fs_info_fd(fd, context):
    """Query live kernel Btrfs fsid and device count directly on an open directory fd."""
    buf = bytearray(BTRFS_FS_INFO_SIZE)
    try:
        fcntl.ioctl(fd, BTRFS_IOC_FS_INFO, buf, True)
    except OSError as exc:
        raise ValidationError(
            f"{context}: BTRFS_IOC_FS_INFO ioctl failed ({_sanitize_os_error(exc)}); "
            "target path is not a live Btrfs filesystem"
        ) from exc
    (num_devices,) = struct.unpack_from("<Q", buf, 8)
    raw_fsid = bytes(buf[16:32])
    if num_devices < 1 or raw_fsid == b"\x00" * 16:
        raise ValidationError(f"{context}: invalid BTRFS_IOC_FS_INFO kernel response")
    return str(uuid.UUID(bytes=raw_fsid)), int(num_devices)


def _is_valid_logical_block_size(n):
    return _is_int(n) and n >= SECTOR_BYTES and (n & (n - 1)) == 0


def _is_partition_of(candidate, parent_dev):
    if not candidate or not parent_dev or candidate == parent_dev:
        return False
    if parent_dev[-1].isdigit():
        return bool(re.fullmatch(rf"{re.escape(parent_dev)}p[0-9]+", candidate))
    return bool(re.fullmatch(rf"{re.escape(parent_dev)}[0-9]+", candidate))


def _sanitize_os_error(exc):
    """Return an OS error reason without leaking host paths, volume UUIDs, or symlinks."""
    if getattr(exc, "strerror", None):
        return str(exc.strerror)
    return type(exc).__name__


def _check_block_fstype(fstype, context):
    if not isinstance(fstype, str) or not fstype.strip():
        raise ValidationError(f"{context}: missing or empty filesystem type")
    ft = fstype.strip().lower()
    if ft in VIRTUAL_NON_BLOCK_FSTYPES:
        raise ValidationError(
            f"{context}: non-block / virtual filesystem ({ft}) cannot back physical block-device writes"
        )
    if ft.startswith("fuse"):
        raise ValidationError(
            f"{context}: non-block / virtual filesystem (fuse) cannot back physical block-device writes"
        )
    if ft not in SUPPORTED_BLOCK_FSTYPES:
        raise ValidationError(
            f"{context}: unsupported or unprovable filesystem physical-write topology; "
            "cannot prove all physical writes land on a single backing disk"
        )
    return ft


def _check_mount_options(mount_options, ft, context):
    if not isinstance(mount_options, str) or not any(opt.strip() for opt in mount_options.split(",")):
        raise ValidationError(f"{context}: cannot determine storage mount options")
    for raw_opt in mount_options.split(","):
        opt = raw_opt.strip()
        low = opt.lower()
        if ft in EXT_BLOCK_FSTYPES and low.startswith("sb="):
            raise ValidationError(f"{context}: cannot verify an alternate superblock")
        for prefix in EXTERNAL_BLOCK_MOUNT_OPTS:
            if low.startswith(prefix):
                # Emit only the option key prefix (never the option value, which may contain a
                # volume UUID or /dev/disk/by-uuid/... path).
                raise ValidationError(
                    f"{context}: external block device mount option '{prefix}...' makes "
                    "single physical backing disk topology unprovable"
                )


def _check_fs_uuid_name(fs_uuid, context):
    if not isinstance(fs_uuid, str) or not fs_uuid or "/" in fs_uuid or fs_uuid in (".", ".."):
        raise ValidationError(f"{context}: invalid btrfs filesystem UUID")
    if any(ch.isspace() for ch in fs_uuid):
        raise ValidationError(f"{context}: invalid btrfs filesystem UUID")
    return fs_uuid


def _verify_ext_superblock(dev_path, resolved_dev, ft, context, *, expected_rdev=None):
    """Verify an ext2/ext3/ext4 superblock proves no external journal device is configured."""
    del resolved_dev
    try:
        with open(dev_path, "rb") as fh:
            if expected_rdev is not None:
                st = os.fstat(fh.fileno())
                if not stat.S_ISBLK(st.st_mode) or (
                    os.major(st.st_rdev),
                    os.minor(st.st_rdev),
                ) != expected_rdev:
                    raise ValidationError(
                        f"{context}: block device node disagrees with live mounted kernel device"
                    )
            raw = fh.read(EXT_SUPERBLOCK_OFFSET + EXT_SUPERBLOCK_SIZE)
    except ValidationError:
        raise
    except OSError as exc:
        raise ValidationError(
            f"{context}: cannot read {ft} superblock on resolved block device "
            f"({_sanitize_os_error(exc)}); physical-write topology unprovable"
        ) from exc

    if len(raw) < EXT_SUPERBLOCK_OFFSET + EXT_SUPERBLOCK_SIZE:
        raise ValidationError(
            f"{context}: truncated {ft} superblock on resolved block device; "
            "physical-write topology unprovable"
        )
    sb = raw[EXT_SUPERBLOCK_OFFSET : EXT_SUPERBLOCK_OFFSET + EXT_SUPERBLOCK_SIZE]
    (s_magic,) = struct.unpack_from("<H", sb, 0x38)
    if s_magic != EXT_SUPER_MAGIC:
        raise ValidationError(
            f"{context}: invalid {ft} superblock magic on resolved block device; "
            "physical-write topology unprovable"
        )
    (s_feature_compat,) = struct.unpack_from("<I", sb, 0x5C)
    (s_feature_incompat,) = struct.unpack_from("<I", sb, 0x60)
    s_journal_uuid = sb[0xD0:0xE0]
    (s_journal_inum,) = struct.unpack_from("<I", sb, 0xE0)
    (s_journal_dev,) = struct.unpack_from("<I", sb, 0xE4)

    if s_feature_incompat & EXT_FEATURE_INCOMPAT_JOURNAL_DEV:
        raise ValidationError(
            f"{context}: resolved block device has EXT4_FEATURE_INCOMPAT_JOURNAL_DEV set; "
            "external journal device cannot back campaign filesystem"
        )

    has_journal = bool(s_feature_compat & EXT_FEATURE_COMPAT_HAS_JOURNAL)
    has_ext_journal_meta = (s_journal_dev != 0) or (s_journal_uuid != b"\x00" * 16)
    if has_journal:
        if ft == "ext2":
            raise ValidationError(
                f"{context}: ext2 mount on resolved block device has HAS_JOURNAL superblock "
                "feature set; physical-write topology unprovable"
            )
        if s_journal_inum == 0 or has_ext_journal_meta:
            raise ValidationError(
                f"{context}: {ft} filesystem on resolved block device uses an external journal "
                "(superblock); cannot prove all physical writes land on single backing disk"
            )
        return f"{ft}_journal:internal"

    if s_journal_inum != 0 or has_ext_journal_meta:
        raise ValidationError(
            f"{context}: {ft} superblock on resolved block device contains unexpected journal "
            "metadata without HAS_JOURNAL; physical-write topology unprovable"
        )
    return f"{ft}_journal:none"


def _enumerate_btrfs_members(
    mount_dev,
    *,
    sys_fs_btrfs_dir,
    fs_uuid,
    context,
    expected_num_devices=None,
    sys_dev_block_dir=None,
):
    """Enumerate every member block device and mandatory `devinfo` health state of Btrfs.

    Fail closed whenever `/sys/fs/btrfs`, `<fsid>/devices`, `<fsid>/devinfo`, or any
    `<fsid>/devinfo/<devid>/missing` statement is missing, unreadable, non-zero, or mismatched in
    count, and NEVER include `<fsid>` or raw sysfs override paths in diagnostic messages.
    """
    sys_fs_btrfs = Path(sys_fs_btrfs_dir)
    try:
        is_btrfs_dir = sys_fs_btrfs.is_dir()
    except OSError as exc:
        raise ValidationError(
            f"{context}: unprovable btrfs member topology: /sys/fs/btrfs is unreadable "
            f"({_sanitize_os_error(exc)})"
        ) from exc
    if not is_btrfs_dir:
        raise ValidationError(
            f"{context}: unprovable btrfs member topology: /sys/fs/btrfs is missing or unreadable"
        )

    def _read_fsid_devices_and_health(fsid_dir):
        devices_dir = fsid_dir / "devices"
        try:
            devs = sorted(p.name for p in devices_dir.iterdir())
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError as exc:
            raise ValidationError(
                f"{context}: unreadable btrfs devices directory (/sys/fs/btrfs/<fsid>/devices): "
                f"{_sanitize_os_error(exc)}"
            ) from exc
        if not devs:
            raise ValidationError(
                f"{context}: unprovable btrfs member topology: /sys/fs/btrfs/<fsid>/devices "
                "lists no member devices"
            )
        member_majmins = {}
        for d in devs:
            _check_block_dev_name(d, f"{context}:btrfs_member")
            dev_attr = devices_dir / d / "dev"
            dev_attr_txt = _read_text_safe(
                dev_attr, "btrfs member dev attribute", context, missing_ok=True
            )
            if dev_attr_txt is not None:
                mm = _parse_maj_min_str(dev_attr_txt, "btrfs member dev", context)
                member_majmins[d] = mm
                if sys_dev_block_dir is not None:
                    sdb_entry = Path(sys_dev_block_dir) / f"{mm[0]}:{mm[1]}"
                    try:
                        sdb_exists = sdb_entry.exists()
                        sdb_name = Path(os.path.realpath(sdb_entry)).name if sdb_exists else None
                    except OSError as exc:
                        raise ValidationError(
                            f"{context}: cannot inspect /sys/dev/block for btrfs member "
                            f"({_sanitize_os_error(exc)})"
                        ) from exc
                    if sdb_exists and sdb_name != d:
                        raise ValidationError(
                            f"{context}: btrfs member sysfs dev disagrees with /sys/dev/block"
                        )

        devinfo_dir = fsid_dir / "devinfo"
        try:
            raw_devinfo = list(devinfo_dir.iterdir())
        except (FileNotFoundError, NotADirectoryError) as exc:
            raise ValidationError(
                f"{context}: unprovable btrfs health: /sys/fs/btrfs/<fsid>/devinfo is missing"
            ) from exc
        except OSError as exc:
            raise ValidationError(
                f"{context}: unreadable btrfs devinfo directory (/sys/fs/btrfs/<fsid>/devinfo): "
                f"{_sanitize_os_error(exc)}"
            ) from exc

        devinfo_entries = []
        for p in raw_devinfo:
            if not p.name.isdigit():
                continue
            try:
                if p.is_dir():
                    devinfo_entries.append(p)
            except OSError as exc:
                raise ValidationError(
                    f"{context}: cannot inspect btrfs devinfo entry ({_sanitize_os_error(exc)})"
                ) from exc
        devinfo_entries.sort(key=lambda p: int(p.name))
        if not devinfo_entries:
            raise ValidationError(
                f"{context}: unprovable btrfs health: /sys/fs/btrfs/<fsid>/devinfo lists no devices"
            )
        if len(devinfo_entries) != len(devs):
            raise ValidationError(
                f"{context}: unprovable btrfs health: btrfs devinfo lists {len(devinfo_entries)} "
                f"devices but devices/ exposes {len(devs)}; topology unprovable"
            )
        if expected_num_devices is not None and len(devs) != expected_num_devices:
            raise ValidationError(
                f"{context}: unprovable btrfs health: live kernel BTRFS_IOC_FS_INFO reports "
                f"{expected_num_devices} devices but sysfs exposes {len(devs)}; topology unprovable"
            )

        for d_entry in devinfo_entries:
            missing_file = d_entry / "missing"
            missing_raw = _read_text_safe(
                missing_file,
                f"unreadable btrfs devinfo missing flag (/sys/fs/btrfs/<fsid>/devinfo/{d_entry.name}/missing)",
                context,
                missing_ok=True,
            )
            if missing_raw is None:
                raise ValidationError(
                    f"{context}: unprovable btrfs health: "
                    f"/sys/fs/btrfs/<fsid>/devinfo/{d_entry.name}/missing is absent"
                )
            if missing_raw.strip() != "0":
                raise ValidationError(
                    f"{context}: degraded btrfs filesystem has missing member device "
                    f"(devid {d_entry.name}); topology unprovable"
                )

            replace_file = d_entry / "replace_target"
            replace_raw = _read_text_safe(
                replace_file,
                f"/sys/fs/btrfs/<fsid>/devinfo/{d_entry.name}/replace_target",
                context,
                missing_ok=True,
            )
            replace_val = "0" if replace_raw is None else replace_raw.strip()
            if replace_val != "0":
                raise ValidationError(
                    f"{context}: btrfs filesystem has active replace_target "
                    f"(devid {d_entry.name}); topology unprovable"
                )

        return devs, f"btrfs_devinfo:complete_healthy_{len(devs)}", member_majmins

    if fs_uuid is not None and str(fs_uuid).strip():
        clean_uuid = _check_fs_uuid_name(str(fs_uuid).strip(), context)
        fsid_dir = sys_fs_btrfs / clean_uuid
        res = _read_fsid_devices_and_health(fsid_dir)
        if res is None:
            raise ValidationError(
                f"{context}: unprovable btrfs member topology: /sys/fs/btrfs/<fsid>/devices not found"
            )
        devs, evidence, member_majmins = res
        if mount_dev not in devs:
            raise ValidationError(
                f"{context}: btrfs filesystem members do not include resolved mount device"
            )
        return devs, evidence, member_majmins

    try:
        candidates = sorted(sys_fs_btrfs.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        raise ValidationError(
            f"{context}: unreadable btrfs sysfs directory (/sys/fs/btrfs): "
            f"{_sanitize_os_error(exc)}"
        ) from exc

    matched = []
    for entry in candidates:
        try:
            is_dir = entry.is_dir()
        except OSError as exc:
            raise ValidationError(
                f"{context}: cannot inspect btrfs sysfs entry ({_sanitize_os_error(exc)})"
            ) from exc
        if not is_dir:
            continue
        devices_dir = entry / "devices"
        try:
            names = {p.name for p in devices_dir.iterdir()}
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            raise ValidationError(
                f"{context}: unreadable btrfs devices directory (/sys/fs/btrfs/<fsid>/devices): "
                f"{_sanitize_os_error(exc)}"
            ) from exc
        if mount_dev in names:
            matched.append(entry)

    if not matched:
        raise ValidationError(
            f"{context}: unprovable btrfs member topology: resolved mount device "
            "not found under /sys/fs/btrfs/*/devices"
        )
    if len(matched) > 1:
        raise ValidationError(
            f"{context}: ambiguous btrfs member topology: resolved mount device "
            f"matched {len(matched)} filesystems under /sys/fs/btrfs; provide --fs-uuid"
        )
    res = _read_fsid_devices_and_health(matched[0])
    if res is None:
        raise ValidationError(
            f"{context}: unprovable btrfs member topology: /sys/fs/btrfs/<fsid>/devices not found"
        )
    return res


def _resolve_single_device_lineage(dev_name, block_dev, sys_block, ft, ctx):
    """Prove single kernel block device `dev_name` terminates exclusively on `block_dev`."""
    dev_sys = sys_block / block_dev
    if dev_name == block_dev:
        return "whole_disk", f"whole_disk:{block_dev}->{block_dev}"
    try:
        is_part_dir = _is_partition_of(dev_name, block_dev) and (dev_sys / dev_name).is_dir()
    except OSError as exc:
        raise ValidationError(
            f"{ctx}: cannot inspect sysfs partition directory ({_sanitize_os_error(exc)})"
        ) from exc
    if is_part_dir:
        return "partition", f"partition:{dev_name}->{block_dev}"

    chains = []

    def _walk(cur_dev, path_so_far):
        cur_slaves_dir = sys_block / cur_dev / "slaves"
        entries = _list_dir_names_safe(
            cur_slaves_dir, f"/sys/block/{cur_dev}/slaves", ctx, missing_ok=True
        )
        if entries:
            for slave in entries:
                _check_block_dev_name(slave, f"{ctx}:slave")
                if slave in path_so_far:
                    raise ValidationError(
                        f"{ctx}: cycle detected in block device slaves"
                    )
                _walk(slave, path_so_far + [slave])
            return

        parent = _find_partition_parent(cur_dev, sys_block, ctx)
        if parent is not None:
            if parent in path_so_far:
                raise ValidationError(
                    f"{ctx}: cycle detected in block device parents"
                )
            if parent == block_dev:
                chains.append("->".join(path_so_far + [block_dev]))
                return
            _walk(parent, path_so_far + [parent])
            return

        if cur_dev == block_dev:
            chains.append("->".join(path_so_far))
            return
        raise ValidationError(
            f"{ctx}: workload chain terminates on unrelated block device "
            f"(expected single backing disk {block_dev!r})"
        )

    dev_slaves = _list_dir_names_safe(
        sys_block / dev_name / "slaves", f"/sys/block/{dev_name}/slaves", ctx, missing_ok=True
    )
    has_slaves = bool(dev_slaves)
    parent0 = _find_partition_parent(dev_name, sys_block, ctx)
    if not has_slaves and parent0 is None:
        raise ValidationError(
            f"{ctx}: workload device ({ft}) is not /dev/{block_dev}, "
            f"a partition of {block_dev}, or a stacked device backed by {block_dev}"
        )
    _walk(dev_name, [dev_name])
    if not chains:
        raise ValidationError(
            f"{ctx}: stacked device has no underlying physical slaves"
        )
    return "stacked_device", "stacked_device:" + ",".join(chains)


def _strip_mount_subvol(mount_source):
    return mount_source.split("[", 1)[0].strip()


def _find_partition_parent(dev_name, sys_block, context="storage"):
    """Return the sysfs parent block device name if `dev_name` is a partition under `sys_block`."""
    parent_names = _list_dir_names_safe(sys_block, "/sys/block", context, missing_ok=True)
    if not parent_names:
        return None
    matches = []
    for parent in parent_names:
        parent_dir = sys_block / parent
        try:
            if not parent_dir.is_dir():
                continue
        except OSError as exc:
            raise ValidationError(
                f"{context}: cannot inspect /sys/block entry ({_sanitize_os_error(exc)})"
            ) from exc
        if not _is_partition_of(dev_name, parent):
            continue
        part_dir = parent_dir / dev_name
        try:
            if not part_dir.is_dir():
                continue
        except OSError as exc:
            raise ValidationError(
                f"{context}: cannot inspect sysfs partition directory ({_sanitize_os_error(exc)})"
            ) from exc
        part_file = part_dir / "partition"
        part_txt = _read_text_safe(
            part_file, "sysfs partition index", context, missing_ok=True
        )
        if part_txt is not None:
            try:
                part_num = int(part_txt.strip())
            except ValueError:
                continue
            if part_num < 1:
                continue
        matches.append(parent)
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise ValidationError("ambiguous sysfs partition parents for block device")
    return None


def _classify_mount_source(stripped_src, context):
    """Classify a `/dev/...` mount source into a sanitized provenance kind without echoing identifiers."""
    if not stripped_src.startswith("/dev/"):
        raise ValidationError(f"{context}: mount source is not a /dev/ block device")
    src_tail = stripped_src[len("/dev/"):]
    parts = src_tail.split("/")
    if any(not p or p in (".", "..") or any(ch.isspace() for ch in p) for p in parts):
        raise ValidationError(f"{context}: malformed mount source path")

    if len(parts) == 1:
        return "direct"
    if parts[0] == "disk" and len(parts) == 3 and parts[1] in DISK_ALIAS_SUBDIRS:
        return f"disk_{parts[1].replace('-', '_')}"
    if parts[0] == "block" and len(parts) == 2 and re.fullmatch(r"[0-9]+:[0-9]+", parts[1]):
        return "dev_block"
    if parts[0] == "mapper" and len(parts) == 2:
        return "dev_mapper"
    if parts[0] == "md" and len(parts) == 2:
        return "dev_md"
    if len(parts) == 2 and parts[0] not in NON_LVM_DEV_SUBDIRS:
        return "dev_lvm"

    raise ValidationError(f"{context}: unrecognized /dev/ block device alias layout")


def _check_source_kind_for_device(source_kind, resolved_dev, lineage_kind, context):
    """Verify sanitized `storage_mount_source_kind` is consistent with `(lineage_kind, resolved_dev)`."""
    if source_kind not in ALL_MOUNT_SOURCE_KINDS:
        raise ValidationError(f"{context}: invalid storage_mount_source_kind")
    if source_kind in GENERIC_MOUNT_SOURCE_KINDS:
        return
    if lineage_kind == "stacked_device":
        if source_kind in ("dev_mapper", "dev_lvm") and resolved_dev.startswith("dm-"):
            return
        if source_kind == "dev_md" and resolved_dev.startswith("md"):
            return
    raise ValidationError(
        f"{context}: mount source kind {source_kind!r} is not a valid alias for "
        f"{lineage_kind} device"
    )


def _check_fs_evidence(ft, fs_evidence, context, *, member_count=None):
    """Verify filesystem-specific physical-write evidence recorded in `storage_fs_evidence`."""
    if not isinstance(fs_evidence, str) or not fs_evidence.strip():
        raise ValidationError(
            f"{context}: missing storage_fs_evidence for {ft} filesystem"
        )
    ev = fs_evidence.strip()
    if ft in EXT_BLOCK_FSTYPES:
        allowed = (f"{ft}_journal:none",) if ft == "ext2" else (f"{ft}_journal:internal", f"{ft}_journal:none")
        if ev not in allowed:
            raise ValidationError(
                f"{context}: invalid storage_fs_evidence for {ft} "
                f"(expected one of {allowed!r})"
            )
        return
    if ft == "btrfs":
        expected = f"btrfs_devinfo:complete_healthy_{member_count}"
        if ev != expected:
            raise ValidationError(
                f"{context}: invalid storage_fs_evidence for btrfs "
                f"(expected {expected!r})"
            )
        return
    raise ValidationError(
        f"{context}: unsupported or unprovable filesystem physical-write topology {ft!r}"
    )


def _is_system_evidence_path(path):
    try:
        real = os.path.realpath(path)
    except OSError:
        return False
    return real in ("/sys", "/dev", "/proc") or real.startswith(("/sys/", "/dev/", "/proc/"))


def resolve_storage_lineage(
    mount_source,
    mount_fstype,
    block_dev,
    *,
    sys_block_dir="/sys/block",
    dev_root="/dev",
    sys_fs_btrfs_dir="/sys/fs/btrfs",
    fs_uuid=None,
    mount_options=None,
    target_path=None,
    mountinfo_path="/proc/self/mountinfo",
    sys_dev_block_dir="/sys/dev/block",
    target_st_dev=None,
    target_mount_id=None,
    btrfs_fs_info=None,
    allow_fixture_roots=False,
):
    """Verify that `mount_source` (`mount_fstype`) is backed solely by physical disk `block_dev`.

    Proves:
      1. `block_dev` is a single physical whole disk in sysfs with verified hardware controller
         ancestry (rejecting `nullb*`, virtual/paravirtual/network/cloud/USB-gadget SCSI & NVMe
         transports, partitions, and stacked devices with slaves).
      2. Live host verification (the default when `allow_fixture_roots=False`) requires ALL five
         system evidence roots together (`/sys/block`, `/dev`, `/sys/fs/btrfs`,
         `/proc/self/mountinfo`, `/sys/dev/block`) plus `--target-path`, forbidding test overrides
         and mixed system/fixture roots. Explicit offline fixture testing (`allow_fixture_roots=True`)
         likewise forbids mixing system and fixture roots.
      3. When `target_path` is provided, binds the open target directory's live kernel identity
         (`st_dev` major:minor, opened-fd `mnt_id` from `/proc/self/fdinfo/<fd>` bound directly in
         `/proc/self/mountinfo`, `/sys/dev/block/<maj>:<min>` for ext2/3/4, and `BTRFS_IOC_FS_INFO`
         `fsid` + `num_devices` for Btrfs subvolumes) so reused source aliases and hidden chroot
         mounts can never override the live mounted object.
      4. Filesystem-specific physical-write evidence:
         - `ext2`/`ext3`/`ext4`: reads the on-disk superblock (`0xEF53` at offset 1024) on the
           kernel-bound block device and proves either an internal journal or no journal (refusing
           `sb=`, `journal_dev=`, `journal_path=`, external journal superblocks, or unreadable
           superblocks).
         - `btrfs`: enumerates EVERY member under `/sys/fs/btrfs/<fsid>/devices`, requires
           complete `/sys/fs/btrfs/<fsid>/devinfo/<devid>/missing == 0` matching live kernel
           `num_devices`, and proves EVERY member terminates exclusively on `block_dev`.
         - All other filesystems (`f2fs`, `xfs`, `zfs`, `bcachefs`, `tmpfs`, ...) are refused.
      5. Output metadata and error diagnostics are strictly allowlisted and sanitized: canonical
         kernel device names, abstract bus/controller tokens, and alias-kind provenance are
         recorded, while volume UUIDs, disk models/serials, PCI addresses, subvol names, custom
         mapper/VG/LV names, and sysfs override paths are never echoed.
    """
    _check_physical_whole_disk_name(block_dev, "storage:block_dev")
    ctx = f"storage(block_dev=/dev/{block_dev})"
    ft = _check_block_fstype(mount_fstype, ctx)
    _check_mount_options(mount_options, ft, ctx)
    if not isinstance(mount_source, str) or not mount_source.strip():
        raise ValidationError(f"{ctx}: missing or empty mount source")
    stripped_src = _strip_mount_subvol(mount_source)
    source_kind = _classify_mount_source(stripped_src, ctx)
    rel_src = stripped_src[len("/dev/"):]

    # Validate live vs explicit offline fixture evidence roots BEFORE reading any disk topology.
    all_system_roots = (
        os.path.realpath(sys_block_dir) == os.path.realpath("/sys/block")
        and os.path.realpath(dev_root) == os.path.realpath("/dev")
        and os.path.realpath(sys_fs_btrfs_dir) == os.path.realpath("/sys/fs/btrfs")
        and os.path.realpath(mountinfo_path) == os.path.realpath("/proc/self/mountinfo")
        and os.path.realpath(sys_dev_block_dir) == os.path.realpath("/sys/dev/block")
    )
    if not allow_fixture_roots:
        if not all_system_roots:
            raise ValidationError(
                f"{ctx}: live host storage verification requires all system evidence roots together"
            )
        if target_path is None:
            raise ValidationError(
                f"{ctx}: live host storage verification requires --target-path"
            )
        if target_st_dev is not None or target_mount_id is not None or btrfs_fs_info is not None:
            raise ValidationError(
                f"{ctx}: test-only mount identity overrides are forbidden in live host mode"
            )
        live_host_mode = True
    else:
        if _is_system_evidence_path(sys_block_dir) or _is_system_evidence_path(dev_root):
            raise ValidationError(
                f"{ctx}: mixed system and fixture storage evidence roots are forbidden"
            )
        if ft == "btrfs" and _is_system_evidence_path(sys_fs_btrfs_dir):
            raise ValidationError(
                f"{ctx}: mixed system and fixture storage evidence roots are forbidden"
            )
        if target_path is not None and (
            _is_system_evidence_path(mountinfo_path) or _is_system_evidence_path(sys_dev_block_dir)
        ):
            raise ValidationError(
                f"{ctx}: mixed system and fixture storage evidence roots are forbidden"
            )
        live_host_mode = False

    sys_block = Path(sys_block_dir)
    dev_sys = sys_block / block_dev
    stat_path = dev_sys / "stat"
    stat_fields = _read_text_safe(
        stat_path, f"physical block device counter /sys/block/{block_dev}/stat", ctx
    ).split()
    if len(stat_fields) < 7 or not all(f.isdigit() for f in stat_fields[:7]):
        raise ValidationError(
            f"{ctx}: invalid /sys/block/{block_dev}/stat format"
        )
    try:
        is_part = (dev_sys / "partition").exists()
    except OSError as exc:
        raise ValidationError(
            f"{ctx}: cannot inspect /sys/block/{block_dev}/partition ({_sanitize_os_error(exc)})"
        ) from exc
    if is_part:
        raise ValidationError(
            f"{ctx}: /sys/block/{block_dev} is a partition, not a physical whole disk"
        )
    block_slaves = _list_dir_names_safe(
        dev_sys / "slaves", f"/sys/block/{block_dev}/slaves", ctx, missing_ok=True
    )
    if block_slaves:
        raise ValidationError(
            f"{ctx}: /dev/{block_dev} has underlying slaves; "
            "expected a single physical whole disk, not a stacked/multi-disk device"
        )
    block_bus, block_controller = _verify_physical_block_sysfs_backing(dev_sys, block_dev, ctx)

    lbs_path = dev_sys / "queue" / "logical_block_size"
    lbs_raw = _read_text_safe(
        lbs_path, f"/sys/block/{block_dev}/queue/logical_block_size", ctx
    ).strip()
    try:
        lbs = int(lbs_raw)
    except ValueError as exc:
        raise ValidationError(
            f"{ctx}: invalid /sys/block/{block_dev}/queue/logical_block_size (invalid integer)"
        ) from exc
    if not _is_valid_logical_block_size(lbs):
        raise ValidationError(
            f"{ctx}: logical_block_size must be a power of two >= {SECTOR_BYTES}, got {lbs}"
        )

    host_dev_root = Path(os.path.realpath(dev_root))
    candidate = Path(dev_root) / rel_src
    alias_rdev = None
    try:
        is_sym = candidate.is_symlink()
        cand_exists = candidate.exists()
    except OSError as exc:
        raise ValidationError(
            f"{ctx}: cannot inspect mount source ({source_kind}): {_sanitize_os_error(exc)}"
        ) from exc
    if is_sym and not cand_exists:
        raise ValidationError(f"{ctx}: dangling device symlink ({source_kind})")
    if cand_exists:
        try:
            st = os.stat(candidate)
        except OSError as exc:
            raise ValidationError(
                f"{ctx}: cannot stat mount source ({source_kind}): {_sanitize_os_error(exc)}"
            ) from exc
        if live_host_mode and not stat.S_ISBLK(st.st_mode):
            raise ValidationError(
                f"{ctx}: mount source ({source_kind}) is not a block device node"
            )
        if stat.S_ISBLK(st.st_mode):
            alias_rdev = (os.major(st.st_rdev), os.minor(st.st_rdev))
        if stat.S_ISBLK(st.st_mode) and os.path.realpath(sys_block_dir) == os.path.realpath(
            "/sys/block"
        ):
            sys_dev_entry = Path(sys_dev_block_dir) / f"{alias_rdev[0]}:{alias_rdev[1]}"
            try:
                sde_exists = sys_dev_entry.exists()
            except OSError as exc:
                raise ValidationError(
                    f"{ctx}: cannot inspect /sys/dev/block for mount source ({_sanitize_os_error(exc)})"
                ) from exc
            if not sde_exists:
                raise ValidationError(
                    f"{ctx}: block device ({source_kind}) has no /sys/dev/block entry"
                )
            try:
                alias_dev = os.path.basename(os.path.realpath(sys_dev_entry))
            except OSError as exc:
                raise ValidationError(
                    f"{ctx}: cannot resolve /sys/dev/block entry ({_sanitize_os_error(exc)})"
                ) from exc
        else:
            try:
                resolved_path = Path(os.path.realpath(candidate))
            except OSError as exc:
                raise ValidationError(
                    f"{ctx}: cannot resolve mount source ({source_kind}): {_sanitize_os_error(exc)}"
                ) from exc
            try:
                alias_dev = resolved_path.relative_to(host_dev_root).as_posix()
            except ValueError as exc:
                raise ValidationError(
                    f"{ctx}: resolved mount source ({source_kind}) escapes device root"
                ) from exc
    else:
        if live_host_mode:
            raise ValidationError(f"{ctx}: mount source device ({source_kind}) does not exist")
        if "/" in rel_src:
            raise ValidationError(
                f"{ctx}: unresolved device alias ({source_kind}) not found under device root"
            )
        alias_dev = rel_src

    _check_block_dev_name(alias_dev, f"{ctx}:resolved_mount_dev")

    live_bound_majmin = None
    live_btrfs_fsid = None
    live_btrfs_num_devices = None
    mount_dev = alias_dev

    if target_path is not None:
        try:
            target_fd = os.open(
                target_path, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
            )
        except OSError as exc:
            raise ValidationError(
                f"{ctx}: cannot open target directory ({_sanitize_os_error(exc)})"
            ) from exc
        try:
            try:
                target_st = os.fstat(target_fd)
            except OSError as exc:
                raise ValidationError(
                    f"{ctx}: cannot fstat target directory ({_sanitize_os_error(exc)})"
                ) from exc
            try:
                fd_resolved = os.readlink(f"/proc/self/fd/{target_fd}")
                if not fd_resolved.startswith("/") or fd_resolved.endswith(" (deleted)"):
                    raise ValidationError(f"{ctx}: opened target directory is unmounted or deleted")
                canonical_target = fd_resolved
            except OSError:
                canonical_target = os.path.realpath(target_path)
            if target_st_dev is not None:
                if isinstance(target_st_dev, tuple) and len(target_st_dev) == 2:
                    stat_maj, stat_min = int(target_st_dev[0]), int(target_st_dev[1])
                else:
                    stat_maj, stat_min = _parse_maj_min_str(
                        str(target_st_dev), "target st_dev", ctx
                    )
            else:
                stat_maj = os.major(target_st.st_dev)
                stat_min = os.minor(target_st.st_dev)

            if target_mount_id is not None:
                if isinstance(target_mount_id, bool):
                    raise ValidationError(f"{ctx}: invalid target_mount_id override")
                try:
                    effective_mount_id = int(target_mount_id)
                except (TypeError, ValueError) as exc:
                    raise ValidationError(f"{ctx}: invalid target_mount_id override") from exc
            else:
                effective_mount_id = _read_fd_mount_id(target_fd, ctx)

            vmount = _find_visible_mount(
                canonical_target, mountinfo_path, ctx, target_mount_id=effective_mount_id
            )
            vmount_ft = _check_block_fstype(vmount["fstype"], ctx)
            if vmount_ft != ft:
                raise ValidationError(
                    f"{ctx}: declared filesystem type disagrees with visible kernel mount"
                )
            combined_kernel_opts = ",".join(
                o for o in (vmount["vfs_opts"], vmount["super_opts"]) if o and o.strip()
            )
            _check_mount_options(combined_kernel_opts, ft, ctx)

            if ft in EXT_BLOCK_FSTYPES:
                if stat_maj <= 0 or (vmount["major"], vmount["minor"]) != (stat_maj, stat_min):
                    raise ValidationError(
                        f"{ctx}: target st_dev disagrees with visible kernel block mount"
                    )
                sdb_entry = Path(sys_dev_block_dir) / f"{stat_maj}:{stat_min}"
                try:
                    sdb_exists = sdb_entry.exists()
                except OSError as exc:
                    raise ValidationError(
                        f"{ctx}: cannot inspect /sys/dev/block for mounted device "
                        f"({_sanitize_os_error(exc)})"
                    ) from exc
                if not sdb_exists:
                    raise ValidationError(
                        f"{ctx}: mounted kernel block device missing from /sys/dev/block"
                    )
                try:
                    real_sdb = Path(os.path.realpath(sdb_entry))
                except OSError as exc:
                    raise ValidationError(
                        f"{ctx}: cannot resolve /sys/dev/block entry ({_sanitize_os_error(exc)})"
                    ) from exc
                dev_attr = real_sdb / "dev"
                dev_attr_txt = _read_text_safe(
                    dev_attr, "/sys/dev/block dev attribute", ctx, missing_ok=True
                )
                if dev_attr_txt is not None:
                    attr_mm = _parse_maj_min_str(dev_attr_txt, "sysfs dev", ctx)
                    if attr_mm != (stat_maj, stat_min):
                        raise ValidationError(
                            f"{ctx}: /sys/dev/block dev attribute disagrees with mounted st_dev"
                        )
                kernel_dev = _check_block_dev_name(real_sdb.name, f"{ctx}:kernel_mount_dev")
                if alias_dev != kernel_dev or (
                    alias_rdev is not None and alias_rdev != (stat_maj, stat_min)
                ):
                    raise ValidationError(
                        f"{ctx}: mount source alias disagrees with live mounted kernel block device"
                    )
                # Bind measured sysfs disk/partition `dev` attributes when present.
                if kernel_dev == block_dev:
                    bd_txt = _read_text_safe(
                        dev_sys / "dev", f"/sys/block/{block_dev}/dev", ctx, missing_ok=True
                    )
                    if bd_txt is not None and _parse_maj_min_str(bd_txt, "block_dev", ctx) != (
                        stat_maj,
                        stat_min,
                    ):
                        raise ValidationError(
                            f"{ctx}: /sys/block/{block_dev}/dev disagrees with live mounted st_dev"
                        )
                elif _is_partition_of(kernel_dev, block_dev):
                    pt_txt = _read_text_safe(
                        dev_sys / kernel_dev / "dev",
                        f"/sys/block/{block_dev}/{kernel_dev}/dev",
                        ctx,
                        missing_ok=True,
                    )
                    if pt_txt is not None and _parse_maj_min_str(pt_txt, "partition dev", ctx) != (
                        stat_maj,
                        stat_min,
                    ):
                        raise ValidationError(
                            f"{ctx}: sysfs partition dev disagrees with live mounted st_dev"
                        )
                else:
                    st_txt = _read_text_safe(
                        sys_block / kernel_dev / "dev",
                        f"/sys/block/{kernel_dev}/dev",
                        ctx,
                        missing_ok=True,
                    )
                    if st_txt is not None and _parse_maj_min_str(st_txt, "stacked dev", ctx) != (
                        stat_maj,
                        stat_min,
                    ):
                        raise ValidationError(
                            f"{ctx}: sysfs stacked device dev disagrees with live mounted st_dev"
                        )
                mount_dev = kernel_dev
                live_bound_majmin = (stat_maj, stat_min)
            else:
                # Btrfs: mounted superblock and all subvolumes (including nested subvolumes) have
                # anonymous `major == 0`, with `stat_min` equal to `vmount["minor"]` or another
                # subvolume minor on the same filesystem. Bind directly via `BTRFS_IOC_FS_INFO`.
                if stat_maj != 0 or vmount["major"] != 0:
                    raise ValidationError(
                        f"{ctx}: btrfs mount requires anonymous major 0 device numbers"
                    )
                if live_host_mode:
                    live_btrfs_fsid, live_btrfs_num_devices = _query_btrfs_fs_info_fd(
                        target_fd, ctx
                    )
                elif btrfs_fs_info is not None:
                    if isinstance(btrfs_fs_info, tuple) and len(btrfs_fs_info) == 2:
                        raw_fsid, raw_ndev = btrfs_fs_info
                    elif isinstance(btrfs_fs_info, str) and ":" in btrfs_fs_info:
                        raw_fsid, ndev_s = btrfs_fs_info.rsplit(":", 1)
                        if not ndev_s.isdigit():
                            raise ValidationError(f"{ctx}: invalid btrfs_fs_info override")
                        raw_ndev = int(ndev_s)
                    else:
                        raise ValidationError(f"{ctx}: invalid btrfs_fs_info override")
                    live_btrfs_fsid = _check_fs_uuid_name(str(raw_fsid).strip(), ctx)
                    live_btrfs_num_devices = int(raw_ndev)
                    if live_btrfs_num_devices < 1:
                        raise ValidationError(f"{ctx}: invalid btrfs_fs_info device count")
                else:
                    raise ValidationError(
                        f"{ctx}: live btrfs mount binding requires BTRFS_IOC_FS_INFO identity"
                    )
                if fs_uuid is not None and str(fs_uuid).strip():
                    clean_declared = _check_fs_uuid_name(str(fs_uuid).strip(), ctx)
                    if clean_declared != live_btrfs_fsid:
                        raise ValidationError(
                            f"{ctx}: declared btrfs filesystem UUID disagrees with live mounted filesystem"
                        )
        finally:
            os.close(target_fd)

    if ft == "btrfs":
        effective_fs_uuid = live_btrfs_fsid if live_btrfs_fsid is not None else fs_uuid
        member_devs, fs_evidence, member_majmins = _enumerate_btrfs_members(
            mount_dev,
            sys_fs_btrfs_dir=sys_fs_btrfs_dir,
            fs_uuid=effective_fs_uuid,
            context=ctx,
            expected_num_devices=live_btrfs_num_devices,
            sys_dev_block_dir=sys_dev_block_dir if target_path is not None else None,
        )
        if alias_rdev is not None and mount_dev in member_majmins:
            if alias_rdev != member_majmins[mount_dev]:
                raise ValidationError(
                    f"{ctx}: mount source alias disagrees with live mounted btrfs member device"
                )
        member_lineages = []
        mount_kind = None
        for mdev in member_devs:
            mkind, mlin = _resolve_single_device_lineage(mdev, block_dev, sys_block, ft, ctx)
            member_lineages.append(mlin)
            if mdev == mount_dev:
                mount_kind = mkind
        assert mount_kind is not None
        fs_members_str = ",".join(f"/dev/{mdev}" for mdev in member_devs)
        lineage = "btrfs_members:" + ";".join(member_lineages)
    else:
        mount_kind, lineage = _resolve_single_device_lineage(mount_dev, block_dev, sys_block, ft, ctx)
        if live_host_mode and live_bound_majmin is not None:
            dev_block_node = Path("/dev/block") / f"{live_bound_majmin[0]}:{live_bound_majmin[1]}"
            try:
                has_dev_block_node = dev_block_node.exists()
            except OSError:
                has_dev_block_node = False
            superblock_path = dev_block_node if has_dev_block_node else (Path("/dev") / mount_dev)
        else:
            superblock_path = Path("/dev") / mount_dev if live_host_mode else (Path(dev_root) / mount_dev)
        fs_evidence = _verify_ext_superblock(
            superblock_path,
            mount_dev,
            ft,
            ctx,
            expected_rdev=live_bound_majmin if live_host_mode else None,
        )
        fs_members_str = None

    _check_source_kind_for_device(source_kind, mount_dev, mount_kind, ctx)

    canonical_dev = f"/dev/{mount_dev}"
    # Guarantee online output strictly satisfies the sanitized offline validator contract too.
    _validate_offline_storage_lineage(
        canonical_dev,
        ft,
        block_dev,
        canonical_dev,
        lineage,
        ctx,
        fs_members=fs_members_str,
        mount_source_kind=source_kind,
        fs_evidence=fs_evidence,
        block_bus=block_bus,
        block_controller=block_controller,
    )

    return {
        "mount_source": canonical_dev,
        "mount_resolved": canonical_dev,
        "mount_source_kind": source_kind,
        "mount_fstype": ft,
        "block_dev": block_dev,
        "block_bus": block_bus,
        "block_controller": block_controller,
        "logical_block_size": lbs,
        "fs_evidence": fs_evidence,
        "lineage": lineage,
        "fs_members": fs_members_str,
    }


def _validate_single_member_offline_lineage(resolved_dev, block_dev, block_lineage, context):
    if ":" not in block_lineage:
        raise ValidationError(f"{context}: malformed storage_block_lineage")
    kind, chains_str = block_lineage.split(":", 1)
    chains = [c.strip() for c in chains_str.split(",")]
    if not chains or any(not c for c in chains):
        raise ValidationError(f"{context}: empty chain in storage_block_lineage")
    if kind == "whole_disk":
        if chains != [f"{block_dev}->{block_dev}"] or resolved_dev != block_dev:
            raise ValidationError(
                f"{context}: whole_disk lineage inconsistent with block_dev={block_dev!r}"
            )
        return kind
    if kind == "partition":
        if (
            len(chains) != 1
            or chains[0] != f"{resolved_dev}->{block_dev}"
            or not _is_partition_of(resolved_dev, block_dev)
        ):
            raise ValidationError(
                f"{context}: partition lineage inconsistent with block_dev={block_dev!r}"
            )
        return kind
    if kind == "stacked_device":
        if resolved_dev == block_dev or _is_partition_of(resolved_dev, block_dev):
            raise ValidationError(
                f"{context}: stacked_device lineage is inconsistent with non-stacked resolved device"
            )
        if not (STACKED_WHOLE_DEV_RE.match(resolved_dev) or STACKED_PART_DEV_RE.match(resolved_dev)):
            raise ValidationError(
                f"{context}: stacked_device resolved device is not a recognized stacked device "
                "or partition of a stacked device"
            )
        for chain in chains:
            nodes = [n.strip() for n in chain.split("->")]
            if len(nodes) < 2 or nodes[0] != resolved_dev or nodes[-1] != block_dev:
                raise ValidationError(
                    f"{context}: stacked_device chain must start at resolved device and "
                    f"terminate at {block_dev!r}"
                )
            if len(set(nodes)) != len(nodes):
                raise ValidationError(f"{context}: stacked_device chain contains a cycle")
            for n in nodes:
                _check_block_dev_name(n, f"{context}:storage_block_lineage")
            # Validate every transition in the chain:
            # - A partition of a stacked device (e.g. md0p1, dm-0p1) must step directly to its
            #   exact parent stacked device (`md0`, `dm-0`).
            # - A partition of `block_dev` (e.g. nvme0n1p2) may appear ONLY at `nodes[-2]`,
            #   stepping directly to `block_dev`.
            # - Every other non-final node must be a whole stacked device (`dm-*`, `md*`, etc.).
            for idx in range(len(nodes) - 1):
                cur = nodes[idx]
                nxt = nodes[idx + 1]
                part_m = STACKED_PART_DEV_RE.match(cur)
                if part_m is not None:
                    expected_parent = part_m.group(1)
                    if nxt != expected_parent:
                        raise ValidationError(
                            f"{context}: stacked partition in storage_block_lineage must step "
                            f"directly to its stacked parent {expected_parent!r}"
                        )
                elif idx == len(nodes) - 2 and _is_partition_of(cur, block_dev):
                    if nxt != block_dev:
                        raise ValidationError(
                            f"{context}: partition in storage_block_lineage must terminate "
                            f"at {block_dev!r}"
                        )
                elif STACKED_WHOLE_DEV_RE.match(cur):
                    continue
                else:
                    raise ValidationError(
                        f"{context}: stacked_device chain node is neither a stacked device, "
                        f"a stacked partition, nor a partition of {block_dev!r}"
                    )
        return kind
    raise ValidationError(f"{context}: unknown storage_block_lineage kind")


def _validate_offline_storage_lineage(
    mount_source,
    mount_fstype,
    block_dev,
    mount_resolved,
    block_lineage,
    context,
    *,
    fs_members=None,
    mount_source_kind=None,
    fs_evidence=None,
    block_bus=None,
    block_controller=None,
):
    _check_physical_whole_disk_name(block_dev, context)
    clean_bus = _check_physical_block_bus(block_dev, block_bus, context)
    _check_physical_block_controller(block_dev, clean_bus, block_controller, context)
    ft = _check_block_fstype(mount_fstype, context)

    # Published `machine.txt` must record ONLY sanitized canonical `/dev/<kernel_dev>` paths —
    # never raw `/dev/disk/by-uuid/...`, `/dev/disk/by-id/...`, `/dev/mapper/...`, or `[subvol]`.
    if not isinstance(mount_source, str) or not mount_source.startswith("/dev/") or "[" in mount_source:
        raise ValidationError(
            f"{context}: storage_mount_source must be a canonical /dev/<kernel_dev> path "
            "(unsanitized alias or subvol paths are forbidden)"
        )
    src_tail = mount_source[len("/dev/"):]
    if "/" in src_tail or not src_tail or src_tail in (".", "..") or any(ch.isspace() for ch in src_tail):
        raise ValidationError(
            f"{context}: storage_mount_source must be a canonical /dev/<kernel_dev> path "
            "(unsanitized alias paths such as /dev/disk/by-uuid/... or /dev/mapper/... are forbidden)"
        )

    if mount_resolved is None or not mount_resolved.startswith("/dev/"):
        raise ValidationError(
            f"{context}: storage_mount_resolved must be a canonical /dev/<kernel_dev> path"
        )
    resolved_dev = _check_block_dev_name(
        mount_resolved[len("/dev/"):], f"{context}:storage_mount_resolved"
    )
    if src_tail != resolved_dev:
        raise ValidationError(
            f"{context}: canonical storage_mount_source conflicts with storage_mount_resolved"
        )

    if mount_source_kind is None or not str(mount_source_kind).strip():
        raise ValidationError(f"{context}: missing storage_mount_source_kind")
    clean_source_kind = str(mount_source_kind).strip()

    if ft == "btrfs":
        if not fs_members or not str(fs_members).strip():
            raise ValidationError(
                f"{context}: btrfs filesystem requires enumerated storage_fs_members "
                "to prove single-disk topology"
            )
        if not block_lineage or not block_lineage.startswith("btrfs_members:"):
            raise ValidationError(
                f"{context}: btrfs filesystem requires storage_block_lineage='btrfs_members:...' "
                "covering all enumerated members"
            )
        raw_members = [m.strip() for m in str(fs_members).split(",")]
        if not raw_members or any(not m.startswith("/dev/") for m in raw_members):
            raise ValidationError(f"{context}: malformed storage_fs_members")
        member_devs = [
            _check_block_dev_name(m[len("/dev/"):], f"{context}:storage_fs_members")
            for m in raw_members
        ]
        if len(set(member_devs)) != len(member_devs) or member_devs != sorted(member_devs):
            raise ValidationError(f"{context}: storage_fs_members must be unique and sorted")
        if resolved_dev not in member_devs:
            raise ValidationError(
                f"{context}: storage_mount_resolved is not listed in storage_fs_members"
            )
        member_lineages = [
            part.strip()
            for part in block_lineage[len("btrfs_members:"):].split(";")
        ]
        if any(not part for part in member_lineages):
            raise ValidationError(
                f"{context}: malformed empty entry in storage_block_lineage"
            )
        if len(member_lineages) != len(member_devs):
            raise ValidationError(
                f"{context}: btrfs_members lineage count ({len(member_lineages)}) does not match "
                f"storage_fs_members count ({len(member_devs)})"
            )
        mount_kind = None
        for idx, (mdev, mlin) in enumerate(zip(member_devs, member_lineages)):
            mkind = _validate_single_member_offline_lineage(
                mdev, block_dev, mlin, f"{context}:btrfs_member[{idx}]"
            )
            if mdev == resolved_dev:
                mount_kind = mkind
        assert mount_kind is not None
        _check_source_kind_for_device(clean_source_kind, resolved_dev, mount_kind, context)
        _check_fs_evidence(ft, fs_evidence, context, member_count=len(member_devs))
        return

    if fs_members is not None and str(fs_members).strip():
        raise ValidationError(
            f"{context}: unexpected storage_fs_members for non-btrfs filesystem {ft!r}"
        )

    if not block_lineage:
        raise ValidationError(f"{context}: missing storage_block_lineage")
    if block_lineage.startswith("btrfs_members:"):
        raise ValidationError(
            f"{context}: btrfs_members lineage is only valid for btrfs, not {ft!r}"
        )
    kind = _validate_single_member_offline_lineage(
        resolved_dev, block_dev, block_lineage, context
    )
    _check_source_kind_for_device(clean_source_kind, resolved_dev, kind, context)
    _check_fs_evidence(ft, fs_evidence, context)


def _reject_duplicate_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValidationError(f"duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def _loads_strict(text, context):
    if not text or not text.strip():
        raise ValidationError(f"{context}: empty JSON payload")
    try:
        val = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"{context}: malformed or truncated JSON: {exc}") from exc
    if not isinstance(val, dict):
        raise ValidationError(f"{context}: expected top-level JSON object, got {type(val).__name__}")
    return val


def _strict_json_equal(a, b):
    """Recursive JSON equality enforcing exact Python/JSON runtime types.

    Rejects `False == 0`, `True == 1`, and `0 == 0.0` at every nesting level.
    """
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return False
        return all(_strict_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        if len(a) != len(b):
            return False
        return all(_strict_json_equal(x, y) for x, y in zip(a, b))
    return a == b


def _is_int(val):
    return isinstance(val, int) and not isinstance(val, bool)


def _is_num(val):
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


def _require_int(obj, key, context, *, min_val=None, exact=None):
    if key not in obj or not _is_int(obj[key]):
        raise ValidationError(f"{context}: missing or non-integer field {key!r}")
    v = obj[key]
    if min_val is not None and v < min_val:
        raise ValidationError(f"{context}: field {key!r} must be >= {min_val}, got {v}")
    if exact is not None and v != exact:
        raise ValidationError(f"{context}: field {key!r} expected {exact}, got {v}")
    return v


def _require_opt_int(obj, key, context, *, min_val=None):
    if key not in obj:
        raise ValidationError(f"{context}: missing field {key!r}")
    v = obj[key]
    if v is None:
        return None
    if not _is_int(v):
        raise ValidationError(f"{context}: field {key!r} must be integer or null, got {v!r}")
    if min_val is not None and v < min_val:
        raise ValidationError(f"{context}: field {key!r} must be >= {min_val}, got {v}")
    return v


def _require_num(obj, key, context, *, min_val=None, gt_zero=False):
    if key not in obj or not _is_num(obj[key]):
        raise ValidationError(f"{context}: missing or non-finite numeric field {key!r}")
    v = obj[key]
    if min_val is not None and v < min_val:
        raise ValidationError(f"{context}: field {key!r} must be >= {min_val}, got {v}")
    if gt_zero and v <= 0:
        raise ValidationError(f"{context}: field {key!r} must be > 0, got {v}")
    return v


def _require_bool(obj, key, context, *, exact=None):
    if key not in obj or not isinstance(obj[key], bool):
        raise ValidationError(f"{context}: missing or non-boolean field {key!r}")
    v = obj[key]
    if exact is not None and v is not exact:
        raise ValidationError(f"{context}: field {key!r} expected {exact!r}, got {v!r}")
    return v


def _require_str(obj, key, context, *, exact=None, non_empty=True):
    if key not in obj or not isinstance(obj[key], str):
        raise ValidationError(f"{context}: missing or non-string field {key!r}")
    v = obj[key]
    if non_empty and not v.strip():
        raise ValidationError(f"{context}: field {key!r} must be non-empty")
    if exact is not None and v != exact:
        raise ValidationError(f"{context}: field {key!r} expected {exact!r}, got {v!r}")
    return v


def _require_null(obj, key, context):
    if key not in obj:
        raise ValidationError(f"{context}: missing field {key!r} (expected null)")
    if obj[key] is not None:
        raise ValidationError(f"{context}: field {key!r} must be null, got {obj[key]!r}")


def _require_dict(obj, key, context):
    if key not in obj or not isinstance(obj[key], dict):
        raise ValidationError(f"{context}: missing or non-object field {key!r}")
    return obj[key]


def _require_list(obj, key, context):
    if key not in obj or not isinstance(obj[key], list):
        raise ValidationError(f"{context}: missing or non-list field {key!r}")
    return obj[key]


def _require_num_samples(obj, key, expected_len, context, *, gt_zero=False):
    arr = _require_list(obj, key, context)
    if len(arr) != expected_len:
        raise ValidationError(
            f"{context}: {key!r} expected {expected_len} samples, got {len(arr)}"
        )
    for idx, x in enumerate(arr):
        if not _is_num(x) or x < 0 or (gt_zero and x <= 0):
            bound = "> 0" if gt_zero else ">= 0"
            raise ValidationError(f"{context}: {key!r}[{idx}] must be finite {bound}, got {x!r}")
    return arr


def _require_int_samples(obj, key, expected_len, context, *, min_val=0, exact=None):
    arr = _require_list(obj, key, context)
    if len(arr) != expected_len:
        raise ValidationError(
            f"{context}: {key!r} expected {expected_len} samples, got {len(arr)}"
        )
    for idx, x in enumerate(arr):
        if not _is_int(x) or x < min_val:
            raise ValidationError(f"{context}: {key!r}[{idx}] must be int >= {min_val}, got {x!r}")
        if exact is not None and x != exact:
            raise ValidationError(f"{context}: {key!r}[{idx}] expected {exact}, got {x!r}")
    return arr


def _expected_reserve_bytes(budget_mib):
    return (budget_mib * (1 << 20)) * 2 // 100


def _expected_rss_relation(excess_bytes, reserve_bytes):
    return "observed_above_reserve" if excess_bytes > reserve_bytes else "observed_within_reserve"


def _check_uname_arch(uname, expected_arch, context):
    if not isinstance(uname, str) or not uname.strip():
        raise ValidationError(f"{context}: missing or empty uname")
    if expected_arch is None:
        return
    tokens = uname.split()
    if expected_arch not in tokens:
        raise ValidationError(
            f"{context}: uname does not match expected architecture {expected_arch!r}"
        )
    other_archs = [a for a in VALID_ARCHS if a != expected_arch and a in tokens]
    if other_archs:
        raise ValidationError(
            f"{context}: uname contains conflicting architecture(s) {other_archs!r}"
        )


def _check_machine_arch(obj, expected_arch, context, *, key="machine"):
    meta = _require_dict(obj, key, context)
    uname = _require_str(meta, "uname", f"{context}.{key}")
    _check_uname_arch(uname, expected_arch, f"{context}.{key}")
    return meta


def _check_edge_prod_sha256(meta, expected_edge_sha256, context, *, schema):
    if schema != "current" and expected_edge_sha256 is None:
        return
    got = _require_str(meta, "edge_prod_sha256", f"{context}.machine")
    if not HEX64_RE.match(got):
        raise ValidationError(
            f"{context}.machine: edge_prod_sha256 must be 64-character lowercase hex, got {got!r}"
        )
    if expected_edge_sha256 is not None and got != expected_edge_sha256:
        raise ValidationError(
            f"{context}.machine: edge_prod_sha256={got!r} does not match machine.txt {expected_edge_sha256!r}"
        )


def _check_exact_keys(observed, expected, context):
    seen = set()
    dups = []
    for k in observed:
        if k in seen:
            dups.append(k)
        seen.add(k)
    if dups:
        raise ValidationError(f"{context}: duplicate entries: {sorted(set(dups))!r}")
    exp_set = set(expected)
    missing = sorted(exp_set - seen)
    extra = sorted(seen - exp_set)
    if missing or extra:
        raise ValidationError(
            f"{context}: entry mismatch (missing={missing!r}, unexpected={extra!r})"
        )


def _validate_libtest_header(text, test_name, context):
    lines = text.splitlines()
    running_1 = sum(1 for l in lines if l == "running 1 test")
    if running_1 != 1:
        raise ValidationError(
            f"{context}: expected exactly 1 'running 1 test' line (found {running_1}); "
            "filter may have matched 0 or multiple tests"
        )
    header_pat = re.compile(rf"^test {re.escape(test_name)} \.\.\. ")
    headers = sum(1 for l in lines if header_pat.match(l))
    if headers != 1:
        raise ValidationError(
            f"{context}: expected exactly 1 'test {test_name} ... ' line (found {headers})"
        )
    result_pat = re.compile(r"^test result: ok\. 1 passed; 0 failed; 0 ignored;")
    results = sum(1 for l in lines if result_pat.match(l))
    if results != 1:
        raise ValidationError(
            f"{context}: expected exactly 1 'test result: ok. 1 passed; 0 failed; 0 ignored;' "
            f"line (found {results})"
        )


def _extract_tagged_objects(text, test_name, tag, context):
    inline_prefix = f"test {test_name} ... {tag} "
    plain_prefix = f"{tag} "
    found = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.startswith(plain_prefix):
            payload = line[len(plain_prefix):]
        elif line.startswith(inline_prefix):
            payload = line[len(inline_prefix):]
        elif f"{tag} " in line:
            raise ValidationError(
                f"{context}: unexpected prefix before {tag!r} on line {lineno}"
            )
        else:
            continue
        found.append(_loads_strict(payload, f"{context}:{lineno} ({tag})"))
    return found


def _extract_single_summary(text, test_name, tag, expected_measurement, context):
    objs = _extract_tagged_objects(text, test_name, tag, context)
    if len(objs) != 1:
        raise ValidationError(
            f"{context}: expected exactly 1 {tag} object, found {len(objs)}"
        )
    obj = objs[0]
    if obj.get("measurement") != expected_measurement:
        raise ValidationError(
            f"{context}: expected measurement={expected_measurement!r}, "
            f"got {obj.get('measurement')!r}"
        )
    return obj


def _check_stream_equals_summary(stream_items, summary_items, stream_tag, summary_tag, context):
    if len(stream_items) != len(summary_items):
        raise ValidationError(
            f"{context}: {stream_tag} count ({len(stream_items)}) != "
            f"{summary_tag} count ({len(summary_items)})"
        )
    for idx, (s_item, sum_item) in enumerate(zip(stream_items, summary_items)):
        if not _strict_json_equal(s_item, sum_item):
            keys = sorted(set(s_item.keys()) | set(sum_item.keys()))
            diffs = [
                k for k in keys
                if (k in s_item) != (k in sum_item) or not _strict_json_equal(s_item.get(k), sum_item.get(k))
            ]
            raise ValidationError(
                f"{context}: {stream_tag}[{idx}] disagrees with {summary_tag}[{idx}] on fields {diffs!r}"
            )


def _validate_planned_batches(
    pb,
    plan_start,
    expected_len,
    context,
    *,
    require_live_fields=False,
    step_counts=None,
    max_delta=None,
    max_peak=None,
    plan_peak_above_start=None,
    max_revert_peak=None,
    check_max_revert_peak=False,
):
    if not isinstance(pb, list) or len(pb) != expected_len:
        raise ValidationError(
            f"{context}: planned_batches must be a list of length {expected_len}, "
            f"got {type(pb).__name__} (len={len(pb) if isinstance(pb, list) else 'n/a'})"
        )
    if expected_len < 1:
        raise ValidationError(f"{context}: planned_batches must be non-empty")

    deltas = []
    peaks = []
    finite_rev_peaks = []
    prev_end = None
    for bi, entry in enumerate(pb):
        ectx = f"{context}.planned_batches[{bi}]"
        if not isinstance(entry, dict) or not entry:
            raise ValidationError(f"{ectx}: planned_batches entry must be a non-empty object")
        _require_int(entry, "batch_index", ectx, exact=bi)
        steps = _require_int(
            entry,
            "steps",
            ectx,
            min_val=1,
            exact=step_counts[bi] if step_counts is not None else None,
        )
        start = _require_int(entry, "start", ectx, min_val=0)
        peak = _require_int(entry, "peak", ectx, min_val=start)
        end = _require_int(entry, "end", ectx, min_val=0)
        if end > peak:
            raise ValidationError(f"{ectx}: planned end ({end}) exceeds planned peak ({peak})")
        if bi == 0:
            if start > plan_start:
                raise ValidationError(
                    f"{ectx}: planned_batches[0].start ({start}) exceeds plan_start ({plan_start})"
                )
        elif start > prev_end:
            raise ValidationError(
                f"{ectx}: planned_batches[{bi}].start ({start}) exceeds prior batch end ({prev_end})"
            )
        prev_end = end
        pms = _require_int(entry, "peak_minus_start", ectx, exact=peak - start)
        _require_int(entry, "peak_minus_plan_start", ectx, exact=max(0, peak - plan_start))
        rev_peak = _require_opt_int(entry, "revert_peak", ectx, min_val=0)
        if rev_peak is not None and rev_peak < U64_MAX and rev_peak < end:
            raise ValidationError(
                f"{ectx}: finite revert_peak ({rev_peak}) is below batch end ({end})"
            )
        if require_live_fields:
            _require_bool(entry, "is_joining_batch", ectx, exact=(steps >= 2))
            _require_bool(entry, "revert_headroom", ectx)
        deltas.append(pms)
        peaks.append(peak)
        if rev_peak is not None and rev_peak < U64_MAX:
            finite_rev_peaks.append(rev_peak)

    recomp_max_delta = max(deltas)
    recomp_max_peak = max(peaks)
    recomp_pas = max(0, recomp_max_peak - plan_start)
    recomp_max_rev = max(finite_rev_peaks) if finite_rev_peaks else None

    if max_delta is not None and max_delta != recomp_max_delta:
        raise ValidationError(
            f"{context}: max_planned_batch_delta_bytes ({max_delta}) != "
            f"max planned_batches peak_minus_start ({recomp_max_delta})"
        )
    if max_peak is not None and max_peak != recomp_max_peak:
        raise ValidationError(
            f"{context}: max_planned_batch_peak_bytes ({max_peak}) != "
            f"max planned_batches peak ({recomp_max_peak})"
        )
    if plan_peak_above_start is not None and plan_peak_above_start != recomp_pas:
        raise ValidationError(
            f"{context}: plan_peak_above_activation_start_bytes ({plan_peak_above_start}) != "
            f"max(0, max_peak - plan_start) ({recomp_pas})"
        )
    if check_max_revert_peak and max_revert_peak != recomp_max_rev:
        raise ValidationError(
            f"{context}: max_planned_revert_peak_bytes ({max_revert_peak!r}) != "
            f"recomputed finite revert_peak max ({recomp_max_rev!r})"
        )


def validate_ip_deltas(path, expected_rounds=15, *, schema="current", expected_arch=None):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    ctx = str(path)
    data = _loads_strict(Path(path).read_text(), ctx)
    if data.get("measurement") != "ip_range_deltas":
        raise ValidationError(f"{ctx}: unexpected measurement {data.get('measurement')!r}")
    _check_machine_arch(data, expected_arch, ctx)
    rounds = _require_int(data, "rounds", ctx, min_val=1)
    if rounds != expected_rounds:
        raise ValidationError(f"{ctx}: expected rounds={expected_rounds}, got {rounds}")
    cases = _require_list(data, "cases", ctx)
    names = []
    for idx, c in enumerate(cases):
        if not isinstance(c, dict) or not isinstance(c.get("case"), str):
            raise ValidationError(f"{ctx}: cases[{idx}] missing string 'case'")
        cname = c["case"]
        names.append(cname)
        cctx = f"{ctx}:case[{cname}]"
        _require_int(c, "total_ops", cctx, min_val=1)
        _require_int(c, "shards", cctx, min_val=1)
        _require_int(c, "json_wire_bytes", cctx, min_val=1)
        _require_int(c, "binary_wire_bytes", cctx, min_val=1)
        _require_num(c, "wire_ratio_bin_vs_json", cctx, gt_zero=True)
        decs = _require_list(c, "decoders", cctx)
        enc_names = []
        for d_idx, dec in enumerate(decs):
            if not isinstance(dec, dict) or not isinstance(dec.get("encoding"), str):
                raise ValidationError(f"{cctx}: decoders[{d_idx}] missing string 'encoding'")
            ename = dec["encoding"]
            enc_names.append(ename)
            dctx = f"{cctx}:decoder[{ename}]"
            _require_int(dec, "allocations", dctx, min_val=0)
            _require_int(dec, "peak_live_bytes", dctx, min_val=0)
            if schema == "current":
                _require_int(dec, "wire_bytes", dctx, min_val=1)
                _require_int(dec, "per_shard_max_peak_live_bytes", dctx, min_val=0)
                _require_int(dec, "per_shard_max_allocations", dctx, min_val=0)
            dm = _require_dict(dec, "decode_ms", dctx)
            _require_num_samples(dm, "samples", expected_rounds, f"{dctx}.decode_ms")
            _require_num(dm, "median", f"{dctx}.decode_ms", gt_zero=True)
        _check_exact_keys(enc_names, IP_DELTA_DECODERS, f"{cctx}.decoders")
    _check_exact_keys(names, IP_DELTA_CASES, f"{ctx}.cases")


def validate_rich_and_overrides(path, expected_rounds=15, *, schema="current", expected_arch=None):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    ctx = str(path)
    data = _loads_strict(Path(path).read_text(), ctx)
    if data.get("measurement") != "rich_rules_and_overrides":
        raise ValidationError(f"{ctx}: unexpected measurement {data.get('measurement')!r}")
    _check_machine_arch(data, expected_arch, ctx)
    rounds = _require_int(data, "rounds", ctx, min_val=1)
    if rounds != expected_rounds:
        raise ValidationError(f"{ctx}: expected rounds={expected_rounds}, got {rounds}")

    rich_list = _require_list(data, "rich_rules", ctx)
    fixtures = []
    for idx, r in enumerate(rich_list):
        if not isinstance(r, dict) or not isinstance(r.get("fixture"), str):
            raise ValidationError(f"{ctx}: rich_rules[{idx}] missing string 'fixture'")
        fname = r["fixture"]
        fixtures.append(fname)
        rctx = f"{ctx}:rich_rules[{fname}]"
        _require_int(r, "compiled_rich_rules", rctx, min_val=0)
        _require_int(r, "rich_json_bytes", rctx, min_val=1)
        _require_int(r, "charged_bytes", rctx, min_val=0)
        _require_int(r, "peak_live_alloc_bytes", rctx, min_val=0)
        _require_int(r, "total_allocations", rctx, min_val=0)
        _require_num(r, "charged_to_json_ratio", rctx, min_val=0)
        pw = _require_dict(r, "parse_wall_ms", rctx)
        _require_num_samples(pw, "samples", expected_rounds, f"{rctx}.parse_wall_ms")
        if schema == "current":
            _require_int(r, "actual_parse_count", rctx, exact=expected_rounds)
            pc = _require_dict(r, "parse_cpu_ms", rctx)
            _require_num_samples(pc, "samples", expected_rounds, f"{rctx}.parse_cpu_ms")
    _check_exact_keys(fixtures, RICH_RULE_FIXTURES, f"{ctx}.rich_rules")

    ov_list = _require_list(data, "overrides", ctx)
    bundles = []
    for idx, o in enumerate(ov_list):
        if not isinstance(o, dict) or not isinstance(o.get("bundle"), str):
            raise ValidationError(f"{ctx}: overrides[{idx}] missing string 'bundle'")
        bname = o["bundle"]
        bundles.append(bname)
        octx = f"{ctx}:overrides[{bname}]"
        _require_int(o, "compiled_keys", octx, min_val=1)
        ov = _require_dict(o, "overrides", octx)
        for field in ("blob_bytes", "loaded_memory_usage", "override_keys", "pattern_cost"):
            _require_int(ov, field, f"{octx}.overrides", min_val=0)
        if schema == "current":
            for field in ("head_ram_hint", "head_scratch_hint", "override_rich_rules"):
                _require_int(ov, field, f"{octx}.overrides", min_val=0)
            _require_bool(ov, "has_answers", f"{octx}.overrides")
    _check_exact_keys(bundles, OVERRIDE_BUNDLES, f"{ctx}.overrides")


def _validate_write_window(
    ww,
    context,
    *,
    is_idle,
    schema,
    require_physical_block_dev,
    logical_block_size=None,
):
    if is_idle:
        _require_int(ww, "logical_bytes", context, exact=0)
        _require_int(ww, "files_written", context, exact=0)
        _require_int(ww, "proc_io_raw_write_bytes", context, min_val=0)
        _require_num(ww, "elapsed_ms", context, min_val=0)
    else:
        _require_int(ww, "logical_bytes", context, min_val=1)
        _require_int(ww, "files_written", context, min_val=1)
        _require_int(
            ww,
            "proc_io_raw_write_bytes",
            context,
            min_val=1 if schema == "current" else 0,
        )
        _require_num(ww, "elapsed_ms", context, gt_zero=(schema == "current"), min_val=0)

    if schema == "current":
        _require_str(ww, "label", context)
        _require_int(ww, "proc_io_net_write_bytes", context, min_val=0)
        _require_int(ww, "proc_io_wchar_bytes", context, min_val=0)

    if require_physical_block_dev:
        # Physical block-device counter (`/sys/block/<dev>/stat` field 6 * 512) MUST be an integer:
        # >= 0 for idle controls, strictly > 0 for every active synced write window, and aligned to
        # 512-byte kernel sector granularity (plus logical block size when known).
        phys_bytes = _require_int(
            ww,
            "block_dev_host_write_bytes",
            context,
            min_val=0 if is_idle else 1,
        )
        if phys_bytes % SECTOR_BYTES != 0:
            raise ValidationError(
                f"{context}: block_dev_host_write_bytes ({phys_bytes}) is not a multiple of "
                f"{SECTOR_BYTES}-byte sectors"
            )
        if logical_block_size is not None and phys_bytes % logical_block_size != 0:
            raise ValidationError(
                f"{context}: block_dev_host_write_bytes ({phys_bytes}) is not aligned to "
                f"logical_block_size={logical_block_size}"
            )


def validate_compaction_ssd(
    path,
    *,
    schema="current",
    expected_arch=None,
    expected_block_dev=None,
    logical_block_size=None,
):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    ctx = str(path)
    if expected_block_dev is not None:
        if schema == "current":
            _check_physical_whole_disk_name(expected_block_dev, ctx)
        else:
            _check_block_dev_name(expected_block_dev, ctx)
    if logical_block_size is not None and not _is_valid_logical_block_size(logical_block_size):
        raise ValidationError(
            f"{ctx}: logical_block_size must be power of two >= {SECTOR_BYTES}, got {logical_block_size!r}"
        )
    data = _loads_strict(Path(path).read_text(), ctx)
    if data.get("measurement") != "compaction_and_ssd_writes":
        raise ValidationError(f"{ctx}: unexpected measurement {data.get('measurement')!r}")
    _check_machine_arch(data, expected_arch, ctx)
    hist = _require_dict(data, "history", ctx)
    _require_int(hist, "revisions", f"{ctx}.history", min_val=1)
    _require_num(hist, "span_days", f"{ctx}.history", gt_zero=True)

    sims = _require_list(data, "simulations", ctx)
    sim_keys = []
    for idx, s in enumerate(sims):
        if not isinstance(s, dict) or not isinstance(s.get("mode"), str):
            raise ValidationError(f"{ctx}: simulations[{idx}] missing string 'mode'")
        sctx = f"{ctx}:simulations[{idx}]"
        budget = float(_require_num(s, "overlay_budget_mib", sctx, min_val=0))
        copies = _require_int(s, "bundle_copies", sctx, min_val=1)
        sim_keys.append((s["mode"], budget, copies))
        for field in (
            "budget_compaction_events",
            "budget_rebuilds_hot",
            "budget_rebuilds_cold",
            "split_merge_rebuilds_hot",
            "split_merge_rebuilds_cold",
            "peak_overlay_bytes",
            "end_overlay_bytes",
        ):
            _require_int(s, field, sctx, min_val=0)
    _check_exact_keys(sim_keys, COMPACTION_SIM_TUPLES, f"{ctx}.simulations")

    sw = _require_dict(data, "ssd_writes", ctx)
    require_phys = expected_block_dev is not None
    if require_phys:
        got_dev = sw.get("block_dev")
        if got_dev != expected_block_dev:
            raise ValidationError(
                f"{ctx}.ssd_writes: physical block_dev does not match expected {expected_block_dev!r}"
            )
    if schema == "current" or require_phys:
        for idle_key in ("idle_before", "idle_after"):
            idle_w = _require_dict(sw, idle_key, f"{ctx}.ssd_writes")
            _validate_write_window(
                idle_w,
                f"{ctx}.ssd_writes.{idle_key}",
                is_idle=True,
                schema=schema,
                require_physical_block_dev=require_phys,
                logical_block_size=logical_block_size,
            )

    churn = _require_list(sw, "compacted_churn_runs", f"{ctx}.ssd_writes")
    churn_keys = []
    for idx, r in enumerate(churn):
        if not isinstance(r, dict) or not isinstance(r.get("tag"), str) or not isinstance(r.get("mode"), str):
            raise ValidationError(f"{ctx}: compacted_churn_runs[{idx}] missing tag/mode")
        rctx = f"{ctx}:churn[{r['tag']}/{r['mode']}]"
        churn_keys.append((r["tag"], r["mode"]))
        _require_int(r, "base_logical_bytes", rctx, min_val=0)
        _require_int(r, "delta_logical_bytes", rctx, min_val=0)
        ww = _require_dict(r, "write_window", rctx)
        _validate_write_window(
            ww,
            f"{rctx}.write_window",
            is_idle=False,
            schema=schema,
            require_physical_block_dev=require_phys,
            logical_block_size=logical_block_size,
        )
    _check_exact_keys(churn_keys, COMPACTION_CHURN_RUNS, f"{ctx}.ssd_writes.compacted_churn_runs")

    ir = _require_dict(sw, "identical_replacement_scale1", f"{ctx}.ssd_writes")
    ir_runs = _require_list(ir, "runs", f"{ctx}.ssd_writes.identical_replacement_scale1")
    ir_labels = []
    for idx, r in enumerate(ir_runs):
        if not isinstance(r, dict) or not isinstance(r.get("label"), str):
            raise ValidationError(f"{ctx}: identical_replacement_scale1.runs[{idx}] missing label")
        lbl = r["label"]
        ir_labels.append(lbl)
        rctx = f"{ctx}:identical[{lbl}]"
        _validate_write_window(
            r,
            rctx,
            is_idle=False,
            schema=schema,
            require_physical_block_dev=require_phys,
            logical_block_size=logical_block_size,
        )
    _check_exact_keys(ir_labels, COMPACTION_IDENTICAL_LABELS, f"{ctx}.identical_replacement_scale1.runs")


def _validate_cold_probe_section(sec, expected_cold_rounds, context, *, schema):
    rounds = _require_int(sec, "rounds", context, min_val=1)
    if rounds != expected_cold_rounds:
        raise ValidationError(f"{context}: expected rounds={expected_cold_rounds}, got {rounds}")
    _require_int(sec, "hits_per_round", context, min_val=1)
    _require_int(sec, "misses_per_round", context, min_val=1)
    for metric in (
        "codec1_hit_wall_us_per_probe_by_round",
        "codec2_hit_wall_us_per_probe_by_round",
        "codec1_miss_wall_us_per_probe_by_round",
        "codec2_miss_wall_us_per_probe_by_round",
        "codec1_hit_cpu_us_per_probe_by_round",
        "codec2_hit_cpu_us_per_probe_by_round",
        "codec1_miss_cpu_us_per_probe_by_round",
        "codec2_miss_cpu_us_per_probe_by_round",
    ):
        m = _require_dict(sec, metric, context)
        _require_num_samples(m, "samples", expected_cold_rounds, f"{context}.{metric}")
    if schema == "current":
        for rej in (
            "codec1_hit_rejected_rounds",
            "codec2_hit_rejected_rounds",
            "codec1_miss_rejected_rounds",
            "codec2_miss_rejected_rounds",
        ):
            _require_int(sec, rej, context, min_val=0)


def validate_arm_cold_probe(
    path,
    expected_inpage_rounds=15,
    expected_cold_rounds=8,
    *,
    schema="current",
    expected_arch="aarch64",
):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    ctx = str(path)
    data = _loads_strict(Path(path).read_text(), ctx)
    if data.get("measurement") != "arm_cold_probe":
        raise ValidationError(f"{ctx}: unexpected measurement {data.get('measurement')!r}")
    _check_machine_arch(data, expected_arch, ctx, key="machine_before")
    _check_machine_arch(data, expected_arch, ctx, key="machine_after")
    if schema == "current":
        _require_str(data, "cpu_clock", ctx, exact="CLOCK_THREAD_CPUTIME_ID")
        _require_int(data, "read_ahead_kib", ctx, min_val=0)
        _require_int(data, "min_page_spacing", ctx, min_val=1)

    layouts = _require_list(data, "layouts", ctx)
    names = []
    for idx, lay in enumerate(layouts):
        if not isinstance(lay, dict) or not isinstance(lay.get("layout"), str):
            raise ValidationError(f"{ctx}: layouts[{idx}] missing string 'layout'")
        lname = lay["layout"]
        names.append(lname)
        lctx = f"{ctx}:layout[{lname}]"
        for field in (
            "keys",
            "codec1_pages_bytes",
            "codec2_pages_bytes",
            "codec1_record_pages",
            "codec2_record_pages",
            "miss_queries_inpage",
        ):
            _require_int(lay, field, lctx, min_val=1)
        _require_int(lay, "miss_filtered_by_bf8_no_disk_read", lctx, min_val=0)

        w = _require_dict(lay, "inpage_decode", lctx)
        w_rounds = _require_int(w, "rounds", f"{lctx}.inpage_decode", min_val=1)
        if w_rounds != expected_inpage_rounds:
            raise ValidationError(
                f"{lctx}.inpage_decode: expected rounds={expected_inpage_rounds}, got {w_rounds}"
            )
        warm_metrics = [
            "codec1_hit_ns_per_probe",
            "codec2_hit_ns_per_probe",
            "codec1_miss_ns_per_probe",
            "codec2_miss_ns_per_probe",
        ]
        if schema == "current":
            warm_metrics.extend(
                [
                    "codec1_hit_cpu_ns_per_probe",
                    "codec2_hit_cpu_ns_per_probe",
                    "codec1_miss_cpu_ns_per_probe",
                    "codec2_miss_cpu_ns_per_probe",
                ]
            )
        for metric in warm_metrics:
            m = _require_dict(w, metric, f"{lctx}.inpage_decode")
            _require_num_samples(m, "samples", expected_inpage_rounds, f"{lctx}.inpage_decode.{metric}")

        o = _require_dict(lay, "os_cold_probe", lctx)
        _validate_cold_probe_section(
            o, expected_cold_rounds, f"{lctx}.os_cold_probe", schema=schema
        )
        if schema == "current":
            e2e = _require_dict(lay, "end_to_end", lctx)
            _validate_cold_probe_section(
                e2e, expected_cold_rounds, f"{lctx}.end_to_end", schema=schema
            )
    _check_exact_keys(names, COLD_PROBE_LAYOUTS, f"{ctx}.layouts")


def validate_rich_activation_cpu(
    path,
    expected_repeats=5,
    *,
    schema="current",
    expected_arch=None,
    expected_edge_sha256=None,
):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    _check_edge_sha_arg(expected_edge_sha256)
    ctx = str(path)
    text = Path(path).read_text()
    _validate_libtest_header(text, "rich_activation_cpu", ctx)
    obj = _extract_single_summary(
        text, "rich_activation_cpu", "RICH_ACTIVATION_SUMMARY", "rich_activation_cpu", ctx
    )
    meta = _check_machine_arch(obj, expected_arch, ctx)
    _check_edge_prod_sha256(meta, expected_edge_sha256, ctx, schema=schema)
    reps = _require_int(obj, "repeats", ctx, min_val=1)
    if reps != expected_repeats:
        raise ValidationError(f"{ctx}: expected repeats={expected_repeats}, got {reps}")
    results = _require_list(obj, "results", ctx)
    pairs = []
    for idx, r in enumerate(results):
        if (
            not isinstance(r, dict)
            or not isinstance(r.get("fixture"), str)
            or not isinstance(r.get("update_kind"), str)
        ):
            raise ValidationError(f"{ctx}: results[{idx}] missing fixture/update_kind")
        pair = (r["fixture"], r["update_kind"])
        pairs.append(pair)
        rctx = f"{ctx}:result[{pair[0]}/{pair[1]}]"
        _require_int(r, "rich_rules", rctx, min_val=1)
        _require_int(r, "rich_json_bytes", rctx, min_val=1)
        _require_int(r, "rich_charged_bytes", rctx, min_val=1)
        _require_num(r, "charged_to_json_ratio", rctx, gt_zero=True)
        _require_num_samples(r, "standalone_parse_wall_ms_samples", 15, rctx, gt_zero=True)
        _require_num(r, "standalone_parse_wall_ms_median", rctx, gt_zero=True)
        _require_num_samples(r, "activation_wall_ms_samples", expected_repeats, rctx, gt_zero=True)
        _require_num(r, "activation_wall_ms_median", rctx, gt_zero=True)
        _require_num_samples(r, "activation_cpu_ms_samples", expected_repeats, rctx)
        _require_num(r, "parse_pct_of_activation_wall", rctx, min_val=0)
        if schema == "current":
            _require_str(r, "cpu_clock", rctx, exact="clock_getcpuclockid")
            _require_num_samples(
                r, "activation_sched_cpu_ms_samples", expected_repeats, rctx, gt_zero=True
            )
            _require_num(r, "standalone_parse_sched_cpu_ms_median", rctx, gt_zero=True)
            _require_num(r, "activation_sched_cpu_ms_median", rctx, gt_zero=True)
            _require_num(r, "parse_pct_of_activation_sched_cpu", rctx, min_val=0)
        else:
            sched_samples = _require_list(r, "activation_sched_cpu_ms_samples", rctx)
            if sched_samples:
                _require_num_samples(r, "activation_sched_cpu_ms_samples", expected_repeats, rctx)
                _require_num(r, "standalone_parse_sched_cpu_ms_median", rctx, gt_zero=True)
                _require_num(r, "activation_sched_cpu_ms_median", rctx, gt_zero=True)
                _require_num(r, "parse_pct_of_activation_sched_cpu", rctx, min_val=0)
    _check_exact_keys(pairs, RICH_ACTIVATION_PAIRS, f"{ctx}.results")


def validate_heap_verify(path, *, schema="current", expected_arch=None):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    ctx = str(path)
    text = Path(path).read_text()
    _validate_libtest_header(text, "verify_layers_batches_and_reserve", ctx)
    obj = _extract_single_summary(
        text,
        "verify_layers_batches_and_reserve",
        "HEAP_VERIFY_SUMMARY",
        "layer_batch_reserve_verification",
        ctx,
    )
    _check_machine_arch(obj, expected_arch, ctx)
    cases = _require_list(obj, "cases", ctx)
    names = []
    for idx, c in enumerate(cases):
        if not isinstance(c, dict) or not isinstance(c.get("case"), str):
            raise ValidationError(f"{ctx}: cases[{idx}] missing string 'case'")
        cname = c["case"]
        names.append(cname)
        cctx = f"{ctx}:case[{cname}]"

        budget_mib = _require_int(c, "budget_mib", cctx, min_val=24)
        fixed_b = HEAP_FIXED_BUDGETS.get(cname)
        if fixed_b is not None and budget_mib != fixed_b:
            raise ValidationError(f"{cctx}: expected budget_mib={fixed_b}, got {budget_mib}")
        expected_reserve = _expected_reserve_bytes(budget_mib)
        batch_reserve = _require_int(c, "batch_reserve_bytes", cctx, exact=expected_reserve)
        plan_reserve = _require_int(c, "plan_reserve_bytes", cctx, exact=expected_reserve)
        _require_bool(c, "plan_all_at_once", cctx, exact=False)
        plan_start = _require_int(c, "plan_start_bytes", cctx, min_val=1)
        _require_int(c, "plan_steady_bytes", cctx, min_val=1)
        max_plan_delta = _require_int(c, "max_planned_batch_delta_bytes", cctx, min_val=0)
        max_plan_peak = _require_int(c, "max_planned_batch_peak_bytes", cctx, min_val=0)
        plan_peak_above_start = _require_int(
            c, "plan_peak_above_activation_start_bytes", cctx, min_val=0
        )

        batches = _require_int(c, "batches_count", cctx, min_val=2)
        _require_int(c, "publications_observed", cctx, exact=batches)
        step_counts = _require_int_samples(c, "batch_step_counts", batches, cctx, min_val=1)
        has_join = _require_bool(c, "has_multi_step_joining_batch", cctx)
        if has_join != any(n > 1 for n in step_counts):
            raise ValidationError(
                f"{cctx}: has_multi_step_joining_batch={has_join} disagrees with batch_step_counts={step_counts}"
            )
        divs = _require_list(c, "divergences", cctx)
        if divs:
            raise ValidationError(f"{cctx}: unexpected divergences: {divs!r}")
        max_layer_obs = _require_int(c, "max_layer_bytes_observed", cctx, min_val=1)
        max_trans_obs = _require_int(c, "max_transition_heads_observed", cctx, min_val=2)
        max_pub_target = _require_int(c, "max_published_target_accounted_bytes", cctx, min_val=1)
        witness_any_blocked = _require_bool(c, "witness_false_blocked_any_pub", cctx)
        if witness_any_blocked:
            raise ValidationError(f"{cctx}: witness_false_blocked_any_pub is True")

        start_heap = _require_int(c, "start_live_heap_bytes", cctx)
        peak_heap = _require_int(c, "peak_live_heap_bytes", cctx)
        delta_heap = _require_int(c, "delta_live_heap_bytes", cctx, min_val=0)
        excess_heap = _require_int(c, "excess_live_heap_vs_activation_plan_peak_bytes", cctx)
        covers_heap = _require_bool(c, "reserve_covers_activation_live_heap_excess", cctx)
        if schema == "current":
            if peak_heap < start_heap:
                raise ValidationError(
                    f"{cctx}: peak_live_heap_bytes ({peak_heap}) < start_live_heap_bytes ({start_heap})"
                )
            if delta_heap != max(0, peak_heap - start_heap):
                raise ValidationError(
                    f"{cctx}: delta_live_heap_bytes ({delta_heap}) != max(0, peak - start)"
                )
            if excess_heap != delta_heap - plan_peak_above_start:
                raise ValidationError(
                    f"{cctx}: excess_live_heap ({excess_heap}) != delta_heap - plan_peak_above_start"
                )
            if covers_heap != (excess_heap <= plan_reserve):
                raise ValidationError(
                    f"{cctx}: reserve_covers_activation_live_heap_excess ({covers_heap}) inconsistent with excess={excess_heap} reserve={plan_reserve}"
                )

        start_rss = _require_int(c, "start_rss_kib", cctx, min_val=1)
        peak_rss = _require_int(c, "peak_rss_kib", cctx, min_val=start_rss)
        delta_rss = _require_int(c, "delta_rss_bytes", cctx, exact=(peak_rss - start_rss) * 1024)
        excess_rss = _require_int(c, "excess_rss_vs_activation_plan_peak_bytes", cctx)
        if excess_rss != delta_rss - plan_peak_above_start:
            raise ValidationError(
                f"{cctx}: excess_rss_vs_activation_plan_peak_bytes ({excess_rss}) != delta_rss - plan_peak_above_start"
            )

        per_batch = _require_list(c, "per_batch_observations", cctx)
        if len(per_batch) != batches:
            raise ValidationError(
                f"{cctx}: per_batch_observations len ({len(per_batch)}) != batches_count ({batches})"
            )

        # Track per-batch observations to recompute and cross-check every case-level aggregate,
        # boundary continuity, and activation-vs-batch reconciliation.
        recomp_p_deltas = []
        recomp_p_peaks = []
        recomp_layers = []
        recomp_trans = []
        recomp_target_mems = []
        recomp_witness_blocked = []
        recomp_all_heap_exc = []
        recomp_all_rss_b_exc = []
        recomp_all_rss_m_exc = []
        recomp_join_heap_exc = []
        recomp_join_heap_cov = []
        recomp_join_rss_b_exc = []
        recomp_join_rss_m_exc = []
        recomp_join_hwm = []
        recomp_all_hwm = []
        recomp_batch_heap_peaks = []
        recomp_batch_rss_maxes = []
        prev_p_end = None
        prev_pub_end_h = None

        for bi, b in enumerate(per_batch):
            bctx = f"{cctx}.per_batch_observations[{bi}]"
            if not isinstance(b, dict):
                raise ValidationError(f"{bctx}: per_batch_observations entry must be an object")
            _require_int(b, "batch_index", bctx, exact=bi)
            if schema == "current":
                steps = _require_int(b, "steps", bctx, exact=step_counts[bi])
                is_join = _require_bool(b, "is_joining_batch", bctx, exact=(steps >= 2))
                snames = _require_list(b, "step_names", bctx)
                if len(snames) != steps or any(not isinstance(s, str) or not s for s in snames):
                    raise ValidationError(f"{bctx}: step_names must have {steps} non-empty strings")
                p_start = _require_int(b, "planned_start", bctx, min_val=0)
                p_peak = _require_int(b, "planned_peak", bctx, min_val=p_start)
                p_end = _require_int(b, "planned_end", bctx, min_val=0)
                if p_end > p_peak:
                    raise ValidationError(
                        f"{bctx}: planned_end ({p_end}) exceeds planned_peak ({p_peak})"
                    )
                if bi == 0:
                    if p_start > plan_start:
                        raise ValidationError(
                            f"{bctx}: planned_start ({p_start}) exceeds plan_start_bytes ({plan_start})"
                        )
                elif p_start > prev_p_end:
                    raise ValidationError(
                        f"{bctx}: planned_start ({p_start}) exceeds prior batch planned_end ({prev_p_end})"
                    )
                prev_p_end = p_end
                p_delta = _require_int(b, "planned_batch_delta", bctx, exact=p_peak - p_start)
                _require_int(
                    b,
                    "planned_peak_above_activation_start",
                    bctx,
                    exact=max(0, p_peak - plan_start),
                )
                p_rev_peak = _require_opt_int(b, "planned_revert_peak", bctx, min_val=0)
                if p_rev_peak is not None and p_rev_peak < U64_MAX and p_rev_peak < p_end:
                    raise ValidationError(
                        f"{bctx}: finite planned_revert_peak ({p_rev_peak}) < planned_end ({p_end})"
                    )
                obs_acc = _require_int(b, "obs_total_accounted_bytes", bctx, min_val=0)
                _require_int(
                    b,
                    "obs_total_accounted_minus_planned_end",
                    bctx,
                    exact=obs_acc - p_end,
                )
                obs_target = _require_int(b, "obs_target_bundle_bytes", bctx, min_val=0)
                obs_layer = _require_int(b, "obs_layer_bytes", bctx, min_val=0)
                obs_trans = _require_int(b, "obs_transition_heads", bctx, min_val=0)
                wb = _require_bool(b, "witness_blocked", bctx)
                if cname.startswith("hagezi_") and wb:
                    raise ValidationError(f"{bctx}: hagezi case has witness_blocked=True")
                b_start_h = _require_int(b, "boundary_start_heap_bytes", bctx)
                b_min_h = _require_int(b, "batch_min_heap_bytes", bctx)
                b_peak_h = _require_int(b, "batch_peak_heap_bytes", bctx)
                b_end_h = _require_int(b, "pub_end_heap_bytes", bctx)
                if bi == 0:
                    if b_start_h != start_heap:
                        raise ValidationError(
                            f"{bctx}: boundary_start_heap_bytes ({b_start_h}) != "
                            f"start_live_heap_bytes ({start_heap})"
                        )
                elif b_start_h != prev_pub_end_h:
                    raise ValidationError(
                        f"{bctx}: boundary_start_heap_bytes ({b_start_h}) != "
                        f"prior batch pub_end_heap_bytes ({prev_pub_end_h})"
                    )
                prev_pub_end_h = b_end_h
                if not (b_min_h <= b_start_h <= b_peak_h):
                    raise ValidationError(
                        f"{bctx}: heap start ordering violated "
                        f"(min={b_min_h}, start={b_start_h}, peak={b_peak_h})"
                    )
                if not (b_min_h <= b_end_h <= b_peak_h):
                    raise ValidationError(
                        f"{bctx}: heap end ordering violated "
                        f"(min={b_min_h}, end={b_end_h}, peak={b_peak_h})"
                    )
                h_delta_b = _require_int(
                    b,
                    "batch_heap_delta_from_boundary_bytes",
                    bctx,
                    exact=max(0, b_peak_h - b_start_h),
                )
                h_delta_m = _require_int(b, "batch_heap_delta_from_min_bytes", bctx, min_val=0)
                min_causal_h_rise = max(0, b_peak_h - b_start_h, b_end_h - b_min_h)
                if h_delta_m < min_causal_h_rise or h_delta_m > b_peak_h - b_min_h:
                    raise ValidationError(
                        f"{bctx}: batch_heap_delta_from_min_bytes ({h_delta_m}) outside causal "
                        f"bounds [{min_causal_h_rise}, {b_peak_h - b_min_h}]"
                    )
                _require_int(
                    b,
                    "batch_heap_excess_vs_planned_delta_from_boundary_bytes",
                    bctx,
                    exact=h_delta_b - p_delta,
                )
                h_exc_m = _require_int(
                    b,
                    "batch_heap_excess_vs_planned_delta_from_min_bytes",
                    bctx,
                    exact=h_delta_m - p_delta,
                )
                h_cov_m = _require_bool(
                    b,
                    "reserve_covers_batch_heap_excess_from_min",
                    bctx,
                    exact=(h_exc_m <= batch_reserve),
                )
                b_start_r = _require_int(b, "boundary_start_rss_kib", bctx, min_val=1)
                b_min_r = _require_int(b, "batch_min_rss_sampled_kib", bctx, min_val=1)
                b_peak_r = _require_int(b, "batch_peak_rss_kib", bctx, min_val=b_min_r)
                b_end_r = _require_int(b, "pub_end_rss_kib", bctx, min_val=1)
                if bi == 0 and b_start_r != start_rss:
                    raise ValidationError(
                        f"{bctx}: boundary_start_rss_kib ({b_start_r}) != start_rss_kib ({start_rss})"
                    )
                if not (b_min_r <= b_start_r <= b_peak_r):
                    raise ValidationError(
                        f"{bctx}: RSS start ordering violated "
                        f"(min={b_min_r}, start={b_start_r}, peak={b_peak_r})"
                    )
                if not (b_min_r <= b_end_r <= b_peak_r):
                    raise ValidationError(
                        f"{bctx}: RSS end ordering violated "
                        f"(min={b_min_r}, end={b_end_r}, peak={b_peak_r})"
                    )
                b_hwm = _require_bool(b, "batch_rss_vm_hwm_backed", bctx)
                _require_str(
                    b,
                    "batch_rss_from_boundary_measurement_kind",
                    bctx,
                    exact=(
                        "proc_status_vm_hwm_and_500us_observed"
                        if b_hwm
                        else "proc_status_500us_sampled_observed"
                    ),
                )
                _require_str(
                    b,
                    "batch_rss_from_min_measurement_kind",
                    bctx,
                    exact="proc_status_500us_sampled_observed",
                )
                r_delta_b = _require_int(
                    b,
                    "batch_rss_delta_from_boundary_bytes",
                    bctx,
                    exact=max(0, b_peak_r - b_start_r) * 1024,
                )
                r_delta_m = _require_int(b, "batch_rss_delta_from_min_observed_bytes", bctx, min_val=0)
                if r_delta_m % 1024 != 0:
                    raise ValidationError(
                        f"{bctx}: batch_rss_delta_from_min_observed_bytes ({r_delta_m}) must be a multiple of 1024"
                    )
                min_causal_r_rise = max(0, b_peak_r - b_start_r, b_end_r - b_min_r) * 1024
                max_r_rise = (b_peak_r - b_min_r) * 1024
                if r_delta_m < min_causal_r_rise or r_delta_m > max_r_rise:
                    raise ValidationError(
                        f"{bctx}: batch_rss_delta_from_min_observed_bytes ({r_delta_m}) outside "
                        f"causal bounds [{min_causal_r_rise}, {max_r_rise}]"
                    )
                r_exc_b = _require_int(
                    b,
                    "batch_rss_excess_vs_planned_delta_from_boundary_bytes",
                    bctx,
                    exact=r_delta_b - p_delta,
                )
                r_exc_m = _require_int(
                    b,
                    "batch_rss_excess_vs_planned_delta_from_min_observed_bytes",
                    bctx,
                    exact=r_delta_m - p_delta,
                )
                _require_str(
                    b,
                    "batch_rss_from_boundary_observed_relation_to_reserve",
                    bctx,
                    exact=_expected_rss_relation(r_exc_b, batch_reserve),
                )
                _require_str(
                    b,
                    "batch_rss_from_min_observed_relation_to_reserve",
                    bctx,
                    exact=_expected_rss_relation(r_exc_m, batch_reserve),
                )
                _require_null(b, "reserve_covers_batch_rss_excess_from_boundary", bctx)
                _require_null(b, "reserve_covers_batch_rss_excess_from_min", bctx)

                recomp_p_deltas.append(p_delta)
                recomp_p_peaks.append(p_peak)
                recomp_layers.append(obs_layer)
                recomp_trans.append(obs_trans)
                recomp_target_mems.append(obs_target)
                recomp_witness_blocked.append(wb)
                recomp_all_heap_exc.append(h_exc_m)
                recomp_all_rss_b_exc.append(r_exc_b)
                recomp_all_rss_m_exc.append(r_exc_m)
                recomp_all_hwm.append(b_hwm)
                recomp_batch_heap_peaks.append(b_peak_h)
                recomp_batch_rss_maxes.append(max(b_start_r, b_peak_r, b_end_r))
                if is_join:
                    recomp_join_heap_exc.append(h_exc_m)
                    recomp_join_heap_cov.append(h_cov_m)
                    recomp_join_rss_b_exc.append(r_exc_b)
                    recomp_join_rss_m_exc.append(r_exc_m)
                    recomp_join_hwm.append(b_hwm)

        if schema == "current":
            _require_str(c, "plan_source", cctx, exact="runtime_plan_object")
            _require_str(
                c, "heap_measurement", cctx, exact="linearizable_allocator_exact_rust_live_bytes"
            )
            _require_int(c, "start_total_accounted_bytes", cctx, min_val=1)
            _require_int(c, "end_total_accounted_bytes", cctx, min_val=1)
            _require_int(c, "start_target_accounted_bytes", cctx, min_val=1)
            _require_int(c, "end_target_accounted_bytes", cctx, exact=recomp_target_mems[-1])

            # Reconcile activation-wide peaks against the continuous per-batch timeline (covering
            # leading work in batch 0 through the final commit batch with zero gaps).
            max_batch_heap_peak = max(recomp_batch_heap_peaks)
            if peak_heap != max_batch_heap_peak:
                raise ValidationError(
                    f"{cctx}: peak_live_heap_bytes ({peak_heap}) != max per-batch "
                    f"batch_peak_heap_bytes ({max_batch_heap_peak})"
                )
            max_batch_rss_peak = max(start_rss, max(recomp_batch_rss_maxes))
            if peak_rss < max_batch_rss_peak:
                raise ValidationError(
                    f"{cctx}: peak_rss_kib ({peak_rss}) < max per-batch RSS ({max_batch_rss_peak})"
                )

            hwm_backed = _require_bool(c, "rss_vm_hwm_window_backed", cctx)
            reset_err = c.get("rss_vm_hwm_reset_error")
            if reset_err is not None and (not isinstance(reset_err, str) or not reset_err.strip()):
                raise ValidationError(
                    f"{cctx}: rss_vm_hwm_reset_error must be null or non-empty string, got {reset_err!r}"
                )
            if hwm_backed:
                if reset_err is not None:
                    raise ValidationError(
                        f"{cctx}: rss_vm_hwm_window_backed=True conflicts with non-null rss_vm_hwm_reset_error"
                    )
                if not all(recomp_all_hwm):
                    raise ValidationError(
                        f"{cctx}: rss_vm_hwm_window_backed=True conflicts with non-HWM-backed batch"
                    )
            else:
                if reset_err is None:
                    raise ValidationError(
                        f"{cctx}: rss_vm_hwm_window_backed=False requires non-empty rss_vm_hwm_reset_error"
                    )
                seen_false = False
                for bi, hwm_ok in enumerate(recomp_all_hwm):
                    if not hwm_ok:
                        seen_false = True
                    elif seen_false:
                        raise ValidationError(
                            f"{cctx}: batch[{bi}] batch_rss_vm_hwm_backed=True after earlier HWM reset failure"
                        )
            expected_kind = (
                "proc_status_vm_hwm_and_500us_observed"
                if hwm_backed
                else "proc_status_500us_sampled_observed"
            )
            _require_str(c, "activation_rss_measurement_kind", cctx, exact=expected_kind)
            _require_str(c, "activation_rss_verdict_note", cctx, exact=RSS_VERDICT_NOTE)
            _require_str(
                c,
                "activation_rss_observed_relation_to_reserve",
                cctx,
                exact=_expected_rss_relation(excess_rss, plan_reserve),
            )
            # Sampled `/proc` RSS MUST NEVER emit a definitive `true` or `false` coverage verdict.
            _require_null(c, "reserve_covers_activation_rss_excess", cctx)
            _require_null(c, "reserve_covers_joining_batch_rss_excess_from_boundary", cctx)
            _require_null(c, "reserve_covers_joining_batch_rss_excess_from_min", cctx)

            # Cross-check ALL case-level aggregates recomputed directly from `per_batch_observations`.
            if max_plan_delta != max(recomp_p_deltas):
                raise ValidationError(
                    f"{cctx}: max_planned_batch_delta_bytes ({max_plan_delta}) != "
                    f"recomputed per-batch max ({max(recomp_p_deltas)})"
                )
            if max_plan_peak != max(recomp_p_peaks):
                raise ValidationError(
                    f"{cctx}: max_planned_batch_peak_bytes ({max_plan_peak}) != "
                    f"recomputed per-batch max ({max(recomp_p_peaks)})"
                )
            if plan_peak_above_start != max(0, max_plan_peak - plan_start):
                raise ValidationError(
                    f"{cctx}: plan_peak_above_activation_start_bytes ({plan_peak_above_start}) != "
                    f"max(0, max_plan_peak - plan_start) ({max(0, max_plan_peak - plan_start)})"
                )
            if max_layer_obs != max(recomp_layers):
                raise ValidationError(
                    f"{cctx}: max_layer_bytes_observed ({max_layer_obs}) != "
                    f"recomputed per-batch max ({max(recomp_layers)})"
                )
            if max_trans_obs != max(recomp_trans):
                raise ValidationError(
                    f"{cctx}: max_transition_heads_observed ({max_trans_obs}) != "
                    f"recomputed per-batch max ({max(recomp_trans)})"
                )
            if max_pub_target != max(recomp_target_mems):
                raise ValidationError(
                    f"{cctx}: max_published_target_accounted_bytes ({max_pub_target}) != "
                    f"recomputed per-batch max ({max(recomp_target_mems)})"
                )
            if witness_any_blocked != any(recomp_witness_blocked):
                raise ValidationError(
                    f"{cctx}: witness_false_blocked_any_pub disagrees with per-batch observations"
                )

            _require_int(
                c,
                "max_all_batch_heap_excess_from_min_bytes",
                cctx,
                exact=max(recomp_all_heap_exc),
            )
            _require_int(
                c,
                "max_all_batch_rss_excess_from_boundary_bytes",
                cctx,
                exact=max(recomp_all_rss_b_exc),
            )
            _require_int(
                c,
                "max_all_batch_rss_excess_from_min_observed_bytes",
                cctx,
                exact=max(recomp_all_rss_m_exc),
            )
            if has_join:
                recomp_mj_heap = max(recomp_join_heap_exc)
                recomp_mj_rss_b = max(recomp_join_rss_b_exc)
                recomp_mj_rss_m = max(recomp_join_rss_m_exc)
                _require_bool(
                    c, "joining_batches_all_rss_hwm_backed", cctx, exact=all(recomp_join_hwm)
                )
                _require_int(
                    c,
                    "max_joining_batch_heap_excess_from_min_bytes",
                    cctx,
                    exact=recomp_mj_heap,
                )
                expected_join_cov = recomp_mj_heap <= plan_reserve
                if expected_join_cov != all(recomp_join_heap_cov):
                    raise ValidationError(
                        f"{cctx}: per-batch joining reserve verdicts inconsistent with largest joining batch"
                    )
                _require_bool(
                    c,
                    "reserve_covers_joining_batch_heap_excess",
                    cctx,
                    exact=expected_join_cov,
                )
                _require_int(
                    c,
                    "max_joining_batch_rss_excess_from_boundary_bytes",
                    cctx,
                    exact=recomp_mj_rss_b,
                )
                _require_int(
                    c,
                    "max_joining_batch_rss_excess_from_min_observed_bytes",
                    cctx,
                    exact=recomp_mj_rss_m,
                )
                _require_str(
                    c,
                    "joining_batch_rss_from_boundary_observed_relation_to_reserve",
                    cctx,
                    exact=_expected_rss_relation(recomp_mj_rss_b, plan_reserve),
                )
                _require_str(
                    c,
                    "joining_batch_rss_from_min_observed_relation_to_reserve",
                    cctx,
                    exact=_expected_rss_relation(recomp_mj_rss_m, plan_reserve),
                )
            else:
                _require_bool(c, "joining_batches_all_rss_hwm_backed", cctx, exact=False)
                _require_null(c, "max_joining_batch_heap_excess_from_min_bytes", cctx)
                _require_null(c, "reserve_covers_joining_batch_heap_excess", cctx)
                _require_null(c, "max_joining_batch_rss_excess_from_boundary_bytes", cctx)
                _require_null(c, "max_joining_batch_rss_excess_from_min_observed_bytes", cctx)
                _require_null(c, "joining_batch_rss_from_boundary_observed_relation_to_reserve", cctx)
                _require_null(c, "joining_batch_rss_from_min_observed_relation_to_reserve", cctx)
        else:
            rss_cov = c.get("reserve_covers_activation_rss_excess")
            if rss_cov is not None and not isinstance(rss_cov, bool):
                raise ValidationError(
                    f"{cctx}: reserve_covers_activation_rss_excess must be bool or null, got {rss_cov!r}"
                )
    _check_exact_keys(names, HEAP_VERIFY_CASES, f"{ctx}.cases")


def validate_revert_verify(path, *, schema="current", expected_arch=None):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    ctx = str(path)
    text = Path(path).read_text()
    _validate_libtest_header(text, "verify_revert_publications", ctx)
    obj = _extract_single_summary(
        text,
        "verify_revert_publications",
        "REVERT_VERIFY_SUMMARY",
        "revert_publications_verification",
        ctx,
    )
    _check_machine_arch(obj, expected_arch, ctx)
    cases = _require_list(obj, "cases", ctx)
    names = []
    for idx, c in enumerate(cases):
        if not isinstance(c, dict) or not isinstance(c.get("case"), str):
            raise ValidationError(f"{ctx}: cases[{idx}] missing string 'case'")
        cname = c["case"]
        names.append(cname)
        cctx = f"{ctx}:case[{cname}]"
        if cname in REVERT_CASE_SPECS:
            exp_bundle, exp_mode, exp_budget = REVERT_CASE_SPECS[cname]
            _require_str(c, "bundle", cctx, exact=exp_bundle)
            _require_str(c, "mode", cctx, exact=exp_mode)
            budget_mib = _require_int(c, "budget_mib", cctx, min_val=24)
            if exp_budget is not None and budget_mib != exp_budget:
                raise ValidationError(f"{cctx}: expected budget_mib={exp_budget}, got {budget_mib}")
        else:
            budget_mib = _require_int(c, "budget_mib", cctx, min_val=24)

        plan_start = _require_int(c, "plan_start_bytes", cctx, min_val=1)
        fwd = _require_int(c, "forward_batches_published", cctx, min_val=2)
        rev = _require_int(c, "revert_batches_published", cctx, min_val=1)
        _require_int(c, "unconditional_old_object_fetches", cctx, exact=0)
        _require_int(c, "reverts_completed", cctx, min_val=1)
        _require_num(c, "reverting_ms", cctx, min_val=0)
        pb = c.get("planned_batches")
        if isinstance(pb, list):
            if len(pb) < 2:
                raise ValidationError(f"{cctx}: planned_batches has fewer than 2 batches")
            if "fail_batch_index" in c or schema == "current":
                fbi = _require_int(c, "fail_batch_index", cctx, min_val=0)
                if fbi >= len(pb):
                    raise ValidationError(
                        f"{cctx}: fail_batch_index ({fbi}) out of range for {len(pb)} batches"
                    )
        elif schema == "legacy-archive" and _is_int(pb):
            if pb < 2:
                raise ValidationError(f"{cctx}: planned_batches must be >= 2, got {pb}")
        else:
            raise ValidationError(f"{cctx}: missing or invalid 'planned_batches' list")

        if schema == "current":
            _require_str(c, "plan_source", cctx, exact="runtime_plan_object")
            _require_int(c, "plan_reserve_bytes", cctx, exact=_expected_reserve_bytes(budget_mib))
            _require_int(c, "tuned_fail_batch_index", cctx, min_val=0)
            _require_int(c, "fail_shard_num", cctx, min_val=0)
            _require_int(c, "old_companion_heads_checked", cctx, min_val=1)
            _require_int(c, "failed_blob_404_gets", cctx, min_val=1)
            _require_int(c, "target_new_blobs_200_distinct", cctx, min_val=0)
            _require_int(c, "target_new_blobs_200_total_gets", cctx, min_val=0)
            pubs = _require_int(c, "publications_observed", cctx, exact=fwd + rev)
            ex_ran = _require_list(c, "executed_ran", cctx)
            if len(ex_ran) != pubs:
                raise ValidationError(
                    f"{cctx}: executed_ran len ({len(ex_ran)}) != publications_observed ({pubs})"
                )
            for bi, steps in enumerate(ex_ran):
                if not isinstance(steps, list) or not steps or any(
                    not isinstance(s, str) or not s for s in steps
                ):
                    raise ValidationError(f"{cctx}: executed_ran[{bi}] must be non-empty list of strings")
            recomp_rev = sum(1 for steps in ex_ran if any(s.startswith("revert ") for s in steps))
            recomp_fwd = len(ex_ran) - recomp_rev
            if recomp_fwd != fwd or recomp_rev != rev:
                raise ValidationError(
                    f"{cctx}: executed_ran forward/revert split ({recomp_fwd}/{recomp_rev}) != "
                    f"reported ({fwd}/{rev})"
                )
            _validate_planned_batches(pb, plan_start, len(pb), cctx, require_live_fields=False)
    _check_exact_keys(names, REVERT_CASES, f"{ctx}.cases")


def _validate_live_row(
    row,
    expected_repeats,
    context,
    *,
    schema,
    delta_tight_mib,
    base_tight_mib,
):
    if not isinstance(row, dict) or not isinstance(row.get("variant"), str):
        raise ValidationError(f"{context}: row missing string 'variant'")
    variant = row["variant"]
    rep = _require_int(row, "rep", context, min_val=0)
    if rep >= expected_repeats:
        raise ValidationError(
            f"{context}: rep={rep} out of expected range 0..{expected_repeats - 1}"
        )
    rctx = f"{context}[{variant} rep={rep}]"

    budget_mib = _require_int(row, "bundle_budget_mib", rctx, min_val=24)
    expected_reserve = _expected_reserve_bytes(budget_mib)
    reserve_bytes = _require_int(row, "batch_reserve_bytes", rctx, exact=expected_reserve)
    comp_count = _require_int(row, "companion_count", rctx, min_val=0)
    _require_int(row, "b1_steady_ram_bytes", rctx, min_val=1)
    layered_expected = _require_bool(row, "layered_expected", rctx)
    delta_multi = _require_int(row, "delta_multi_batches_status", rctx, min_val=0)

    min_batches = None
    # Per-variant budget, companion, and layered-mode invariants.
    if variant == "no_update_384":
        if budget_mib != 384 or comp_count != 0 or layered_expected or delta_multi != 0:
            raise ValidationError(
                f"{rctx}: no_update_384 requires budget=384, companion_count=0, layered_expected=False, delta_multi=0"
            )
    elif variant == "delta_fast_384":
        if budget_mib != 384 or comp_count != 0 or layered_expected:
            raise ValidationError(
                f"{rctx}: delta_fast_384 requires budget=384, companion_count=0, layered_expected=False"
            )
        _require_bool(row, "plan_all_at_once", rctx, exact=True)
        min_batches = 1
    elif variant == "no_update_tight":
        if budget_mib != delta_tight_mib or comp_count < 1 or layered_expected or delta_multi != 0:
            raise ValidationError(
                f"{rctx}: no_update_tight requires budget={delta_tight_mib}, companion_count>=1, layered_expected=False, delta_multi=0"
            )
    elif variant == "delta_layered_tight":
        if budget_mib != delta_tight_mib or comp_count < 1 or not layered_expected or delta_multi < 1:
            raise ValidationError(
                f"{rctx}: delta_layered_tight requires budget={delta_tight_mib}, companion_count>=1, layered_expected=True, delta_multi>=1"
            )
        _require_bool(row, "plan_all_at_once", rctx, exact=False)
        min_batches = 2
    elif variant == "base_layered_tight":
        if budget_mib != base_tight_mib or comp_count < 1 or not layered_expected or delta_multi < 1:
            raise ValidationError(
                f"{rctx}: base_layered_tight requires budget={base_tight_mib}, companion_count>=1, layered_expected=True, delta_multi>=1"
            )
        _require_bool(row, "plan_all_at_once", rctx, exact=False)
        min_batches = 2
    elif variant == "no_update_128_companions":
        if budget_mib != 128 or comp_count < 1 or layered_expected or delta_multi != 0:
            raise ValidationError(
                f"{rctx}: no_update_128_companions requires budget=128, companion_count>=1, layered_expected=False, delta_multi=0"
            )
    elif variant == "delta_layered_128_companions":
        if budget_mib != 128 or comp_count < 1 or not layered_expected or delta_multi < 1:
            raise ValidationError(
                f"{rctx}: delta_layered_128_companions requires budget=128, companion_count>=1, layered_expected=True, delta_multi>=1"
            )
        _require_bool(row, "plan_all_at_once", rctx, exact=False)
        min_batches = 2
    elif variant == "no_update_384_companions":
        if budget_mib != 384 or comp_count < 1 or layered_expected or delta_multi != 0:
            raise ValidationError(
                f"{rctx}: no_update_384_companions requires budget=384, companion_count>=1, layered_expected=False, delta_multi=0"
            )
    elif variant == "delta_layered_384_companions":
        if budget_mib != 384 or comp_count < 1 or not layered_expected or delta_multi < 1:
            raise ValidationError(
                f"{rctx}: delta_layered_384_companions requires budget=384, companion_count>=1, layered_expected=True, delta_multi>=1"
            )
        _require_bool(row, "plan_all_at_once", rctx, exact=False)
        min_batches = 2

    start_rss = _require_int(row, "activation_start_rss_kib", rctx, min_val=1)
    peak_rss = _require_int(row, "peak_rss_kib", rctx, min_val=start_rss)
    delta_rss_kib = _require_int(row, "delta_rss_kib", rctx, exact=peak_rss - start_rss)
    delta_rss_bytes = _require_int(row, "delta_rss_bytes", rctx, exact=delta_rss_kib * 1024)
    _require_num(row, "update_ms", rctx, gt_zero=True)
    _require_int(row, "window_samples", rctx, min_val=1)
    # `window_p99_us` is directly consumed by summarise.py and must be finite >= 0 (never null).
    _require_num(row, "window_p99_us", rctx, min_val=0)
    _require_num(row, "all_dns_p99_us", rctx, min_val=0)
    _require_num(row, "sender_lag_p99_us", rctx, min_val=0)
    _require_int(row, "edge_write_bytes", rctx, min_val=0)
    _require_bool(row, "contended_gt_025_cores", rctx)
    _require_num(row, "window_cpu_ms", rctx, min_val=0)
    _require_num(row, "foreign_cpu_cores", rctx, min_val=0)
    _require_num(row, "steal_cpu_cores", rctx, min_val=0)

    if schema == "current":
        pos = _require_int(row, "position", rctx, min_val=0)
        if pos >= len(LIVE_VARIANTS):
            raise ValidationError(f"{rctx}: position={pos} out of range 0..{len(LIVE_VARIANTS) - 1}")
        _require_int(row, "initial_rss_kib", rctx, min_val=1)
        status_after = _require_dict(row, "status_after", rctx)
        _require_dict(status_after, "activations", f"{rctx}.status_after")
        _require_str(row, "window_cpu_clock", rctx, exact="clock_getcpuclockid")
        _require_num(row, "window_sched_cpu_ms", rctx, gt_zero=True)
        _require_str(row, "rss_measurement_kind", rctx, exact="proc_status_1ms_sampled_observed")
        _require_str(row, "rss_verdict_note", rctx, exact=RSS_VERDICT_NOTE)
        # 1 ms `/proc/<pid>/status` polling MUST NOT emit a definitive `true` or `false` verdict.
        _require_null(row, "reserve_covers_activation_rss_excess", rctx)

        if variant in LIVE_UPDATE_VARIANTS:
            plan_start = _require_int(row, "plan_start_bytes", rctx, min_val=1)
            _require_int(row, "plan_steady_bytes", rctx, min_val=1)
            plan_batches_count = _require_int(row, "plan_batches_count", rctx, min_val=min_batches)
            step_counts = _require_int_samples(
                row, "plan_batch_step_counts", plan_batches_count, rctx, min_val=1
            )
            _require_bool(
                row,
                "has_multi_step_joining_batch",
                rctx,
                exact=any(c > 1 for c in step_counts),
            )
            max_plan_delta = _require_int(row, "max_planned_batch_delta_bytes", rctx, min_val=0)
            max_plan_peak = _require_int(row, "max_planned_batch_peak_bytes", rctx, min_val=plan_start)
            plan_peak_above_start = _require_int(
                row, "plan_peak_above_activation_start_bytes", rctx, min_val=0
            )
            _validate_planned_batches(
                row.get("planned_batches"),
                plan_start,
                plan_batches_count,
                rctx,
                require_live_fields=True,
                step_counts=step_counts,
                max_delta=max_plan_delta,
                max_peak=max_plan_peak,
                plan_peak_above_start=plan_peak_above_start,
            )
            excess = _require_int(
                row,
                "excess_rss_vs_activation_plan_peak_bytes",
                rctx,
                exact=delta_rss_bytes - plan_peak_above_start,
            )
            _require_str(
                row,
                "rss_observed_relation_to_reserve",
                rctx,
                exact=_expected_rss_relation(excess, reserve_bytes),
            )
        elif variant in LIVE_CONTROL_VARIANTS:
            for null_key in (
                "plan_start_bytes",
                "plan_steady_bytes",
                "plan_all_at_once",
                "plan_batches_count",
                "plan_batch_step_counts",
                "has_multi_step_joining_batch",
                "max_planned_batch_delta_bytes",
                "max_planned_batch_peak_bytes",
                "plan_peak_above_activation_start_bytes",
                "planned_batches",
                "excess_rss_vs_activation_plan_peak_bytes",
                "rss_observed_relation_to_reserve",
            ):
                _require_null(row, null_key, rctx)
    else:
        if variant in LIVE_UPDATE_VARIANTS:
            _require_int(row, "plan_batches_count", rctx, min_val=min_batches)
        sched = row.get("window_sched_cpu_ms")
        if sched is not None and (not _is_num(sched) or sched < 0):
            raise ValidationError(f"{rctx}: invalid window_sched_cpu_ms={sched!r}")
        cov = row.get("reserve_covers_activation_rss_excess")
        if variant in LIVE_UPDATE_VARIANTS:
            if cov is not None and not isinstance(cov, bool):
                raise ValidationError(
                    f"{rctx}: update variant reserve_covers_activation_rss_excess must be bool or null"
                )
            _require_int(row, "excess_rss_vs_activation_plan_peak_bytes", rctx)
        elif variant in LIVE_CONTROL_VARIANTS:
            _require_null(row, "reserve_covers_activation_rss_excess", rctx)
            _require_null(row, "plan_all_at_once", rctx)
    return (variant, rep)


def validate_live_window(
    path,
    expected_repeats=5,
    *,
    schema="current",
    expected_arch=None,
    expected_edge_sha256=None,
):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    _check_edge_sha_arg(expected_edge_sha256)
    ctx = str(path)
    text = Path(path).read_text()
    _validate_libtest_header(text, "live_window", ctx)
    stream_rows = _extract_tagged_objects(text, "live_window", "LIVE_ROW", ctx)
    summary = _extract_single_summary(
        text, "live_window", "LIVE_SUMMARY", "live_update_window", ctx
    )
    meta = _check_machine_arch(summary, expected_arch, ctx)
    _check_edge_prod_sha256(meta, expected_edge_sha256, ctx, schema=schema)
    reps = _require_int(summary, "repeats", ctx, min_val=1)
    if reps != expected_repeats:
        raise ValidationError(f"{ctx}: expected repeats={expected_repeats}, got {reps}")
    delta_tight_mib = _require_int(summary, "delta_tight_budget_mib", ctx, min_val=24)
    base_tight_mib = _require_int(summary, "base_tight_budget_mib", ctx, min_val=24)
    summary_rows = _require_list(summary, "rows", ctx)

    expected_pairs = tuple(
        (variant, rep) for variant in LIVE_VARIANTS for rep in range(expected_repeats)
    )
    stream_pairs = [
        _validate_live_row(
            r,
            expected_repeats,
            f"{ctx}:LIVE_ROW[{i}]",
            schema=schema,
            delta_tight_mib=delta_tight_mib,
            base_tight_mib=base_tight_mib,
        )
        for i, r in enumerate(stream_rows)
    ]
    summary_pairs = [
        _validate_live_row(
            r,
            expected_repeats,
            f"{ctx}:LIVE_SUMMARY.rows[{i}]",
            schema=schema,
            delta_tight_mib=delta_tight_mib,
            base_tight_mib=base_tight_mib,
        )
        for i, r in enumerate(summary_rows)
    ]
    _check_exact_keys(stream_pairs, expected_pairs, f"{ctx}.LIVE_ROW")
    _check_exact_keys(summary_pairs, expected_pairs, f"{ctx}.LIVE_SUMMARY.rows")
    _check_stream_equals_summary(stream_rows, summary_rows, "LIVE_ROW", "LIVE_SUMMARY.rows", ctx)

    # Cross-row consistency: every repeat of a variant has the same budget & companion_count,
    # and paired control/update variants share identical companion_count & budget.
    by_variant = {}
    for r in summary_rows:
        by_variant.setdefault(r["variant"], []).append(r)
    for variant, rows in by_variant.items():
        budgets = {r["bundle_budget_mib"] for r in rows}
        comps = {r["companion_count"] for r in rows}
        if len(budgets) != 1 or len(comps) != 1:
            raise ValidationError(
                f"{ctx}: variant {variant!r} has inconsistent budget/companion_count across repeats "
                f"(budgets={sorted(budgets)}, companions={sorted(comps)})"
            )
    for ctrl_v, upd_v in LIVE_COMPANION_PAIRS:
        ctrl_r = by_variant[ctrl_v][0]
        upd_r = by_variant[upd_v][0]
        if (
            ctrl_r["bundle_budget_mib"] != upd_r["bundle_budget_mib"]
            or ctrl_r["companion_count"] != upd_r["companion_count"]
        ):
            raise ValidationError(
                f"{ctx}: paired variants {ctrl_v!r} and {upd_v!r} disagree on budget/companions: "
                f"({ctrl_r['bundle_budget_mib']} MiB, {ctrl_r['companion_count']}) vs "
                f"({upd_r['bundle_budget_mib']} MiB, {upd_r['companion_count']})"
            )


def _validate_overrides_revert_case(c, expected_repeats, cctx, *, schema):
    cname = c["case"]
    if cname in REVERT_CASE_SPECS:
        exp_bundle, exp_mode, exp_budget = REVERT_CASE_SPECS[cname]
        _require_str(c, "bundle", cctx, exact=exp_bundle)
        _require_str(c, "mode", cctx, exact=exp_mode)
        budget_mib = _require_int(c, "budget_mib", cctx, min_val=24)
        if exp_budget is not None and budget_mib != exp_budget:
            raise ValidationError(f"{cctx}: expected budget_mib={exp_budget}, got {budget_mib}")
    else:
        budget_mib = _require_int(c, "budget_mib", cctx, min_val=24)

    batches = _require_int(c, "batches_count", cctx, min_val=2)
    plan_start = _require_int(c, "plan_start_bytes", cctx, min_val=1)
    _require_int(c, "plan_reserve_bytes", cctx, exact=_expected_reserve_bytes(budget_mib))
    max_plan_peak = _require_int(c, "max_planned_batch_peak_bytes", cctx, min_val=plan_start)
    max_rev_peak = _require_opt_int(c, "max_planned_revert_peak_bytes", cctx, min_val=1)
    if max_rev_peak is None:
        raise ValidationError(f"{cctx}: max_planned_revert_peak_bytes must be integer >= 1")
    _require_int(c, "layer_ram_bytes", cctx, min_val=0)
    _require_num_samples(c, "status_reverting_ms", expected_repeats, cctx)
    _require_num_samples(c, "attempt_plus_revert_wall_ms", expected_repeats, cctx, gt_zero=True)
    _require_str(c, "store_cache_state", cctx)

    if schema == "current":
        _require_int(c, "old_companion_heads_checked", cctx, min_val=1)
        _require_int(c, "unconditional_old_object_fetches_during_revert", cctx, exact=0)
        _require_int_samples(c, "failed_blob_404_gets", expected_repeats, cctx, min_val=1)
        _require_int_samples(c, "target_new_blobs_200_distinct", expected_repeats, cctx, min_val=1)
        _require_int_samples(c, "target_new_blobs_200_total_gets", expected_repeats, cctx, min_val=1)
        exp_prior = _require_int(c, "prior_batch_new_blobs_expected", cctx, min_val=1)
        _require_int_samples(
            c,
            "prior_batch_new_blobs_200_fetched",
            expected_repeats,
            cctx,
            min_val=exp_prior,
            exact=exp_prior,
        )
        step_counts = _require_int_samples(c, "batch_step_counts", batches, cctx, min_val=1)
        _require_bool(
            c,
            "has_multi_step_joining_batch",
            cctx,
            exact=any(n > 1 for n in step_counts),
        )
        max_plan_delta = _require_int(c, "max_planned_batch_delta_bytes", cctx, min_val=0)
        plan_peak_above_start = _require_int(
            c, "plan_peak_above_activation_start_bytes", cctx, min_val=0
        )
        _validate_planned_batches(
            c.get("planned_batches"),
            plan_start,
            batches,
            cctx,
            require_live_fields=True,
            step_counts=step_counts,
            max_delta=max_plan_delta,
            max_peak=max_plan_peak,
            plan_peak_above_start=plan_peak_above_start,
            max_revert_peak=max_rev_peak,
            check_max_revert_peak=True,
        )
        fbi = _require_int(c, "fail_batch_index", cctx, min_val=0)
        if fbi >= batches:
            raise ValidationError(
                f"{cctx}: fail_batch_index ({fbi}) out of range for {batches} batches"
            )
    else:
        if "unconditional_old_object_fetches_during_revert" in c:
            old_f = c["unconditional_old_object_fetches_during_revert"]
            if isinstance(old_f, list):
                if len(old_f) != expected_repeats or any(x != 0 for x in old_f):
                    raise ValidationError(
                        f"{cctx}: expected {expected_repeats} zero old-object fetch counts, got {old_f!r}"
                    )
            elif not _is_int(old_f) or old_f != 0:
                raise ValidationError(f"{cctx}: expected 0 old-object fetches, got {old_f!r}")


def validate_overrides_revert(
    path,
    expected_repeats=5,
    *,
    schema="current",
    expected_arch=None,
    expected_edge_sha256=None,
):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    _check_edge_sha_arg(expected_edge_sha256)
    ctx = str(path)
    text = Path(path).read_text()
    _validate_libtest_header(text, "overrides_batches_and_revert", ctx)
    stream_cases = _extract_tagged_objects(
        text, "overrides_batches_and_revert", "OVERRIDES_REVERT_CASE", ctx
    )
    obj = _extract_single_summary(
        text,
        "overrides_batches_and_revert",
        "OVERRIDES_REVERT_SUMMARY",
        "overrides_batches_and_revert",
        ctx,
    )
    meta = _check_machine_arch(obj, expected_arch, ctx)
    _check_edge_prod_sha256(meta, expected_edge_sha256, ctx, schema=schema)
    reps = _require_int(obj, "repeats", ctx, min_val=1)
    if reps != expected_repeats:
        raise ValidationError(f"{ctx}: expected repeats={expected_repeats}, got {reps}")
    cases = _require_list(obj, "cases", ctx)
    names = []
    for idx, c in enumerate(cases):
        if not isinstance(c, dict) or not isinstance(c.get("case"), str):
            raise ValidationError(f"{ctx}: cases[{idx}] missing string 'case'")
        cname = c["case"]
        names.append(cname)
        _validate_overrides_revert_case(c, expected_repeats, f"{ctx}:case[{cname}]", schema=schema)
    _check_exact_keys(names, REVERT_CASES, f"{ctx}.cases")
    if schema == "current" or stream_cases:
        _check_stream_equals_summary(
            stream_cases, cases, "OVERRIDES_REVERT_CASE", "OVERRIDES_REVERT_SUMMARY.cases", ctx
        )


def validate_activations_counts(
    path,
    *,
    schema="current",
    expected_arch=None,
    expected_edge_sha256=None,
):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    _check_edge_sha_arg(expected_edge_sha256)
    ctx = str(path)
    text = Path(path).read_text()
    _validate_libtest_header(text, "activations_counts_campaign", ctx)
    obj = _extract_single_summary(
        text,
        "activations_counts_campaign",
        "ACTIVATIONS_COUNTS_SUMMARY",
        "status_activations_counts",
        ctx,
    )
    meta = _check_machine_arch(obj, expected_arch, ctx)
    _check_edge_prod_sha256(meta, expected_edge_sha256, ctx, schema=schema)
    for boot in ("routine_boot", "injected_fault_boot"):
        b = _require_dict(obj, boot, ctx)
        acts = _require_dict(b, "activations", f"{ctx}.{boot}")
        for key in ACTIVATION_COUNTER_KEYS:
            if key not in acts:
                raise ValidationError(f"{ctx}.{boot}.activations: missing key {key!r}")
    if schema == "current":
        r_mode = _require_dict(obj["routine_boot"]["activations"], "by_mode", f"{ctx}.routine_boot")
        _require_int(r_mode, "several", f"{ctx}.routine_boot.by_mode", min_val=1)
        f_acts = obj["injected_fault_boot"]["activations"]
        f_mode = _require_dict(f_acts, "by_mode", f"{ctx}.injected_fault_boot")
        _require_int(f_mode, "refused", f"{ctx}.injected_fault_boot.by_mode", min_val=1)
        _require_int(f_mode, "degraded", f"{ctx}.injected_fault_boot.by_mode", min_val=1)
        f_rev = _require_dict(f_acts, "reverts", f"{ctx}.injected_fault_boot")
        _require_int(f_rev, "completed", f"{ctx}.injected_fault_boot.reverts", min_val=1)


def _validate_edge_prod_features_value(val, ctx):
    s = val.strip()
    if s in ("default_none_verified_no_testkit", "default_none_verified_no_testkit_by_sha256"):
        return
    prefix = "Verified prod features (zero testkit): "
    if not s.startswith(prefix):
        raise ValidationError(f"{ctx}: invalid value for 'edge_prod_features'")
    raw_json = s[len(prefix) :]
    try:
        obj = _loads_strict(raw_json, f"{ctx}:edge_prod_features")
    except ValidationError as exc:
        raise ValidationError(f"{ctx}: invalid value for 'edge_prod_features'") from exc
    if not isinstance(obj, dict) or not obj:
        raise ValidationError(f"{ctx}: invalid value for 'edge_prod_features'")
    for crate_name, feats in obj.items():
        if not isinstance(crate_name, str) or not MACHINE_CRATE_OR_FEAT_RE.match(crate_name):
            raise ValidationError(f"{ctx}: invalid value for 'edge_prod_features'")
        if not isinstance(feats, list):
            raise ValidationError(f"{ctx}: invalid value for 'edge_prod_features'")
        for feat in feats:
            if (
                not isinstance(feat, str)
                or not MACHINE_CRATE_OR_FEAT_RE.match(feat)
                or "testkit" in feat.lower()
            ):
                raise ValidationError(f"{ctx}: invalid value for 'edge_prod_features'")


def _validate_machine_kv_value(key, raw_val, expected_arch, ctx):
    val = raw_val.strip()
    if key == "date_utc":
        if not MACHINE_DATE_UTC_RE.match(val):
            raise ValidationError(f"{ctx}: invalid value for 'date_utc'")
    elif key == "product_sha":
        if not MACHINE_PRODUCT_SHA_RE.match(val):
            raise ValidationError(f"{ctx}: invalid value for 'product_sha'")
    elif key == "uname":
        _check_uname_arch(val, expected_arch, f"{ctx}:uname")
        if not MACHINE_UNAME_RE.match(val):
            raise ValidationError(f"{ctx}: invalid value for 'uname'")
    elif key == "rustc":
        if not MACHINE_RUSTC_RE.match(val):
            raise ValidationError(f"{ctx}: invalid value for 'rustc'")
    elif key == "edge_prod_sha256":
        if not HEX64_RE.match(val):
            raise ValidationError(
                f"{ctx}: edge_prod_sha256 must be a 64-character lowercase hex digest"
            )
    elif key == "edge_prod_features":
        _validate_edge_prod_features_value(val, ctx)
    elif key == "nproc":
        if not MACHINE_POS_INT_RE.match(val):
            raise ValidationError(f"{ctx}: invalid value for 'nproc'")
    elif key == "cgroup_cpu_max":
        if not MACHINE_CGROUP_CPU_MAX_RE.match(val):
            raise ValidationError(f"{ctx}: invalid value for 'cgroup_cpu_max'")
    elif key == "cgroup_memory_max":
        if not MACHINE_CGROUP_MEM_MAX_RE.match(val):
            raise ValidationError(f"{ctx}: invalid value for 'cgroup_memory_max'")
    elif key == "cpu0_governor":
        if not MACHINE_CPU_GOV_RE.match(val):
            raise ValidationError(f"{ctx}: invalid value for 'cpu0_governor'")
    elif key == "cpu0_freq_khz":
        if not MACHINE_CPU_FREQ_RE.match(val):
            raise ValidationError(f"{ctx}: invalid value for 'cpu0_freq_khz'")


def _validate_machine_cpu_colon_line(line, expected_arch, colon_counts, ctx):
    m = MACHINE_CPU_COLON_LINE_RE.match(line)
    if m is None:
        return False
    label = m.group(1)
    val = m.group(2).strip()
    if not val:
        raise ValidationError(f"{ctx}: empty value for '{label}' in machine.txt")
    colon_counts[label] = colon_counts.get(label, 0) + 1
    if label == "Architecture":
        if colon_counts[label] > 1 or val != expected_arch:
            raise ValidationError(f"{ctx}: invalid value for 'Architecture' in machine.txt")
    elif label == "CPU(s)":
        if colon_counts[label] > 1 or not MACHINE_POS_INT_RE.match(val):
            raise ValidationError(f"{ctx}: invalid value for 'CPU(s)' in machine.txt")
    elif label == "Vendor ID":
        if (
            colon_counts[label] > 4
            or ":" in val
            or not MACHINE_CPU_VENDOR_VAL_RE.match(val)
            or UUID_SUBSTR_RE.search(val)
        ):
            raise ValidationError(f"{ctx}: invalid value for 'Vendor ID' in machine.txt")
    else:  # Model name, model name, Model
        if (
            colon_counts[label] > 4
            or ":" in val
            or not MACHINE_CPU_MODEL_VAL_RE.match(val)
            or UUID_SUBSTR_RE.search(val)
        ):
            raise ValidationError(f"{ctx}: invalid value for '{label}' in machine.txt")
    return True


def validate_machine_txt(
    path,
    runner,
    *,
    schema="current",
    expected_block_dev=None,
    expected_edge_sha256=None,
):
    _check_schema(schema)
    if runner not in RUNNER_EXPECTED_ARCH:
        raise ValidationError(f"unknown runner kind: {runner!r}")
    _check_edge_sha_arg(expected_edge_sha256)
    ctx = Path(path).name
    if expected_block_dev is not None:
        if schema == "current":
            _check_physical_whole_disk_name(expected_block_dev, ctx)
        else:
            _check_block_dev_name(expected_block_dev, ctx)
    text = _read_text_safe(Path(path), "file", ctx)
    if not text.strip():
        raise ValidationError(f"{ctx}: empty machine.txt")
    expected_arch = RUNNER_EXPECTED_ARCH[runner]

    kv = {}
    colon_counts = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            k_stripped = k.strip()
            if k_stripped.startswith("storage_"):
                if k != k_stripped:
                    raise ValidationError(f"{ctx}: malformed storage field name")
                if k in kv:
                    raise ValidationError(f"{ctx}: duplicate storage field")
                if schema == "current":
                    if runner != "unifi-arm64":
                        raise ValidationError(
                            f"{ctx}: unexpected storage metadata field for runner {runner!r}"
                        )
                    if k not in PUBLIC_STORAGE_KEYS:
                        raise ValidationError(f"{ctx}: disallowed storage metadata field")
            elif schema == "current":
                if k != k_stripped or k not in ALLOWED_MACHINE_KV_KEYS:
                    raise ValidationError(f"{ctx}: disallowed metadata field in machine.txt")
                if k in kv:
                    kind_lbl = "required" if k in PUBLIC_MACHINE_COMMON_KEYS else "metadata"
                    raise ValidationError(f"{ctx}: duplicate {kind_lbl} field '{k}'")
                _validate_machine_kv_value(k, v, expected_arch, ctx)
            kv.setdefault(k, []).append(v)
        elif schema == "current":
            if _validate_machine_cpu_colon_line(line, expected_arch, colon_counts, ctx):
                continue
            if not (ALLOWED_FREE_HEADER_RE.match(line) or ALLOWED_FREE_MEM_RE.match(line)):
                raise ValidationError(f"{ctx}: disallowed metadata line in machine.txt")

    required_keys = ["date_utc", "product_sha", "uname", "edge_prod_sha256", "edge_prod_features"]
    if runner == "unifi-arm64":
        required_keys.append("storage_block_dev")
        if schema == "current":
            required_keys.extend(
                [
                    "storage_block_bus",
                    "storage_block_controller",
                    "storage_mount_source",
                    "storage_mount_resolved",
                    "storage_mount_source_kind",
                    "storage_mount_fstype",
                    "storage_logical_block_size",
                    "storage_fs_evidence",
                    "storage_block_lineage",
                ]
            )
    for key in required_keys:
        raw_vals = kv.get(key, [])
        if schema == "current" and len(raw_vals) > 1:
            raise ValidationError(f"{ctx}: duplicate required field '{key}'")
        vals = [v for v in raw_vals if v.strip()]
        if not vals:
            raise ValidationError(f"{ctx}: missing non-empty '{key}=' line")

    _check_uname_arch(kv["uname"][0], expected_arch, f"{ctx}:uname")

    edge_sha = kv["edge_prod_sha256"][0].strip()
    if schema == "current":
        if not HEX64_RE.match(edge_sha):
            raise ValidationError(
                f"{ctx}: edge_prod_sha256 must be a 64-character lowercase hex digest"
            )
        if expected_edge_sha256 is not None and edge_sha != expected_edge_sha256:
            raise ValidationError(
                f"{ctx}: edge_prod_sha256 does not match expected digest"
            )

    parsed_block_dev = None
    logical_block_size = None
    if runner == "unifi-arm64":
        raw_dev = kv["storage_block_dev"][0].strip()
        if not raw_dev.startswith("/dev/"):
            raise ValidationError(f"{ctx}: storage_block_dev must start with '/dev/'")
        parsed_block_dev = _check_block_dev_name(raw_dev[len("/dev/"):], f"{ctx}:storage_block_dev")
        if schema == "current":
            _check_physical_whole_disk_name(parsed_block_dev, f"{ctx}:storage_block_dev")
        if expected_block_dev is not None and parsed_block_dev != expected_block_dev:
            raise ValidationError(
                f"{ctx}: storage_block_dev does not match expected '/dev/{expected_block_dev}'"
            )
        if schema == "current":
            if "storage_size_gib" in kv:
                size_raw = kv["storage_size_gib"][0].strip()
                if size_raw != "unknown" and not STORAGE_SIZE_GIB_RE.match(size_raw):
                    raise ValidationError(f"{ctx}: invalid storage_size_gib")
            lbs_raw = kv["storage_logical_block_size"][0].strip()
            try:
                logical_block_size = int(lbs_raw)
            except ValueError as exc:
                raise ValidationError(
                    f"{ctx}: storage_logical_block_size must be integer"
                ) from exc
            if not _is_valid_logical_block_size(logical_block_size):
                raise ValidationError(
                    f"{ctx}: storage_logical_block_size must be a power of two >= {SECTOR_BYTES}, "
                    f"got {logical_block_size}"
                )
            block_bus = kv["storage_block_bus"][0].strip()
            block_controller = kv["storage_block_controller"][0].strip()
            mount_src = kv["storage_mount_source"][0].strip()
            mount_fs = kv["storage_mount_fstype"][0].strip()
            mount_resolved = (
                kv["storage_mount_resolved"][0].strip()
                if kv.get("storage_mount_resolved") and kv["storage_mount_resolved"][0].strip()
                else None
            )
            mount_source_kind = (
                kv["storage_mount_source_kind"][0].strip()
                if kv.get("storage_mount_source_kind") and kv["storage_mount_source_kind"][0].strip()
                else None
            )
            fs_evidence = (
                kv["storage_fs_evidence"][0].strip()
                if kv.get("storage_fs_evidence") and kv["storage_fs_evidence"][0].strip()
                else None
            )
            block_lineage = (
                kv["storage_block_lineage"][0].strip()
                if kv.get("storage_block_lineage") and kv["storage_block_lineage"][0].strip()
                else None
            )
            fs_members = (
                kv["storage_fs_members"][0].strip()
                if kv.get("storage_fs_members") and kv["storage_fs_members"][0].strip()
                else None
            )
            _validate_offline_storage_lineage(
                mount_src,
                mount_fs,
                parsed_block_dev,
                mount_resolved,
                block_lineage,
                ctx,
                fs_members=fs_members,
                mount_source_kind=mount_source_kind,
                fs_evidence=fs_evidence,
                block_bus=block_bus,
                block_controller=block_controller,
            )
    return edge_sha, parsed_block_dev, logical_block_size


def validate_stage(
    stage_dir,
    runner,
    expected_repeats=5,
    expected_rounds=15,
    expected_inpage_rounds=15,
    expected_cold_rounds=8,
    *,
    schema="current",
    expected_block_dev=None,
    expected_edge_sha256=None,
):
    _check_schema(schema)
    stage = Path(stage_dir)
    if not stage.is_dir():
        raise ValidationError(f"stage directory does not exist: {stage}")
    if runner not in RUNNER_EXPECTED_ARCH:
        raise ValidationError(f"unknown runner kind: {runner!r}")
    if expected_block_dev is not None:
        if schema == "current":
            _check_physical_whole_disk_name(expected_block_dev, str(stage))
        else:
            _check_block_dev_name(expected_block_dev, str(stage))
    _check_edge_sha_arg(expected_edge_sha256)

    expected_arch = RUNNER_EXPECTED_ARCH[runner]
    required = list(BASE_STAGE_FILES)
    need_cold_probe = runner in ("hosted-arm64", "unifi-arm64")
    if need_cold_probe:
        required.append("arm_cold_probe.json")

    missing = [name for name in required if not (stage / name).is_file()]
    if missing:
        raise ValidationError(f"{stage}: missing required staged artifacts: {missing!r}")

    if not need_cold_probe and (stage / "arm_cold_probe.json").exists():
        raise ValidationError(
            f"{stage}: runner {runner!r} must not include arm_cold_probe.json"
        )

    machine_edge_sha, parsed_block_dev, logical_block_size = validate_machine_txt(
        stage / "machine.txt",
        runner,
        schema=schema,
        expected_block_dev=expected_block_dev,
        expected_edge_sha256=expected_edge_sha256,
    )
    effective_block_dev = (
        expected_block_dev or parsed_block_dev if runner == "unifi-arm64" else None
    )
    effective_edge_sha = machine_edge_sha if schema == "current" else expected_edge_sha256

    validate_ip_deltas(
        stage / "ip_deltas.json",
        expected_rounds=expected_rounds,
        schema=schema,
        expected_arch=expected_arch,
    )
    validate_rich_and_overrides(
        stage / "rich_and_overrides.json",
        expected_rounds=expected_rounds,
        schema=schema,
        expected_arch=expected_arch,
    )
    validate_compaction_ssd(
        stage / "compaction_ssd_x86.json",
        schema=schema,
        expected_arch=expected_arch,
        expected_block_dev=effective_block_dev if schema == "current" else expected_block_dev,
        logical_block_size=logical_block_size if schema == "current" else None,
    )
    if need_cold_probe:
        validate_arm_cold_probe(
            stage / "arm_cold_probe.json",
            expected_inpage_rounds=expected_inpage_rounds,
            expected_cold_rounds=expected_cold_rounds,
            schema=schema,
            expected_arch=expected_arch,
        )
    validate_rich_activation_cpu(
        stage / "rich_activation_cpu.log",
        expected_repeats=expected_repeats,
        schema=schema,
        expected_arch=expected_arch,
        expected_edge_sha256=effective_edge_sha,
    )
    validate_heap_verify(
        stage / "heap_verify.log",
        schema=schema,
        expected_arch=expected_arch,
    )
    validate_revert_verify(
        stage / "revert_verify.log",
        schema=schema,
        expected_arch=expected_arch,
    )
    validate_live_window(
        stage / "live_window.log",
        expected_repeats=expected_repeats,
        schema=schema,
        expected_arch=expected_arch,
        expected_edge_sha256=effective_edge_sha,
    )
    validate_overrides_revert(
        stage / "overrides_revert.log",
        expected_repeats=expected_repeats,
        schema=schema,
        expected_arch=expected_arch,
        expected_edge_sha256=effective_edge_sha,
    )
    validate_activations_counts(
        stage / "activations_counts.log",
        schema=schema,
        expected_arch=expected_arch,
        expected_edge_sha256=effective_edge_sha,
    )


def validate_artifact(
    kind,
    path,
    expected_repeats=5,
    expected_rounds=15,
    expected_inpage_rounds=15,
    expected_cold_rounds=8,
    *,
    schema="current",
    expected_arch=None,
    expected_block_dev=None,
    logical_block_size=None,
    expected_edge_sha256=None,
):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    _check_edge_sha_arg(expected_edge_sha256)
    if kind == "ip_deltas":
        validate_ip_deltas(
            path,
            expected_rounds=expected_rounds,
            schema=schema,
            expected_arch=expected_arch,
        )
    elif kind == "rich_and_overrides":
        validate_rich_and_overrides(
            path,
            expected_rounds=expected_rounds,
            schema=schema,
            expected_arch=expected_arch,
        )
    elif kind == "compaction_ssd":
        validate_compaction_ssd(
            path,
            schema=schema,
            expected_arch=expected_arch,
            expected_block_dev=expected_block_dev,
            logical_block_size=logical_block_size,
        )
    elif kind == "arm_cold_probe":
        validate_arm_cold_probe(
            path,
            expected_inpage_rounds=expected_inpage_rounds,
            expected_cold_rounds=expected_cold_rounds,
            schema=schema,
            expected_arch=expected_arch or "aarch64",
        )
    elif kind == "rich_activation_cpu":
        validate_rich_activation_cpu(
            path,
            expected_repeats=expected_repeats,
            schema=schema,
            expected_arch=expected_arch,
            expected_edge_sha256=expected_edge_sha256,
        )
    elif kind == "heap_verify":
        validate_heap_verify(
            path,
            schema=schema,
            expected_arch=expected_arch,
        )
    elif kind == "revert_verify":
        validate_revert_verify(
            path,
            schema=schema,
            expected_arch=expected_arch,
        )
    elif kind == "live_window":
        validate_live_window(
            path,
            expected_repeats=expected_repeats,
            schema=schema,
            expected_arch=expected_arch,
            expected_edge_sha256=expected_edge_sha256,
        )
    elif kind == "overrides_revert":
        validate_overrides_revert(
            path,
            expected_repeats=expected_repeats,
            schema=schema,
            expected_arch=expected_arch,
            expected_edge_sha256=expected_edge_sha256,
        )
    elif kind == "activations_counts":
        validate_activations_counts(
            path,
            schema=schema,
            expected_arch=expected_arch,
            expected_edge_sha256=expected_edge_sha256,
        )
    else:
        raise ValidationError(f"unknown artifact kind: {kind!r}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Validate Plan 153 campaign outputs.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_art = sub.add_parser("artifact", help="Validate a single artifact file.")
    p_art.add_argument("kind")
    p_art.add_argument("path")
    p_art.add_argument("--schema", choices=SCHEMAS, default="current")
    p_art.add_argument("--arch", choices=VALID_ARCHS, default=None)
    p_art.add_argument("--block-dev", default=None)
    p_art.add_argument("--logical-block-size", type=int, default=None)
    p_art.add_argument("--edge-sha256", default=None)
    p_art.add_argument("--repeats", type=int, default=5)
    p_art.add_argument("--rounds", type=int, default=15)
    p_art.add_argument("--inpage-rounds", type=int, default=15)
    p_art.add_argument("--cold-rounds", type=int, default=8)

    p_stage = sub.add_parser("stage", help="Validate a complete staged campaign directory.")
    p_stage.add_argument("stage_dir")
    p_stage.add_argument("--runner", choices=tuple(RUNNER_EXPECTED_ARCH.keys()), required=True)
    p_stage.add_argument("--schema", choices=SCHEMAS, default="current")
    p_stage.add_argument("--block-dev", default=None)
    p_stage.add_argument("--edge-sha256", default=None)
    p_stage.add_argument("--repeats", type=int, default=5)
    p_stage.add_argument("--rounds", type=int, default=15)
    p_stage.add_argument("--inpage-rounds", type=int, default=15)
    p_stage.add_argument("--cold-rounds", type=int, default=8)

    p_mach = sub.add_parser("machine", help="Validate a staged machine.txt file.")
    p_mach.add_argument("path")
    p_mach.add_argument("--runner", choices=tuple(RUNNER_EXPECTED_ARCH.keys()), required=True)
    p_mach.add_argument("--schema", choices=SCHEMAS, default="current")
    p_mach.add_argument("--block-dev", default=None)
    p_mach.add_argument("--edge-sha256", default=None)

    p_stor = sub.add_parser(
        "check-storage",
        help="Verify workload filesystem maps to the selected physical block device in sysfs.",
    )
    p_stor.add_argument("mount_source")
    p_stor.add_argument("mount_fstype")
    p_stor.add_argument("block_dev")
    p_stor.add_argument("--sys-block", default="/sys/block")
    p_stor.add_argument("--dev-root", default="/dev")
    p_stor.add_argument("--sys-fs-btrfs", default="/sys/fs/btrfs")
    p_stor.add_argument("--fs-uuid", default=None)
    p_stor.add_argument("--mount-options", default=None)
    p_stor.add_argument("--target-path", default=None)
    p_stor.add_argument("--mountinfo", default="/proc/self/mountinfo")
    p_stor.add_argument("--sys-dev-block", default="/sys/dev/block")
    p_stor.add_argument("--target-st-dev", default=None)
    p_stor.add_argument("--target-mount-id", type=int, default=None)
    p_stor.add_argument("--btrfs-fs-info", default=None)
    p_stor.add_argument("--allow-fixture-roots", action="store_true", default=False)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "artifact":
            validate_artifact(
                args.kind,
                args.path,
                expected_repeats=args.repeats,
                expected_rounds=args.rounds,
                expected_inpage_rounds=args.inpage_rounds,
                expected_cold_rounds=args.cold_rounds,
                schema=args.schema,
                expected_arch=args.arch,
                expected_block_dev=args.block_dev,
                logical_block_size=args.logical_block_size,
                expected_edge_sha256=args.edge_sha256,
            )
        elif args.cmd == "stage":
            validate_stage(
                args.stage_dir,
                args.runner,
                expected_repeats=args.repeats,
                expected_rounds=args.rounds,
                expected_inpage_rounds=args.inpage_rounds,
                expected_cold_rounds=args.cold_rounds,
                schema=args.schema,
                expected_block_dev=args.block_dev,
                expected_edge_sha256=args.edge_sha256,
            )
        elif args.cmd == "machine":
            validate_machine_txt(
                args.path,
                args.runner,
                schema=args.schema,
                expected_block_dev=args.block_dev,
                expected_edge_sha256=args.edge_sha256,
            )
        else:
            info = resolve_storage_lineage(
                args.mount_source,
                args.mount_fstype,
                args.block_dev,
                sys_block_dir=args.sys_block,
                dev_root=args.dev_root,
                sys_fs_btrfs_dir=args.sys_fs_btrfs,
                fs_uuid=args.fs_uuid,
                mount_options=args.mount_options,
                target_path=args.target_path,
                mountinfo_path=args.mountinfo,
                sys_dev_block_dir=args.sys_dev_block,
                target_st_dev=args.target_st_dev,
                target_mount_id=args.target_mount_id,
                btrfs_fs_info=args.btrfs_fs_info,
                allow_fixture_roots=args.allow_fixture_roots,
            )
            print(f"storage_block_bus={info['block_bus']}")
            print(f"storage_block_controller={info['block_controller']}")
            print(f"storage_mount_source={info['mount_source']}")
            print(f"storage_mount_resolved={info['mount_resolved']}")
            print(f"storage_mount_source_kind={info['mount_source_kind']}")
            print(f"storage_mount_fstype={info['mount_fstype']}")
            print(f"storage_logical_block_size={info['logical_block_size']}")
            print(f"storage_fs_evidence={info['fs_evidence']}")
            if info["fs_members"] is not None:
                print(f"storage_fs_members={info['fs_members']}")
            print(f"storage_block_lineage={info['lineage']}")
    except ValidationError as exc:
        print(f"ERROR: campaign validation failed: {exc}", file=sys.stderr)
        return 1
    except UnicodeDecodeError:
        print("ERROR: campaign validation failed: input is not valid UTF-8", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"ERROR: campaign validation failed: {_sanitize_os_error(exc)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
