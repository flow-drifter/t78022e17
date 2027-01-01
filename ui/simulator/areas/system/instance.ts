// What this Core is, its backup, and the upgrades and recoveries it went through.
import { RELEASE, type Core } from "../../core";
import { fingerprint, hash, random, withLast } from "../../ids";
import { FileAnswer, type Routes, type Schemas } from "../../routes";
import { DAY, HOUR, iso, MINUTE, SECOND } from "../../time";

type Operation = Schemas["Operation"];
const INSTANCE = random("instance", 32);
const DATASET = `d-${random("dataset", 16)}`;
const KEY = fingerprint("core");

/** Since when Core runs without a restart. */
function runsSince(core: Core): number {
  const outage = core.outages.at(-1);
  if (outage) return outage.to;
  return core.startedAt - (core.sample === "new" ? core.areas.system.installedMs() : 9 * DAY);
}

const earlier = withLast(RELEASE, (n) => Math.max(0, n - 1));

function operation(core: Core, at: number, phase: Operation["phase"], more: Partial<Operation>): Operation {
  const id = random(`operation:${at - core.startedAt}`, 16);
  return {
    id,
    phase,
    source: "cli",
    archive_bytes: 412_000_000,
    received_at: iso(at),
    updated_at: iso(at + 3 * MINUTE),
    finished_at: iso(at + 3 * MINUTE),
    backup: { bytes: 1_240_000_000, core_version: earlier, created_at: iso(at - DAY), files: 318, fingerprint: KEY, instance_id: INSTANCE },
    ...more,
  };
}

function operations(core: Core): Operation[] {
  const { startedAt, sample } = core;
  if (sample === "new") return [];
  const upgraded = startedAt - 9 * DAY - 2 * MINUTE;
  const installed = { accepted_at: iso(upgraded + 30 * SECOND), installed_at: iso(upgraded + MINUTE) };
  const upgrade = operation(core, upgraded, "completed", { source: "upgrade", upgrade_to: RELEASE, ...installed, dataset: DATASET, previous_kept_until: iso(upgraded + 14 * DAY) });
  if (sample !== "full") return [upgrade];
  const [failed, rejected, recovered] = [startedAt - 12 * DAY, startedAt - 15 * DAY, startedAt - 20 * DAY];
  return [
    upgrade,
    operation(core, failed, "failed", { accepted_at: iso(failed + 20 * SECOND), installed_at: iso(failed + MINUTE), error: "core didn't start with the recovered instance: port 8443 is in use" }),
    operation(core, rejected, "rejected", { backup: null, archive_bytes: 18_000, error: "the archive isn't a Picket backup: manifest.json is missing" }),
    operation(core, recovered, "completed", { accepted_at: iso(recovered + 20 * SECOND), installed_at: iso(recovered + MINUTE), dataset: DATASET, awaiting_clock: true }),
  ];
}

export const instanceRoutes = {
  "GET /identity": (core) => {
    const { lanca } = core.areas.system;
    const { downloads, edge_api, metrics, web } = core.settings;
    const host = web?.names?.[0] ?? `picket.${core.settings.lanca?.zones?.[0] ?? "home.arpa"}`;
    const address = web?.addresses?.[0] ?? "192.0.2.5";
    return {
      instance_id: INSTANCE,
      dataset: DATASET,
      fingerprint: KEY,
      boot_id: hash(`boot:${runsSince(core)}`).slice(0, 12),
      version: RELEASE,
      started_at: iso(runsSince(core)),
      plain_http: false,
      ui_embedded: true,
      lanca_download: "/lanca/ca.crt",
      lanca_fingerprint: lanca.root.fingerprint,
      lanca_zones: core.settings.lanca?.zones ?? [],
      suricata_rules: "/lists/suricata/all.rules",
      services: {
        downloads: downloads?.public_url ?? `https://${host}:${downloads?.port}`,
        root: `https://${address}:${downloads?.port}`,
        downloads_http: downloads?.http_port ? `http://${address}:${downloads.http_port}` : null,
        edge_api: `https://${address}:${edge_api?.port}`,
        metrics: metrics?.enabled ? `http://${address}:${metrics.port}/metrics` : null,
      },
    };
  },
  "GET /instance/recovery": (core) => ({ dataset: DATASET, current: null, recent: operations(core) }),
  "GET /instance/backup": (_core, { now }) =>
    new FileAnswer("This stands for a backup of Picket. The demo has nothing to back up.\n", "application/zstd", `picket-backup-${iso(now - (now % HOUR)).slice(0, 10)}.tar.zst`),
} satisfies Partial<Routes>;
