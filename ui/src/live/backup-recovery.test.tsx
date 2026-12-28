import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { qk } from "@/api/queries/keys";
import type { RecoveryOperation, RecoveryView } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { captureDownloads } from "@/test/downloads";
import { mockApi, reply } from "@/test/mock-api";
import { FakeWebSocket } from "@/test/setup";
import { LiveApp } from "./app";
import { resetBackupTransfer } from "./backup-transfer";

function renderLive(path = "/backup") {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function baseIdentity(overrides: Record<string, unknown> = {}) {
  return {
    instance_id: "inst-lab-01",
    version: "0.1.0",
    dataset: "ds-live-1",
    fingerprint: "SHA256:corefingerprint000000000000000",
    lanca_fingerprint: "SHA256:lancafingerprint00000000000000",
    lanca_zones: ["home.arpa"],
    plain_http: false,
    services: {
      downloads: "https://picket.home.arpa:8444",
      root: "https://192.0.2.10:8444",
      downloads_http: null,
      metrics: null,
      edge_api: "https://192.0.2.10:7443",
    },
    ...overrides,
  };
}

function emptyRecovery(overrides: Partial<RecoveryView> = {}): RecoveryView {
  return {
    dataset: "ds-live-1",
    current: null,
    recent: [],
    ...overrides,
  };
}

function makeOperation(overrides: Partial<RecoveryOperation> = {}): RecoveryOperation {
  return {
    id: "r-0000000000000001",
    phase: "completed",
    source: "cli",
    upgrade_to: null,
    archive_bytes: 2 * 1024 * 1024,
    received_at: "2026-12-18T10:00:00Z",
    updated_at: "2026-12-18T10:02:00Z",
    backup: {
      created_at: "2026-12-17T23:00:00Z",
      core_version: "0.1.0",
      instance_id: "inst-backup-99",
      fingerprint: "SHA256:backupidentityfingerprint000001",
      files: 142,
      bytes: 8 * 1024 * 1024,
    },
    error: null,
    accepted_at: "2026-12-18T10:00:30Z",
    installed_at: "2026-12-18T10:01:00Z",
    finished_at: "2026-12-18T10:02:00Z",
    previous_kept_until: "2026-12-25T10:02:00Z",
    dataset: "ds-live-1",
    ...overrides,
  };
}

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

function stubBackupFetch(handler: (signal: AbortSignal | undefined) => Promise<Response>) {
  const baseFetch = globalThis.fetch;
  vi.stubGlobal("fetch", (input: RequestInfo | URL, init?: RequestInit) => {
    if (requestUrl(input).includes("/instance/backup")) {
      const signal = init?.signal ?? (input instanceof Request ? input.signal : undefined);
      return handler(signal);
    }
    return baseFetch(input, init);
  });
}

function stubHangingBackupFetch() {
  const state = { aborted: false };
  stubBackupFetch(
    (signal) =>
      new Promise<Response>((_resolve, reject) => {
        signal?.addEventListener("abort", () => {
          state.aborted = true;
          reject(new DOMException("Aborted", "AbortError"));
        });
      }),
  );
  return state;
}

afterEach(() => {
  resetBackupTransfer();
  vi.restoreAllMocks();
});

describe("LiveBackupPage guidance and archive disclosures (#1194, #1196)", () => {
  it("explains archive sensitivity, exclusions, and large-instance offline backup before the download button", async () => {
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/instance/recovery", pure: true, body: () => emptyRecovery() },
    ]);

    renderLive("/backup");
    await screen.findByRole("heading", { name: "Instance backup" });

    const downloadBtn = screen.getByRole("button", { name: "Download backup" });
    const unencryptedWarning = screen.getByText(/Archive is unencrypted/i);
    const exclusionsLabel = screen.getByRole("heading", { name: "Excluded from backups" });
    const largeLabel = screen.getByRole("heading", { name: "Large instances" });

    // Sensitivity, exclusions, and large-backup guidance appear BEFORE the download button in document order.
    expect(unencryptedWarning.compareDocumentPosition(downloadBtn) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(exclusionsLabel.compareDocumentPosition(downloadBtn) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(largeLabel.compareDocumentPosition(downloadBtn) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

    // Unencrypted archive + key material + encrypt-at-rest advice.
    expect(screen.getByText(/secrets\.key/)).toBeInTheDocument();
    expect(screen.getByText(/identity private key and the LAN CA private key/i)).toBeInTheDocument();
    expect(screen.getByText(/encrypt it at rest/i)).toBeInTheDocument();
    expect(screen.getByText("age")).toBeInTheDocument();

    // Exclusions and rebuilds.
    expect(screen.getByText("logs/")).toBeInTheDocument();
    expect(screen.getByText("metrics.db")).toBeInTheDocument();
    expect(screen.getByText("lists/")).toBeInTheDocument();
    expect(screen.getByText(/rebuilt automatically at start/i)).toBeInTheDocument();
    expect(screen.getByText("initial-password")).toBeInTheDocument();
    expect(screen.getByText("unifi-icons/")).toBeInTheDocument();
    expect(screen.getByText("scripts/unifi-icons.py")).toBeInTheDocument();
    expect(screen.getByText("docs/unifi-controller.md")).toBeInTheDocument();

    // Large-instance buffering and offline CLI option.
    expect(screen.getByText(/buffer the archive/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy Systemd backup command" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy Docker backup command" })).toBeInTheDocument();
    expect(
      screen.getByText(
        "sudo -u picket-core picket-core backup --data-dir /var/lib/picket-core --output /var/lib/picket-core/backup-$(date +%Y%m%d-%H%M%S).tar.zst",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "docker run --rm --network host -v <data-dir>:/var/lib/picket-core picket-core:<version> backup --data-dir /var/lib/picket-core --output /var/lib/picket-core/backup-$(date +%Y%m%d-%H%M%S).tar.zst",
      ),
    ).toBeInTheDocument();
  });

  it("gives accurate systemd and Docker offline recovery guidance with the listener reset between recover and start", async () => {
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/instance/recovery", pure: true, body: () => emptyRecovery() },
    ]);

    renderLive("/backup");
    await screen.findByRole("heading", { name: "Offline recovery" });

    // Systemd mode defaults.
    expect(screen.getByRole("button", { name: "Systemd" })).toHaveAttribute("aria-pressed", "true");
    // With its line break, not `\n`: the command can also be selected and copied by hand.
    expect(screen.getByText(/sudo systemctl stop picket-core && \\/).textContent).toMatch(/&& \\\nsudo -u picket-core /);
    expect(screen.getByText(/sudo -u picket-core picket-core recover/)).toBeInTheDocument();
    expect(screen.getByText(/journalctl -u picket-core/)).toBeInTheDocument();

    // Offline-only, schema version, and fresh host init.
    expect(screen.getByText(/no browser upload restore/i)).toBeInTheDocument();
    expect(screen.getByText(/same database schema version/i)).toBeInTheDocument();
    expect(screen.getByText(/install the Debian package first/)).toBeInTheDocument();

    // Distinct phases: refused (exit 1 / 75 / 78), accepted awaiting start, failed first start (exit 1 + rollback).
    expect(screen.getByRole("heading", { name: "Archive refused" })).toBeInTheDocument();
    expect(screen.getByText(/If the archive is refused, leave Core stopped/i)).toBeInTheDocument();
    expect(screen.getByText("75")).toBeInTheDocument();
    expect(screen.getAllByText("78").length).toBeGreaterThanOrEqual(2);

    // The start is a command of its own: recover can ask for a listener reset before it.
    expect(screen.getByText(/warns if this host doesn't have/)).toBeInTheDocument();
    expect(screen.getByText(/^sudo -u picket-core picket-core reset-listeners/)).toBeInTheDocument();
    expect(screen.getByText("sudo systemctl start picket-core")).toBeInTheDocument();

    expect(screen.getByRole("heading", { name: "Accepted, awaiting startup" })).toBeInTheDocument();
    expect(screen.getByText("picket-core edges add")).toBeInTheDocument();

    expect(screen.getByRole("heading", { name: "Failed first start" })).toBeInTheDocument();
    expect(screen.getByText(/automatically rolls back to the previous instance/i)).toBeInTheDocument();
    expect(screen.getByText("recovery/failed/<op>")).toBeInTheDocument();
    expect(screen.getByText("recovery/previous/<op>")).toBeInTheDocument();
    expect(screen.getByText(/72 hours for automatic release upgrades/i)).toBeInTheDocument();

    // After a failed first start: roll back, recover again, then reset the archive's listeners.
    expect(screen.getByRole("heading", { name: "Listener lockouts" })).toBeInTheDocument();
    expect(screen.getByText(/start Core once more so that it rolls back/i)).toBeInTheDocument();
    expect(screen.getByText(/it changes the previous instance/i)).toBeInTheDocument();

    // Preserved local state for admin and matching gateways.
    expect(screen.getByRole("heading", { name: "What changes and survives" })).toBeInTheDocument();
    expect(
      screen.getByText(/external guard health, keys and boot records, pending requests, temporary allows, and allow grants/i),
    ).toBeInTheDocument();

    // Docker mode switches command, container UID/GID, and docker logs.
    fireEvent.click(screen.getByRole("button", { name: "Docker" }));
    expect(screen.getByRole("button", { name: "Docker" })).toHaveAttribute("aria-pressed", "true");
    // A fresh host has no container yet: the restore goes on when `docker stop` fails, and a container is created.
    expect(screen.getByText(/^docker stop picket-core/).textContent).toMatch(/^docker stop picket-core\ndocker run .* recover /);
    expect(screen.getByText(/^docker run -d --name picket-core /)).toBeInTheDocument();
    expect(screen.getByText(/^docker run .* init --data-dir \/var\/lib\/picket-core$/)).toBeInTheDocument();
    expect(screen.getByText("docker start picket-core")).toBeInTheDocument();
    expect(screen.getByText(/reset-listeners .*--web-addresses <host-address>/)).toBeInTheDocument();
    expect(screen.getAllByText(/7443:7443/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/docker logs picket-core/)).toBeInTheDocument();
  });

  it("copies the displayed recovery commands and clears feedback when switching installation", async () => {
    mockApi([{ path: "/instance/recovery", body: emptyRecovery() }]);
    renderLive();
    await screen.findByRole("heading", { name: "Offline recovery" });
    const original = Object.getOwnPropertyDescriptor(navigator, "clipboard");
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
    try {
      for (const [start, next] of [[/^sudo systemctl stop/, "Docker"], [/^docker stop picket-core/, "Systemd"]] as const) {
        const commands = screen.getByText(start).textContent;
        fireEvent.click(screen.getByRole("button", { name: "Copy recovery commands" }));
        expect(writeText).toHaveBeenLastCalledWith(commands);
        expect(await screen.findByText("Copied")).toBeInTheDocument();
        fireEvent.click(screen.getByRole("button", { name: next }));
        expect(screen.queryByText("Copied")).not.toBeInTheDocument();
      }
    } finally {
      if (original) Object.defineProperty(navigator, "clipboard", original);
      else Reflect.deleteProperty(navigator, "clipboard");
    }
  });
});

describe("LiveBackupPage recovery history and refresh errors (#1197)", () => {
  it("shows a non-contradictory empty state when no operations exist", async () => {
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/instance/recovery", pure: true, body: () => emptyRecovery() },
    ]);

    renderLive("/backup");
    expect(
      await screen.findByText(/No recoveries or automatic upgrades have run on this data directory yet/i),
    ).toBeInTheDocument();
    expect(screen.getByText("None")).toBeInTheDocument();
  });

  it("shows rich details for recovery.current without a contradictory empty-history message", async () => {
    const current = makeOperation({
      id: "r-active-1",
      phase: "starting",
      source: "cli",
      finished_at: null,
      previous_kept_until: null,
      dataset: "ds-candidate-2",
    });

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      {
        method: "GET",
        path: "/instance/recovery",
        pure: true,
        body: () => emptyRecovery({ current, recent: [] }),
      },
    ]);

    renderLive("/backup");
    expect(await screen.findByText("r-active-1")).toBeInTheDocument();
    expect(screen.getByText("Offline archive recovery · Starting")).toBeInTheDocument();
    expect(screen.getByText("inst-backup-99")).toBeInTheDocument();
    expect(screen.getByText(/142 files \(8\.0 MiB\) · 2\.0 MiB archive/)).toBeInTheDocument();
    expect(screen.getByText("SHA256:backupidentityfingerprint000001")).toBeInTheDocument();
    expect(screen.getByText("ds-candidate-2")).toBeInTheDocument();
    expect(screen.queryByText(/No offline recoveries have run/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/No recoveries or automatic upgrades have run/i)).not.toBeInTheDocument();
    expect(screen.getByText(/No finished recoveries or automatic upgrades yet/i)).toBeInTheDocument();
  });

  it("distinguishes completed restores, upgrades, rejections, failed-before-install, and rolled-back outcomes with retention notes", async () => {
    const recent: RecoveryOperation[] = [
      makeOperation({
        id: "r-ok-cli",
        phase: "completed",
        source: "cli",
        previous_kept_until: "2026-12-25T10:02:00Z",
      }),
      makeOperation({
        id: "r-ok-upg",
        phase: "completed",
        source: "upgrade",
        upgrade_to: "0.2.0",
        archive_bytes: 0,
        backup: null,
        accepted_at: null,
        installed_at: "2026-12-17T08:00:00Z",
        finished_at: "2026-12-17T08:01:00Z",
        previous_kept_until: "2026-12-20T08:01:00Z",
        dataset: null,
      }),
      makeOperation({
        id: "r-rej",
        phase: "rejected",
        source: "cli",
        archive_bytes: 512 * 1024,
        backup: null,
        error: "schema version mismatch: archive is 70, core requires 72",
        accepted_at: null,
        installed_at: null,
        finished_at: "2026-12-16T12:00:00Z",
        previous_kept_until: null,
        dataset: null,
      }),
      makeOperation({
        id: "r-fail-pre",
        phase: "failed",
        source: "cli",
        error: "the backup can't be installed: candidate directory missing",
        accepted_at: "2026-12-15T09:00:00Z",
        installed_at: null,
        finished_at: "2026-12-15T09:01:00Z",
        previous_kept_until: null,
        dataset: null,
      }),
      makeOperation({
        id: "r-rb-cli",
        phase: "failed",
        source: "cli",
        error: "cannot bind web listener 198.51.100.9:8443",
        accepted_at: "2026-12-14T09:00:00Z",
        installed_at: "2026-12-14T09:01:00Z",
        finished_at: "2026-12-14T09:02:00Z",
        previous_kept_until: null,
        dataset: null,
      }),
      makeOperation({
        id: "r-rb-upg",
        phase: "failed",
        source: "upgrade",
        upgrade_to: "0.3.0",
        archive_bytes: 0,
        backup: null,
        error: "startup self-check failed",
        accepted_at: null,
        installed_at: "2026-12-13T09:00:00Z",
        finished_at: "2026-12-13T09:01:00Z",
        previous_kept_until: null,
        dataset: null,
      }),
    ];

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      {
        method: "GET",
        path: "/instance/recovery",
        pure: true,
        body: () => emptyRecovery({ recent }),
      },
    ]);

    renderLive("/backup");
    await screen.findByText("r-ok-cli");

    // Completed CLI restore & 7-day retention.
    expect(screen.getByText("recovery/previous/r-ok-cli")).toBeInTheDocument();
    expect(screen.getByText(/7-day restore retention/)).toBeInTheDocument();

    // Completed upgrade & 72h retention.
    expect(screen.getByText("Release upgrade to v0.2.0")).toBeInTheDocument();
    expect(screen.getByText("recovery/previous/r-ok-upg")).toBeInTheDocument();
    expect(screen.getByText(/72 h upgrade retention/)).toBeInTheDocument();

    // Rejected archive.
    expect(screen.getByText("Rejected")).toBeInTheDocument();
    expect(screen.getByText(/schema version mismatch/i)).toBeInTheDocument();
    expect(screen.getByText("Archive size: 512 KiB")).toBeInTheDocument();

    // Failed before install (no installed_at -> NOT rolled back, no recovery/failed copy).
    expect(screen.getByText("Failed before install")).toBeInTheDocument();
    expect(screen.getByText(/candidate directory missing/i)).toBeInTheDocument();
    expect(screen.queryByText("recovery/failed/r-fail-pre")).not.toBeInTheDocument();

    // Rolled-back CLI restore (installed_at set -> keeps recovery/failed/<id> for 7 days).
    expect(screen.getAllByText("Rolled back")).toHaveLength(2);
    expect(screen.getByText("recovery/failed/r-rb-cli")).toBeInTheDocument();
    expect(screen.getByText(/cannot bind web listener/i)).toBeInTheDocument();

    // Rolled-back upgrade (no failed copy on disk; mentions retry-upgrade).
    expect(screen.getByText("Release upgrade to v0.3.0")).toBeInTheDocument();
    expect(screen.queryByText("recovery/failed/r-rb-upg")).not.toBeInTheDocument();
    expect(
      screen.getByText("sudo -u picket-core picket-core retry-upgrade --data-dir /var/lib/picket-core"),
    ).toBeInTheDocument();
  });

  it("handles initial recovery read failure with Retry, and keeps cached history with stale warning + Retry on subsequent refresh failure", async () => {
    let mode: "fail-initial" | "ok-1" | "fail-refresh" | "ok-2" = "fail-initial";

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      {
        method: "GET",
        path: "/instance/recovery",
        refuses: true,
        body: () => {
          if (mode === "fail-initial") {
            return reply(500, { error: { code: "internal", message: "recovery journal unreadable" } });
          }
          if (mode === "ok-1") {
            return emptyRecovery({
              recent: [makeOperation({ id: "r-cached-1" })],
            });
          }
          if (mode === "fail-refresh") {
            return reply(503, { error: { code: "unavailable", message: "core temporarily busy" } });
          }
          return emptyRecovery({
            recent: [makeOperation({ id: "r-fresh-2" }), makeOperation({ id: "r-cached-1" })],
          });
        },
      },
    ]);

    const { qc } = renderLive("/backup");

    // 1. Initial load fails and shows Retry.
    expect(await screen.findByText("Could not load recovery history")).toBeInTheDocument();
    expect(screen.getByText("recovery journal unreadable")).toBeInTheDocument();

    // 2. Retry succeeds and caches history.
    mode = "ok-1";
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("r-cached-1")).toBeInTheDocument();

    // 3. Subsequent refresh fails: cached history stays visible alongside stale warning + Retry.
    mode = "fail-refresh";
    await qc.refetchQueries({ queryKey: qk.recovery });
    expect(await screen.findByText("Recovery history may be out of date")).toBeInTheDocument();
    expect(screen.getByText(/core temporarily busy/i)).toBeInTheDocument();
    expect(screen.getByText("r-cached-1")).toBeInTheDocument();

    // 4. Retry refreshes cleanly and clears the stale warning.
    mode = "ok-2";
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("r-fresh-2")).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.queryByText("Recovery history may be out of date")).not.toBeInTheDocument();
    });
  });
});

describe("LiveBackupPage persistent transfers, failure recovery, and lifecycle safety (#1198)", () => {
  it("preserves an active backup transfer across sidebar, Finder, and browser Back/Forward navigation, warns on beforeunload, and finishes cleanly", async () => {
    const saved = captureDownloads();
    let streamController: ReadableStreamDefaultController<Uint8Array<ArrayBuffer>> | null = null;
    let aborted = false;

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/instance/recovery", pure: true, body: () => emptyRecovery() },
      { method: "GET", path: "/alerts", pure: true, body: () => ({ items: [], next_cursor: null }) },
      { method: "GET", path: "/feeds", pure: true, body: () => ({ items: [], next_cursor: null }) },
    ]);

    stubBackupFetch((signal) => {
      signal?.addEventListener("abort", () => {
        aborted = true;
      });
      const stream = new ReadableStream<Uint8Array<ArrayBuffer>>({
        start(controller) {
          streamController = controller;
        },
      });
      return Promise.resolve(
        new Response(stream, {
          status: 200,
          headers: {
            "content-type": "application/zstd",
            "content-disposition": 'attachment; filename="picket-backup-inst-lab-01.tar.zst"',
            "content-length": String(3 * 1024 * 1024),
          },
        }),
      );
    });

    renderLive("/backup");
    await screen.findByRole("heading", { name: "Backup and recovery" });

    // Start backup transfer and emit first 1 MiB chunk.
    fireEvent.click(screen.getByRole("button", { name: "Download backup" }));
    await waitFor(() => expect(streamController).not.toBeNull());
    streamController!.enqueue(new Uint8Array(1024 * 1024));
    expect(await screen.findByText(/Received 1\.0 MiB of 3\.0 MiB/)).toBeInTheDocument();

    // beforeunload warns while transfer is active.
    const unloadDuring = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(unloadDuring);
    expect(unloadDuring.defaultPrevented).toBe(true);

    // 1. Navigate away via sidebar to Alerts: transfer continues and compact shell banner appears.
    fireEvent.click(screen.getByRole("link", { name: /^Alerts/ }));
    expect(await screen.findByRole("heading", { name: "Alerts", level: 1 })).toBeInTheDocument();
    expect(aborted).toBe(false);
    expect(screen.getByText("Instance backup downloading")).toBeInTheDocument();
    expect(screen.getByText(/Received 1\.0 MiB of 3\.0 MiB/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Cancel" })).toBeInTheDocument();

    // Stream another 1 MiB while away from /backup -> live progress updates in the shell banner.
    streamController!.enqueue(new Uint8Array(1024 * 1024));
    expect(await screen.findByText(/Received 2\.0 MiB of 3\.0 MiB/)).toBeInTheDocument();

    // 2. Navigate via Finder (Ctrl+K) to Feeds: transfer still runs and banner stays visible.
    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    const finderInput = await screen.findByLabelText("Search everywhere");
    fireEvent.change(finderInput, { target: { value: "Feeds" } });
    const finderDialog = screen.getByRole("dialog", { name: "Search Picket" });
    fireEvent.click(within(finderDialog).getByRole("link", { name: /^Feeds\s*Page$/i }));
    expect(await screen.findByRole("heading", { name: "Feeds", level: 1 })).toBeInTheDocument();
    expect(aborted).toBe(false);
    expect(screen.getByText("Instance backup downloading")).toBeInTheDocument();

    // 3. Navigate via browser Back (popstate) back to /backup: shell banner hides, page shows active progress.
    window.history.replaceState({ picketIndex: 0 }, "", "/backup");
    fireEvent(window, new PopStateEvent("popstate", { state: { picketIndex: 0 } }));
    expect(await screen.findByRole("heading", { name: "Backup and recovery", level: 1 })).toBeInTheDocument();
    expect(screen.queryByText("Instance backup downloading")).not.toBeInTheDocument();
    expect(screen.getByText(/Received 2\.0 MiB of 3\.0 MiB/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Cancel" })).toBeInTheDocument();
    expect(aborted).toBe(false);

    // 4. Finish stream: saves complete archive, clears beforeunload, and distinguishes receive vs browser save.
    streamController!.enqueue(new Uint8Array(1024 * 1024));
    streamController!.close();
    expect(
      await screen.findByText(/Backup archive received; check your browser downloads to confirm it saved\./i),
    ).toBeInTheDocument();
    expect(saved).toHaveLength(1);
    expect(saved[0]?.name).toBe("picket-backup-inst-lab-01.tar.zst");
    expect(saved[0]?.blob.size).toBe(3 * 1024 * 1024);

    const unloadAfter = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(unloadAfter);
    expect(unloadAfter.defaultPrevented).toBe(false);
  });

  it("allows cancelling an active backup from the shell banner while away from /backup", async () => {
    const saved = captureDownloads();

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/instance/recovery", pure: true, body: () => emptyRecovery() },
      { method: "GET", path: "/alerts", pure: true, body: () => ({ items: [], next_cursor: null }) },
    ]);

    const backup = stubHangingBackupFetch();

    renderLive("/backup");
    await screen.findByRole("heading", { name: "Backup and recovery" });
    fireEvent.click(screen.getByRole("button", { name: "Download backup" }));
    await screen.findByRole("button", { name: "Cancel" });

    fireEvent.click(screen.getByRole("link", { name: /^Alerts/ }));
    await screen.findByText("Instance backup downloading");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

    await waitFor(() => {
      expect(backup.aborted).toBe(true);
      expect(screen.queryByText("Instance backup downloading")).not.toBeInTheDocument();
    });
    expect(saved).toHaveLength(0);

    window.history.replaceState({ picketIndex: 0 }, "", "/backup");
    fireEvent(window, new PopStateEvent("popstate", { state: { picketIndex: 0 } }));
    expect(await screen.findByText("Backup download cancelled.")).toBeInTheDocument();
  });

  it("shows a failure banner when a background backup stream interrupts while away from /backup", async () => {
    const saved = captureDownloads();
    let streamController: ReadableStreamDefaultController<Uint8Array<ArrayBuffer>> | null = null;

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/instance/recovery", pure: true, body: () => emptyRecovery() },
      { method: "GET", path: "/alerts", pure: true, body: () => ({ items: [], next_cursor: null }) },
    ]);

    stubBackupFetch(() => {
      const stream = new ReadableStream<Uint8Array<ArrayBuffer>>({
        start(controller) {
          streamController = controller;
        },
      });
      return Promise.resolve(
        new Response(stream, {
          status: 200,
          headers: { "content-type": "application/zstd" },
        }),
      );
    });

    renderLive("/backup");
    await screen.findByRole("heading", { name: "Backup and recovery" });
    fireEvent.click(screen.getByRole("button", { name: "Download backup" }));
    await waitFor(() => expect(streamController).not.toBeNull());

    fireEvent.click(screen.getByRole("link", { name: /^Alerts/ }));
    await screen.findByText("Instance backup downloading");

    // Stream fails mid-transfer while on Alerts.
    streamController!.enqueue(new Uint8Array(1024));
    streamController!.error(new TypeError("connection reset"));

    expect(await screen.findByText("Backup download failed")).toBeInTheDocument();
    expect(screen.getByText(/The download was interrupted before it finished/i)).toBeInTheDocument();
    expect(saved).toHaveLength(0);

    // Navigating back to Backup via banner shows inline error + Retry and hides the shell banner.
    fireEvent.click(screen.getByRole("link", { name: "Open Backup" }));
    expect(await screen.findByRole("heading", { name: "Backup and recovery", level: 1 })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });

  it("surfaces 409 busy, 507 free-space margin, and mid-stream interruption distinctly from cancellation, then retries cleanly", async () => {
    const saved = captureDownloads();
    let attempt: "busy" | "disk" | "interrupted" | "ok" = "busy";

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/instance/recovery", pure: true, body: () => emptyRecovery() },
    ]);

    stubBackupFetch(() => {
      if (attempt === "busy") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              error: { code: "busy", message: "another backup is being downloaded; wait for it to finish" },
            }),
            { status: 409, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (attempt === "disk") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              error: {
                code: "no_room",
                message:
                  "the data volume has too little free space for the backup's snapshot (needs 12 MiB for core.db and WAL plus at least 256 MiB free margin)",
              },
            }),
            { status: 507, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (attempt === "interrupted") {
        const broken = new ReadableStream<Uint8Array<ArrayBuffer>>({
          start(controller) {
            controller.enqueue(new Uint8Array(1024));
            controller.error(new TypeError("stream reset"));
          },
        });
        return Promise.resolve(
          new Response(broken, {
            status: 200,
            headers: { "content-type": "application/zstd" },
          }),
        );
      }
      return Promise.resolve(
        new Response(new Uint8Array([0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x01]), {
          status: 200,
          headers: {
            "content-type": "application/zstd",
            "content-disposition": 'attachment; filename="picket-backup-retry.tar.zst"',
          },
        }),
      );
    });

    renderLive("/backup");
    await screen.findByRole("heading", { name: "Backup and recovery" });

    // 1. 409 busy.
    fireEvent.click(screen.getByRole("button", { name: "Download backup" }));
    expect(await screen.findByText(/Another instance backup is already in progress/i)).toBeInTheDocument();

    // 2. 507 preserves Core's actionable free-space margin message.
    attempt = "disk";
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(
      await screen.findByText(/needs 12 MiB for core\.db and WAL plus at least 256 MiB free margin/i),
    ).toBeInTheDocument();

    // 3. Mid-stream interruption shows an error (never "cancelled") and does not save a partial file.
    attempt = "interrupted";
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText(/The download was interrupted before it finished.*If it fails again, Core's log says why/i)).toBeInTheDocument();
    expect(screen.queryByText("Backup download cancelled.")).not.toBeInTheDocument();
    expect(saved).toHaveLength(0);

    // 4. Clean retry succeeds and saves the archive.
    attempt = "ok";
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(
      await screen.findByText(/Backup archive received; check your browser downloads to confirm it saved\./i),
    ).toBeInTheDocument();
    expect(saved).toHaveLength(1);
    expect(saved[0]?.name).toBe("picket-backup-retry.tar.zst");
    expect(saved[0]?.blob.size).toBe(6);
  });

  it("aborts an active backup safely without saving on explicit sign-out", async () => {
    const saved = captureDownloads();

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/instance/recovery", pure: true, body: () => emptyRecovery() },
      { method: "DELETE", path: "/session", status: 204, body: undefined },
    ]);

    const backup = stubHangingBackupFetch();

    renderLive("/backup");
    await screen.findByRole("heading", { name: "Backup and recovery" });

    fireEvent.click(screen.getByRole("button", { name: "Download backup" }));
    await screen.findByRole("button", { name: "Cancel" });

    // Open account menu and click Log out.
    fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Log out" }));

    expect(await screen.findByRole("heading", { name: "Sign in to Picket" })).toBeInTheDocument();
    expect(backup.aborted).toBe(true);
    expect(saved).toHaveLength(0);

    const unload = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(unload);
    expect(unload.defaultPrevented).toBe(false);
  });

  it("aborts an active backup safely without saving on session expiry", async () => {
    const saved = captureDownloads();
    let expired = false;

    mockApi([
      {
        method: "GET",
        path: "/session",
        refuses: true,
        body: () =>
          expired
            ? reply(401, { error: { code: "session_expired", message: "your session expired" } })
            : {
                id: "sess-1",
                user: "admin",
                provider: "local",
                created_at: "2026-12-18T00:00:00Z",
                expires_at: "2026-12-18T12:00:00Z",
                idle_timeout_s: 3600,
              },
      },
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/instance/recovery", pure: true, body: () => emptyRecovery() },
    ]);

    const backup = stubHangingBackupFetch();

    renderLive("/backup");
    await screen.findByRole("heading", { name: "Backup and recovery" });
    fireEvent.click(screen.getByRole("button", { name: "Download backup" }));
    await screen.findByRole("button", { name: "Cancel" });

    // Session expires over event socket close 4401 + session confirmation 401.
    expired = true;
    const ws = FakeWebSocket.instances.at(-1);
    expect(ws).toBeDefined();
    ws?.onclose?.({ code: 4401 });

    expect(await screen.findByRole("heading", { name: "Session expired" })).toBeInTheDocument();
    expect(backup.aborted).toBe(true);
    expect(saved).toHaveLength(0);
  });

  it("aborts an active backup safely without saving when Core dataset is replaced", async () => {
    const saved = captureDownloads();
    let dataset = "ds-live-1";

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity({ dataset }) },
      { method: "GET", path: "/instance/recovery", pure: true, body: () => emptyRecovery({ dataset }) },
    ]);

    const backup = stubHangingBackupFetch();

    const { qc } = renderLive("/backup");
    await screen.findByRole("heading", { name: "Backup and recovery" });
    fireEvent.click(screen.getByRole("button", { name: "Download backup" }));
    await screen.findByRole("button", { name: "Cancel" });

    // Core restarts on a recovered dataset and GET /identity returns the new dataset ID.
    dataset = "ds-live-2";
    await qc.refetchQueries({ queryKey: qk.identity });

    expect(await screen.findByText("Core data replaced")).toBeInTheDocument();
    await waitFor(() => expect(backup.aborted).toBe(true));
    expect(saved).toHaveLength(0);
    expect(screen.getByRole("button", { name: "Download backup" })).toBeDisabled();
  });

  it("shows the Core data replaced banner immediately when a write returns 409 dataset_replaced before GET /identity refreshes", async () => {
    const api = mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity({ dataset: "ds-live-1" }) },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => ({
          version: "v1",
          stored: [],
          read_only: [],
          release_keys: [],
          lanca: {
            fingerprint: "SHA256:lanca",
            zones: ["home.arpa"],
            created_at: "2026-12-01T00:00:00Z",
            download: "/lanca/ca.crt",
            pem: "",
            clock_synced: true,
            web_tls: "managed",
            listeners: [],
          },
          settings: {
            web: {
              port: 8443,
              tls: "managed",
              names: ["picket.home.arpa"],
              addresses: [],
              bind: null,
              cert_file: null,
              key_file: null,
              session_idle: "45m",
              session_lifetime: "12h",
            },
            downloads: { port: 8444, bind: null, http_port: null, public_url: null },
            edge_api: { port: 7443, bind: null },
            edge_dns: { name: "dns.home.arpa", port: 5335, dot_port: 853, doh_port: 9853 },
            lanca: { zones: ["home.arpa"] },
            retention: { short_term: "3d", long_term: "60d", raw_downloads_previous: 2 },
            feeds: { max_download_mib: 256, max_per_provider: 50 },
            dnssec: { audit: { enabled: true }, group: "cloudflare", dedupe_window: "1d", max_per_minute: 120 },
            crosscheck: { enabled: false, group: null, dedupe_window: "1d", max_per_minute: 60, negative: true, sinkhole: true },
            resolver: "system",
            metrics: { enabled: false, port: 9464, bind: null },
          },
        }),
      },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: () =>
          reply(409, {
            error: {
              code: "dataset_replaced",
              message: "an instance recovery replaced the data this page read; reload it and make the change again",
            },
          }),
      },
    ]);

    renderLive("/admin");
    const idleInput = await screen.findByRole("textbox", { name: "Idle timeout" });
    expect(screen.queryByText("Core data replaced")).not.toBeInTheDocument();

    fireEvent.change(idleInput, { target: { value: "75m" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(await screen.findByText("Core data replaced")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reload page" })).toBeInTheDocument();
    expect(
      screen.getByText(/Core's data was replaced by a recovery\. Reload the page to continue making changes\./i),
    ).toBeInTheDocument();
    const putCall = api.calls.find((c) => c.method === "PUT" && c.path === "/settings");
    expect(putCall?.headers.get("X-Picket-Dataset")).toBe("ds-live-1");
  });
});
