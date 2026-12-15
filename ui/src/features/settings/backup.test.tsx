// Settings → Backup and recovery (decision record 0240): the backup download, offline CLI
// recovery instructions, and read-only recovery/upgrade history.
import { beforeEach, describe, expect, it } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, reply } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { captureDownloads } from "@/test/downloads";
import { resetBackupJob, phaseText } from "./backup";
import type { RecoveryOperation } from "@/api/types";

const T = { timeout: 8000 };

const op = (patch: Partial<RecoveryOperation>): RecoveryOperation => ({
  id: "r-0123456789abcdef",
  phase: "completed",
  source: "cli",
  archive_bytes: 7,
  received_at: "2026-11-24T12:00:00.000000Z",
  updated_at: "2026-11-24T12:00:00.000000Z",
  backup: null,
  error: null,
  accepted_at: null,
  installed_at: null,
  finished_at: null,
  previous_kept_until: null,
  dataset: null,
  ...patch,
});

const view = (current: RecoveryOperation | null, recent: RecoveryOperation[] = []) => ({
  current,
  recent,
  dataset: "d-0000000000000001",
});

beforeEach(() => {
  resetBackupJob();
});

describe("the backup", () => {
  it("downloads under core's file name, says what it leaves out and that the file holds the keys", async () => {
    const user = userEvent.setup();
    const saved = captureDownloads();
    mockApi([
      { method: "GET", path: "/instance/recovery", body: view(null) },
      {
        method: "GET",
        path: "/instance/backup",
        body: "zstd bytes",
        headers: { "content-type": "application/zstd", "content-disposition": 'attachment; filename="picket-backup-a1b2-20261124-120000.tar.zst"' },
      },
    ]);
    renderApp("/settings?tab=export");
    expect(await screen.findByText("A backup doesn't contain:", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/holds this server's private keys/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Download a backup" }));
    await waitFor(() => expect(saved).toHaveLength(1), T);
    expect(saved[0]!.name).toBe("picket-backup-a1b2-20261124-120000.tar.zst");
    expect(await screen.findByText(/Backed up at/, undefined, T)).toBeInTheDocument();
  });

  it("says core's refusal in words", async () => {
    const user = userEvent.setup();
    captureDownloads();
    mockApi([
      { method: "GET", path: "/instance/recovery", body: view(null) },
      { method: "GET", path: "/instance/backup", body: reply(409, { error: { code: "busy", message: "another backup is being downloaded; wait for it to finish" } }) },
    ]);
    renderApp("/settings?tab=export");
    await user.click(await screen.findByRole("button", { name: "Download a backup" }, T));
    expect(await screen.findByText(/The backup failed: another backup is being downloaded/, undefined, T)).toBeInTheDocument();
  });
});

describe("recovery instructions and history", () => {
  it("explains how to restore offline with picket-core recover and renders recent CLI and upgrade outcomes", async () => {
    mockApi([
      {
        method: "GET",
        path: "/instance/recovery",
        body: view(null, [
          op({
            phase: "completed",
            finished_at: "2026-11-24T12:00:20.000000Z",
            previous_kept_until: "2026-12-01T12:00:20.000000Z",
          }),
          op({
            id: "r-fedcba9876543210",
            source: "upgrade",
            upgrade_to: "1.2.3",
            phase: "failed",
            error: "web port in use",
            finished_at: "2026-11-23T10:00:00.000000Z",
          }),
        ]),
      },
    ]);
    renderApp("/settings?tab=export");
    expect(await screen.findByText("What a recovery does:", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/sudo -u picket-core picket-core recover/)).toBeInTheDocument();
    expect(screen.getByText(/docker run --rm/)).toBeInTheDocument();
    expect(screen.queryByLabelText("Backup file")).toBeNull();
    expect(await screen.findByText("This instance was recovered from the backup.", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/from picket-core recover/)).toBeInTheDocument();
    expect(screen.getByText(/The state it replaced is kept on the server until/)).toBeInTheDocument();
    expect(screen.getByText("Core 1.2.3 failed to start. The previous instance data was restored.")).toBeInTheDocument();
    expect(screen.getByText("web port in use")).toBeInTheDocument();
  });

  it("says when core's recovery history can't be read and reads it again on Retry", async () => {
    const user = userEvent.setup();
    let fail = true;
    mockApi([
      {
        method: "GET",
        path: "/instance/recovery",
        body: () =>
          fail
            ? reply(503, { error: { code: "unavailable", message: "core can't read its recovery state now" } })
            : view(null, [op({ phase: "completed", finished_at: "2026-11-24T12:00:20.000000Z" })]),
      },
    ]);
    renderApp("/settings?tab=export");
    expect(await screen.findByText("core can't read its recovery state now", undefined, T)).toBeInTheDocument();
    fail = false;
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("This instance was recovered from the backup.", undefined, T)).toBeInTheDocument();
  });

  it("says each phase in words", () => {
    expect(phaseText(op({ phase: "accepted" }))).toMatch(/next start of core installs it/);
    expect(phaseText(op({ phase: "rejected" }))).toBe("The backup was refused. Nothing changed.");
    expect(phaseText(op({ phase: "failed", installed_at: "2026-11-24T12:00:05.000000Z" }))).toMatch(
      /went back to the state it had before\. What it installed stays on the server \(recovery\/failed\/\) for at least 7 days/,
    );
    expect(phaseText(op({ phase: "failed" }))).toBe("Core couldn't install the backup, so this instance is as it was.");
    expect(phaseText(op({ phase: "completed", upgrade_to: "1.2.3" }))).toBe("Core 1.2.3 started successfully.");
    expect(phaseText(op({ phase: "failed", upgrade_to: "1.2.3" }))).toContain("previous instance data was restored");
    expect(phaseText(op({ phase: "completed" }))).toBe("This instance was recovered from the backup.");
  });
});
