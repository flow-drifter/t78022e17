import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { FeedProviderDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import {
  buildProviderTrigger,
  describeTriggerKindSwitch,
  isTriggerDraftDirty,
  validateTriggerDraft,
} from "./provider-trigger";

async function choose(label: string, optionLabel: string) {
  fireEvent.click(await screen.findByRole("combobox", { name: label }));
  const opt = await screen.findByRole("option", { name: optionLabel });
  fireEvent.pointerDown(opt);
  fireEvent.mouseUp(opt);
  fireEvent.click(opt);
}

describe("provider trigger helpers (#1278)", () => {
  it("preserves nondefault cron jitter/min_interval and SQS match/backstop/min_interval on same-kind edits", () => {
    const cronSaved: FeedProviderDef["trigger"] = {
      kind: "cron",
      cron: "17 */6 * * *",
      jitter: "5m",
      min_interval: "15m",
    };
    expect(buildProviderTrigger(cronSaved, { cron: "0 */4 * * *" })).toEqual({
      kind: "cron",
      cron: "0 */4 * * *",
      jitter: "5m",
      min_interval: "15m",
    });

    const sqsSaved: FeedProviderDef["trigger"] = {
      kind: "sqs",
      queue: "q1",
      match: [{ path: "$.list", is: '== "malware"' }],
      backstop: "6h",
      min_interval: "10m",
    };
    expect(buildProviderTrigger(sqsSaved, { queue: "q2" })).toEqual({
      kind: "sqs",
      queue: "q2",
      match: [{ path: "$.list", is: '== "malware"' }],
      backstop: "6h",
      min_interval: "10m",
    });
  });

  it("validates cron, durations, queue, and SQS match conditions matching Core bounds", () => {
    const dynErr = validateTriggerDraft({ kind: "dynamic", min_interval: "2m" }, { min_interval: "30s" });
    expect(dynErr["trigger.min_interval"]).toMatch(/1m–7d/);

    const cronErr = validateTriggerDraft({ kind: "cron", cron: "0 * * * *" }, { cron: "0 0 30 2 *", jitter: "2d" });
    expect(cronErr["trigger.cron"]).toMatch(/never runs/);
    expect(cronErr["trigger.jitter"]).toMatch(/0s–1d/);

    // Forms the preview can't read are left to Core, which accepts most of them.
    for (const cron of ["0 0 * * FRI-SUN", "0 0 15W * *", "0 0 * * 5#2", "*/30 * * * * *", "bad cron"]) {
      expect(validateTriggerDraft({ kind: "cron", cron: "0 * * * *" }, { cron })).toEqual({});
    }
    const minutes = `${"0,".repeat(59)}0`;
    expect(validateTriggerDraft({ kind: "cron", cron: "0 * * * *" }, { cron: `${minutes} * * * *` })).toEqual({});
    expect(
      validateTriggerDraft({ kind: "cron", cron: "0 * * * *" }, { cron: `${minutes},0 * * * *` })["trigger.cron"],
    ).toMatch(/over 128 bytes/);

    const sqsErr = validateTriggerDraft(
      { kind: "sqs", queue: "" },
      {
        queue: "",
        backstop: "8d",
        match: [{ id: "m1", path: "  ", is: "== 1" }],
      },
    );
    expect(sqsErr["trigger.queue"]).toMatch(/Select an SQS queue/);
    expect(sqsErr["trigger.backstop"]).toMatch(/1m–7d/);
    expect(sqsErr["trigger.match[0]"]).toMatch(/JSONPath/);
    // New SQS triggers allow 0s client-side so Core enforces module receives_sqs_messages capability.
    expect(
      validateTriggerDraft({ kind: "dynamic", min_interval: "2m" }, { kind: "sqs", queue: "q1", min_interval: "0s" }),
    ).toEqual({});
    expect(isTriggerDraftDirty({ kind: "dynamic", min_interval: "2m" }, { min_interval: "2m" })).toBe(false);
    expect(isTriggerDraftDirty({ kind: "dynamic", min_interval: "2m" }, { min_interval: "15m" })).toBe(true);
  });

  it("describes explicit resets when switching trigger kind while preserving min_interval", () => {
    const sqsSaved: FeedProviderDef["trigger"] = {
      kind: "sqs",
      queue: "q1",
      match: [{ path: "$.list" }, { path: "$.kind", is: '== "dns"' }],
      backstop: "6h",
      min_interval: "10m",
    };
    const msg = describeTriggerKindSwitch(sqsSaved, "cron", [
      { id: "q1", name: "Primary Queue", queue_url: "https://sqs.us-east-1.amazonaws.com/123456789012/p", access_key_id: "AKIA1234567890123456", secret_access_key: "${secret:aws}" },
    ]);
    expect(msg).toContain("Primary Queue");
    expect(msg).toContain("backstop (6h)");
    expect(msg).toContain("2 message match conditions");
    expect(msg).toContain("Minimum interval (10m) is preserved");
  });
});

describe("provider trigger live editor (#1278)", () => {
  it("preserves cron jitter/min_interval, previews UTC runs, persists across reload, and handles rejected saves", async () => {
    let stored: FeedProviderDef = {
      id: "sched-p",
      name: "Scheduled Provider",
      module: "http",
      enabled: true,
      config: { url: "https://lists.example/a.txt" },
      trigger: { kind: "cron", cron: "17 */6 * * *", jitter: "5m", min_interval: "15m" },
    };
    let rejectOnce = true;

    const api = mockApi([
      { path: "/feed-providers", body: () => ({ items: [stored] }) },
      { path: "/feed-providers/sched-p/resolved", body: () => ({ stored, effective: stored, revision: "rev-1" }) },
      { path: "/sqs-queues", body: { items: [] } },
      { path: "/secrets", body: { items: [] } },
      { path: "/proxies", body: { items: [] } },
      { path: "/trust-stores", body: { items: [] } },
      {
        method: "PUT",
        path: "/feed-providers/sched-p",
        body: (c: Call) => {
          if (rejectOnce) {
            rejectOnce = false;
            return reply(422, {
              error: {
                code: "validation",
                message: "Validation failed",
                issues: [{ severity: "error", field: "trigger.cron", message: "server rejected cron expression" }],
              },
            });
          }
          stored = c.body as FeedProviderDef;
          return { id: "sched-p", entity: stored, warnings: [] };
        },
      },
    ]);

    window.history.replaceState(null, "", "/feed-providers/sched-p/settings");
    const first = render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);

    const cronInput = await screen.findByLabelText("Cron expression");
    expect(cronInput).toHaveValue("17 */6 * * *");
    expect(screen.getByLabelText("Jitter")).toHaveValue("5m");
    expect(screen.getByLabelText("Minimum interval")).toHaveValue("15m");
    expect(screen.getByRole("status", { name: "Schedule preview (UTC)" })).toHaveTextContent(/Next .* UTC/);

    // A schedule that never runs flags inline and isn't sent.
    fireEvent.change(cronInput, { target: { value: "0 0 30 2 *" } });
    expect(screen.getByText(/never runs/)).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Apply Changes" })).toBeEnabled());
    expect(api.calls.filter((c) => c.method === "PUT")).toHaveLength(0);

    // One the preview can't read is Core's to judge: first save rejected -> keeps draft & shows field error.
    fireEvent.change(cronInput, { target: { value: "0 0 * * FRI-SUN" } });
    expect(screen.getByRole("status", { name: "Schedule preview (UTC)" })).toHaveTextContent(/No preview/);
    expect(cronInput).toHaveAttribute("aria-invalid", "false");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect((await screen.findAllByText("server rejected cron expression")).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByLabelText("Cron expression")).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByLabelText("Cron expression")).toHaveValue("0 0 * * FRI-SUN");

    // Retry succeeds and preserves jitter + min_interval.
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const puts = api.calls.filter((c) => c.method === "PUT" && c.path === "/feed-providers/sched-p");
      expect(puts).toHaveLength(2);
      expect((puts[1]?.body as FeedProviderDef).trigger).toEqual({
        kind: "cron",
        cron: "0 0 * * FRI-SUN",
        jitter: "5m",
        min_interval: "15m",
      });
    });
    first.unmount();

    // Reload verifies persisted settings from Core.
    window.history.replaceState(null, "", "/feed-providers/sched-p/settings");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    expect(await screen.findByLabelText("Cron expression")).toHaveValue("0 0 * * FRI-SUN");
    expect(screen.getByLabelText("Jitter")).toHaveValue("5m");
    expect(screen.getByLabelText("Minimum interval")).toHaveValue("15m");
  });

  it("preserves SQS match/backstop/min_interval on queue switch, warns on kind change, and preserves preset inheritance", async () => {
    let sqsStored: FeedProviderDef = {
      id: "sqs-p",
      name: "SQS Provider",
      module: "http",
      enabled: true,
      config: { url: "https://lists.example/sqs.txt" },
      trigger: {
        kind: "sqs",
        queue: "q1",
        match: [{ path: "$.list", is: '== "malware"' }],
        backstop: "6h",
        min_interval: "10m",
      },
    };
    const presetStored: FeedProviderDef = {
      id: "preset-p",
      name: "Preset Provider",
      module: "http",
      preset: "oisd",
      enabled: true,
      config: {},
    };
    const presetEffective: FeedProviderDef = {
      ...presetStored,
      config: { url: "https://preset.example/list.txt" },
      trigger: { kind: "dynamic", min_interval: "1h" },
    };

    const api = mockApi([
      { path: "/feed-providers", body: () => ({ items: [sqsStored, presetEffective] }) },
      { path: "/feed-providers/sqs-p/resolved", body: () => ({ stored: sqsStored, effective: sqsStored, revision: "r1" }) },
      { path: "/feed-providers/preset-p/resolved", body: () => ({ stored: presetStored, effective: presetEffective, revision: "r2" }) },
      {
        path: "/sqs-queues",
        body: {
          items: [
            { id: "q1", name: "Queue One", queue_url: "https://sqs.us-east-1.amazonaws.com/123456789012/q1", access_key_id: "AKIA1234567890123456", secret_access_key: "${secret:s}" },
            { id: "q2", name: "Queue Two", queue_url: "https://sqs.us-east-1.amazonaws.com/123456789012/q2", access_key_id: "AKIA1234567890123456", secret_access_key: "${secret:s}" },
          ],
        },
      },
      { path: "/secrets", body: { items: [] } },
      { path: "/proxies", body: { items: [] } },
      { path: "/trust-stores", body: { items: [] } },
      {
        method: "PUT",
        path: "/feed-providers/sqs-p",
        body: (c: Call) => {
          sqsStored = c.body as FeedProviderDef;
          return { id: "sqs-p", entity: sqsStored, warnings: [] };
        },
      },
      {
        method: "PUT",
        path: "/feed-providers/preset-p",
        body: (c: Call) => ({ id: "preset-p", entity: c.body, warnings: [] }),
      },
    ]);

    // 1. Switch SQS queue -> preserves match, backstop, and min_interval.
    window.history.replaceState(null, "", "/feed-providers/sqs-p/settings");
    const first = render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    expect(await screen.findByLabelText("Backstop interval")).toHaveValue("6h");
    expect(screen.getByLabelText("Condition 1 path")).toHaveValue("$.list");
    expect(screen.getByLabelText("Condition 1 comparison")).toHaveValue('== "malware"');

    // Preview explicit reset notice when temporarily switching kind to Automatic, then switch back without losing conditions.
    await choose("Check schedule", "Automatic");
    expect(await screen.findByText(/will clear the saved SQS queue \(Queue One\), backstop \(6h\), 1 message match condition/)).toBeVisible();
    await choose("Check schedule", "When a queue says so");
    expect(screen.getByLabelText("Condition 1 path")).toHaveValue("$.list");

    // Switch queue to Queue Two and save.
    await choose("SQS queue", "Queue Two");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const put = api.calls.find((c) => c.method === "PUT" && c.path === "/feed-providers/sqs-p");
      expect((put?.body as FeedProviderDef).trigger).toEqual({
        kind: "sqs",
        queue: "q2",
        match: [{ path: "$.list", is: '== "malware"' }],
        backstop: "6h",
        min_interval: "10m",
      });
    });
    first.unmount();

    // 2. Unrelated rename on a preset provider preserves inherited trigger (trigger stays omitted from stored intent).
    window.history.replaceState(null, "", "/feed-providers/preset-p/settings");
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    const nameInput = await screen.findByLabelText("Name");
    expect(screen.getByLabelText("Minimum interval")).toHaveValue("1h");
    fireEvent.change(nameInput, { target: { value: "Renamed Preset" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      const put = api.calls.find((c) => c.method === "PUT" && c.path === "/feed-providers/preset-p");
      expect(put).toBeDefined();
      const body = put?.body as Record<string, unknown>;
      expect(body.name).toBe("Renamed Preset");
      expect(Object.hasOwn(body, "trigger")).toBe(false);
    });
  });
});
