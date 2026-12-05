// Settings → Backup and restore: the export download, what a chosen file is, what a restore of
// it would do to what core has now, the gate before a restore, and each way a restore can end.
import { beforeEach, describe, expect, it } from "vitest";
import { act, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ApiError } from "@/api/errors";
import { beforeRestoreEvent, restoreSent, resyncForRestore, useUiEvent } from "@/api/events";
import { qk } from "@/api/queries";
import { mockApi, mutations, reply, type Call } from "@/test/mock-api";
import { areaOfKind } from "@/test/alerts";
import { renderApp } from "@/test/render";
import { W5, captured, capturedEvent } from "@/test/core-w5";
import { captureDownloads } from "@/test/downloads";
import { FakeXhr, fakeXhr } from "@/test/xhr";
import fixtures from "@/test/fixtures/core.json";
import { resetExportJob } from "./backup";
import { exportRefusal, normalZones, readRestorePreview, scanExportRoot, scanExportText } from "./export-file";

const T = { timeout: 8000 };
type Doc = { format_version: number; configuration: { settings: Record<string, unknown>; secrets?: { name: string }[]; edges?: { id: string; name: string }[] } } & Record<string, unknown>;
const doc = W5["GET /config/export"] as unknown as Doc;
const file = (content: string | Uint8Array, name = "picket-config-2026-11-24.json") => new File([content as BlobPart], name, { type: "application/json" });
const coreError = (status: number, code: string, message: string, issues?: unknown[]) => reply(status, { error: { code, message, ...(issues ? { issues } : {}) } });
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const RESTORED = { restored: true, generation: 1, missing_secrets: [], warnings: [] };
interface FakeSocket {
  open(): void;
  emit(data: unknown): void;
  onclose: (() => void) | null;
}
const sockets = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances;
const socket = () => sockets().at(-1)!;
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));
/** Core's `restore` event (RestoreEvent). */
const restoreEvent = (generation: number) => ({ type: "restore", data: { at: "2026-11-23T12:00:00.000000Z", generation } });

beforeEach(() => {
  resetExportJob();
  // The restore is sent with XMLHttpRequest (it says how much of the file was sent): here it
  // goes through the mocked fetch, the upload's events being the test's to steer.
  fakeXhr();
});

async function choose(user: ReturnType<typeof userEvent.setup>, f: File) {
  await user.upload(await screen.findByLabelText("Export file to restore", undefined, T), f);
}

/** Past the gate and the confirmation: restore the chosen file. */
async function restore(user: ReturnType<typeof userEvent.setup>) {
  const gate = screen.queryByRole("checkbox", { name: "Restore without a fresh export of the current configuration" });
  if (gate && gate.getAttribute("aria-checked") !== "true") await user.click(gate);
  await user.click(await screen.findByRole("button", { name: "Restore configuration…" }, T));
  await user.click(within(await screen.findByRole("alertdialog", undefined, T)).getByRole("button", { name: "Restore configuration" }));
}

const outcome = () => screen.findByTestId("restore-outcome", undefined, T);

describe("an export file", () => {
  it("says each refusal of the export and the restore in words", () => {
    expect(exportRefusal(new ApiError(409, "busy", "x"), "export")).toMatch(/Another export is being written or downloaded/);
    expect(exportRefusal(new ApiError(409, "busy", "x"), "restore")).toMatch(/Another restore is running.*Nothing was changed/);
    expect(exportRefusal(new ApiError(413, "too_large", "x"), "restore")).toMatch(/larger than a config export can be \(1 GiB\)/);
    expect(exportRefusal(new ApiError(408, "timeout", "x"), "restore")).toMatch(/upload stalled.*Nothing was changed/);
    expect(exportRefusal(new ApiError(507, "insufficient_storage", "the data disk has too little free space"), "export")).toMatch(/Free space on core's data disk/);
    expect(exportRefusal(new ApiError(422, "invalid", "the export has a part the restore wouldn't read"), "export")).toBe("the export has a part the restore wouldn't read");
  });

  it("is told from its top level, wherever format_version stands, without reading the whole file", async () => {
    expect(scanExportText(JSON.stringify(doc))).toMatchObject({ kind: "export", format: 1 });
    expect(scanExportText('{"picket_feed_export": 1, "feed": {}}')).toEqual({ kind: "feed-export" });
    expect(scanExportText("[1, 2]")).toEqual({ kind: "not-object" });
    expect(scanExportText('{"configuration": {}}')).toEqual({ kind: "no-format" });
    expect(scanExportText('{"configuration": {"a": 1')).toEqual({ kind: "unknown" });
    // Sorted keys put format_version after the large parts: found past the first chunk, as core accepts it.
    const sorted = JSON.stringify({ alerts: [], configuration: { filler: "x".repeat(6000) }, format_version: 1 });
    expect(await scanExportRoot(new Blob([sorted]), { chunk: 1024 })).toMatchObject({ kind: "export", format: 1 });
    expect(await scanExportRoot(new Blob([sorted]), { chunk: 1024, budget: 2048 })).toEqual({ kind: "unknown" });
  });

  it("gives the parts the page compares with the current configuration, or nothing when it cannot be parsed", async () => {
    const preview = await readRestorePreview(new Blob([JSON.stringify({ format_version: 1, configuration: { secrets: [{ name: "token" }], edges: [{ id: "e-1", name: "Garage" }], settings: { "web.port": 9000 } } })]));
    expect(preview).toEqual({ secrets: [{ name: "token", hasValue: false }], edges: [{ id: "e-1", name: "Garage" }], networks: [], settings: { "web.port": 9000 } });
    expect(await readRestorePreview(new Blob(["{not json"]))).toBeNull();
    // A value written into the file is noted, never kept.
    const withValue = await readRestorePreview(new Blob([JSON.stringify({ format_version: 1, configuration: { secrets: [{ name: "token", value: "s3cret" }] } })]));
    expect(withValue?.secrets).toEqual([{ name: "token", hasValue: true }]);
    expect(JSON.stringify(withValue)).not.toContain("s3cret");
  });

  it("handles malformed JSON shapes safely without throwing", async () => {
    // Omitted optional sections preserve existing defaults.
    expect(await readRestorePreview(new Blob([JSON.stringify({ format_version: 1 })]))).toEqual({
      secrets: [],
      edges: [],
      networks: [],
      settings: {},
    });
    expect(await readRestorePreview(new Blob([JSON.stringify({ format_version: 1, configuration: {} })]))).toEqual({
      secrets: [],
      edges: [],
      networks: [],
      settings: {},
    });
    // Exported secrets carry `value: null`; omitted edge `name` falls back to `id`.
    expect(
      await readRestorePreview(
        new Blob([
          JSON.stringify({
            format_version: 1,
            configuration: {
              secrets: [{ name: "stored_only", value: null }, { name: "has", value: "pw" }],
              edges: [{ id: "e-1", name: null }, { id: "e-2", name: "Edge 2" }],
            },
          }),
        ]),
      ),
    ).toEqual({
      secrets: [
        { name: "stored_only", hasValue: false },
        { name: "has", hasValue: true },
      ],
      edges: [
        { id: "e-1", name: "e-1" },
        { id: "e-2", name: "Edge 2" },
      ],
      networks: [],
      settings: {},
    });
    // Malformed top-level values, collections, or entries return null so the preview never predicts false deletions.
    for (const raw of [
      "null",
      "[]",
      "123",
      '"str"',
      JSON.stringify({ configuration: "bad" }),
      JSON.stringify({ configuration: [] }),
      JSON.stringify({ configuration: null }),
      JSON.stringify({ format_version: 1, configuration: { secrets: "bad" } }),
      JSON.stringify({ format_version: 1, configuration: { secrets: {} } }),
      JSON.stringify({ format_version: 1, configuration: { secrets: null } }),
      JSON.stringify({ format_version: 1, configuration: { secrets: [null] } }),
      JSON.stringify({ format_version: 1, configuration: { secrets: [{ name: 123 }] } }),
      JSON.stringify({ format_version: 1, configuration: { secrets: [{ name: "ok", value: 999 }] } }),
      JSON.stringify({ format_version: 1, configuration: { edges: 42 } }),
      JSON.stringify({ format_version: 1, configuration: { edges: {} } }),
      JSON.stringify({ format_version: 1, configuration: { edges: ["bad"] } }),
      JSON.stringify({ format_version: 1, configuration: { edges: [{ id: 1, name: "x" }] } }),
      JSON.stringify({ format_version: 1, configuration: { edges: [{ id: "e-1", name: 42 }] } }),
      JSON.stringify({ format_version: 1, configuration: { settings: [] } }),
      JSON.stringify({ format_version: 1, configuration: { settings: null } }),
    ]) {
      expect(await readRestorePreview(new Blob([raw]))).toBeNull();
    }
  });

  it("compares LAN CA zones as core does: a set, case and a trailing dot aside", () => {
    expect(normalZones(["Home.Arpa.", " lan.example ", "home.arpa"])).toEqual(["home.arpa", "lan.example"]);
    expect(normalZones(["lan.example", "home.arpa"])).toEqual(normalZones(["HOME.ARPA", "lan.example."]));
    expect(normalZones(["lan.example...", "...", "a.b"])).toEqual(["", "a.b", "lan.example"]);
    expect(normalZones([`x${".".repeat(200_000)}y`])).toEqual([`x${".".repeat(200_000)}y`]);
  });
});

describe("Export configuration", () => {
  it("downloads the export under core's file name, says when, and says what an export leaves out", async () => {
    const user = userEvent.setup();
    const saved = captureDownloads();
    mockApi([{ method: "GET", path: "/config/export", body: JSON.stringify(doc), headers: { "content-type": "application/json", "content-disposition": 'attachment; filename="picket-config-2026-11-24.json"' } }]);
    renderApp("/settings?tab=export");
    expect(await screen.findByText("An export is not a full backup. It does not contain:", undefined, T)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Export configuration" }));
    await waitFor(() => expect(saved).toHaveLength(1), T);
    expect(saved[0]!.name).toBe("picket-config-2026-11-24.json");
    expect(JSON.parse(await saved[0]!.blob.text())).toEqual(doc);
    expect(saved[0]!.blob.type).toBe("application/json");
    expect(await screen.findByText(/^Exported at .*The file is in this browser's downloads\.$/, undefined, T)).toBeInTheDocument();
  });

  it("runs one export at a time, and Cancel ends it without saving a file", async () => {
    const user = userEvent.setup();
    const saved = captureDownloads();
    // Core is still writing the export; its answer arrives after the Cancel and is dropped.
    let answer: (body: string) => void = () => undefined;
    const { calls } = mockApi([{ method: "GET", path: "/config/export", body: () => new Promise<string>((r) => (answer = r)) }]);
    renderApp("/settings?tab=export");
    await user.click(await screen.findByRole("button", { name: "Export configuration" }, T));
    const busy = await screen.findByRole("button", { name: "Core is writing the export…" }, T);
    expect(busy).toBeDisabled();
    // Still running after a look at another tab: its Cancel stays reachable.
    await user.click(screen.getByRole("tab", { name: "Identity" }));
    await user.click(screen.getByRole("tab", { name: "Backup and restore" }));
    expect(await screen.findByRole("button", { name: "Core is writing the export…" }, T)).toBeDisabled();
    expect(gets(calls, "/config/export")).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: "Cancel the export" }));
    answer(JSON.stringify(doc));
    expect(await screen.findByText("The export was cancelled. No file was saved.", undefined, T)).toBeInTheDocument();
    expect(saved).toHaveLength(0);
  });

  it("shows how much has arrived of core's Content-Length, and Cancel ends the download (core's export slot is released) without saving", async () => {
    const user = userEvent.setup();
    const saved = captureDownloads();
    mockApi();
    let cancelled = false;
    const real = globalThis.fetch;
    globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      if (!String(input instanceof Request ? input.url : input).endsWith("/config/export")) return real(input, init);
      const body = new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(new Uint8Array(1024 * 1024));
        },
        cancel() {
          cancelled = true;
        },
      });
      return new Response(body, {
        status: 200,
        headers: { "content-type": "application/json", "content-length": String(3 * 1024 * 1024), "content-disposition": 'attachment; filename="picket-config-2026-11-24.json"' },
      });
    };
    try {
      renderApp("/settings?tab=export");
      await user.click(await screen.findByRole("button", { name: "Export configuration" }, T));
      const figure = await screen.findByText("1.0 MiB of 3.0 MiB (33 %)", { exact: false }, T);
      // The figure moves with every megabyte and is for the eye; what is announced moves by quarters.
      expect(figure).toHaveAttribute("aria-hidden", "true");
      expect(document.querySelector("[data-slot=export-announcement]")).toHaveTextContent("25 % of the export has arrived.");
      expect(document.querySelector("[data-slot=export-announcement]")).toHaveAttribute("role", "status");
      expect(screen.getByRole("button", { name: "Downloading the export…" })).toBeDisabled();
      // A look at another tab keeps the download and its Cancel.
      await user.click(screen.getByRole("tab", { name: "Identity" }));
      await user.click(screen.getByRole("tab", { name: "Backup and restore" }));
      await user.click(await screen.findByRole("button", { name: "Cancel the export" }, T));
      await waitFor(() => expect(cancelled).toBe(true), T);
      expect(await screen.findByRole("button", { name: "Export configuration" }, T)).toBeEnabled();
      expect(await screen.findByText("The export was cancelled. No file was saved.", undefined, T)).toBeInTheDocument();
      expect(saved).toHaveLength(0);
      expect(screen.queryByText("The configuration was not exported")).toBeNull();
    } finally {
      globalThis.fetch = real;
    }
  });

  it("explains core's refusal of an export on the page", async () => {
    const user = userEvent.setup();
    mockApi([{ method: "GET", path: "/config/export", refuses: true, body: () => coreError(409, "busy", "an export is running") }]);
    renderApp("/settings?tab=export");
    await user.click(await screen.findByRole("button", { name: "Export configuration" }, T));
    const alert = (await screen.findByText("The configuration was not exported", undefined, T)).closest("[role=alert]") as HTMLElement;
    expect(alert).toHaveTextContent("Another export is being written or downloaded");
  });
});

describe("Restore configuration", () => {
  it("is not offered until the current configuration was exported here or the admin goes on without", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "PUT", path: "/config/export", body: RESTORED }]);
    renderApp("/settings?tab=export");
    await choose(user, file(JSON.stringify(doc)));
    expect(await screen.findByTestId("export-head", undefined, T)).toHaveTextContent("A configuration export from picket-core 0.1.0");
    const button = await screen.findByRole("button", { name: "Restore configuration…" }, T);
    expect(button).toBeDisabled();
    await user.click(screen.getByRole("checkbox", { name: "Restore without a fresh export of the current configuration" }));
    await waitFor(() => expect(button).toBeEnabled(), T);
    await user.click(button);
    // The confirmation's focus starts on Cancel; declining sends nothing.
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    expect(dialog).toHaveTextContent("you chose to go on without a fresh export");
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(mutations(calls)).toHaveLength(0);
  });

  it("says what the restore removes, compared with what core has now", async () => {
    const user = userEvent.setup();
    const edges = fixtures["/edges"] as { items: { id: string; name: string }[] };
    mockApi([
      { method: "GET", path: "/secrets", body: { items: [{ name: "kept", has_value: true, source: "local", writable: true, edges: [] }, { name: "aws_key", has_value: true, source: "local", writable: true, edges: [] }], next_cursor: null } },
      { method: "GET", path: "/edges/pending", body: { items: [{ key: "SHA256:x", key_path: "x", first_seen: "2026-11-24T00:00:00Z", last_seen: "2026-11-24T00:00:00Z" }], next_cursor: null } },
    ]);
    renderApp("/settings?tab=export");
    const f = {
      ...doc,
      configuration: {
        ...doc.configuration,
        secrets: [{ name: "kept" }, { name: "new_token" }, { name: "typed_in", value: "s3cret-value" }],
        edges: [],
        settings: { ...doc.configuration.settings, "web.port": 9999, "web.key_file": "/etc/picket/other.key", "web.session_lifetime": "10m", "lanca.zones": ["HOME.ARPA."] },
      },
    };
    await choose(user, file(JSON.stringify(f)));
    const impact = (await screen.findByText("Replaced or removed", undefined, T)).closest("[data-slot=impact]") as HTMLElement;
    await waitFor(() => expect(impact).toHaveTextContent("1 stored secret is deleted with its value, because the file does not name it: aws_key."), T);
    expect(impact).toHaveTextContent("1 secret the file names has no value here: new_token.");
    expect(impact).toHaveTextContent(edges.items.length === 1 ? "1 edge is removed" : `${edges.items.length} edges are removed`);
    expect(impact).toHaveTextContent(edges.items[0]!.name);
    expect(impact).toHaveTextContent("1 edge key waiting for approval is dropped.");
    expect(impact).toHaveTextContent(/(Its|Their) temporary allows and the requests waiting for (it|them) go too\./);
    expect(impact).toHaveTextContent("This browser may lose access. The file's access settings differ from the current ones (Web port, Private key file).");
    expect(impact).toHaveTextContent("This browser may be signed out. The file's sign-in limits are shorter than the current ones (Longest sign-in)");
    // A value written into the file is stored: said by name, the value never shown.
    expect(impact).toHaveTextContent("1 secret takes the value written in the file, over the stored value where there is one: typed_in.");
    expect(document.body).not.toHaveTextContent("s3cret-value");
    expect(impact).toHaveTextContent("Alerts with their evidence, the change history and the feed check history are replaced by the file's.");
    expect(impact).toHaveTextContent("The query log, the charts, the feed download history, DNSSEC audit results, lookup verdicts and blocks, edge events, safety findings and warnings (resolved ones too) and everything queued are deleted.");
    const kept = screen.getByText("Kept", { selector: "p" }).closest("[data-slot=impact]") as HTMLElement;
    expect(kept).toHaveTextContent("This server's identity, the LAN CA with its keys and the administrator password.");
    expect(kept).toHaveTextContent("The stored value of every secret the file names without a value of its own.");
    expect(kept).toHaveTextContent("For each edge the file contains: what it last reported, its temporary allows and the requests waiting for it.");
    // The same zones written another way are the same zones, as for core: the restore is offered.
    expect(screen.queryByText("This file cannot be restored here yet")).toBeNull();
  });

  it("handles non-array lanca.zones and non-string session durations in a restore preview without throwing", async () => {
    const user = userEvent.setup();
    mockApi();
    renderApp("/settings?tab=export");
    const malformed = {
      ...doc,
      configuration: {
        ...doc.configuration,
        settings: {
          ...doc.configuration.settings,
          "lanca.zones": "home.arpa",
          "web.session_lifetime": 12345,
          "web.session_idle": { bad: true },
          "web.port": 9999,
        },
      },
    };
    await choose(user, file(JSON.stringify(malformed)));
    const impact = (await screen.findByText("Replaced or removed", undefined, T)).closest("[data-slot=impact]") as HTMLElement;
    await waitFor(() => expect(impact).toHaveTextContent("This browser may lose access. The file's access settings differ from the current ones (Web port)."), T);
    expect(screen.queryByText("This browser may be signed out.")).toBeNull();
    expect(screen.queryByText("This file cannot be restored here yet")).toBeNull();
  });

  it("shows comparison as unavailable without predicting deletions for malformed secrets or edges", async () => {
    const user = userEvent.setup();
    mockApi([
      { method: "GET", path: "/secrets", body: { items: [{ name: "aws_key", has_value: true, source: "local", writable: true, edges: [] }], next_cursor: null } },
    ]);
    renderApp("/settings?tab=export");
    const malformedSecrets = {
      ...doc,
      configuration: {
        ...doc.configuration,
        secrets: "not-a-list",
      },
    };
    await choose(user, file(JSON.stringify(malformedSecrets)));
    await waitFor(() => expect(document.querySelector("[data-slot=no-preview]")).toHaveTextContent("The page could not read the file's content"), T);
    expect(document.body).not.toHaveTextContent("stored secret is deleted");
    expect(document.body).not.toHaveTextContent("edge is removed");
    expect(document.body).not.toHaveTextContent("edges are removed");

    const malformedEdges = {
      ...doc,
      configuration: {
        ...doc.configuration,
        edges: { bad: true },
      },
    };
    await choose(user, file(JSON.stringify(malformedEdges)));
    await waitFor(() => expect(document.querySelector("[data-slot=no-preview]")).toHaveTextContent("The page could not read the file's content"), T);
    expect(document.body).not.toHaveTextContent("stored secret is deleted");
    expect(document.body).not.toHaveTextContent("edge is removed");
    expect(document.body).not.toHaveTextContent("edges are removed");
  });

  it("works when the settings cannot be read: says what it could not compare, and still restores", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([
      { method: "GET", path: "/settings", refuses: true, body: () => coreError(500, "internal", "the settings could not be loaded") },
      { method: "PUT", path: "/config/export", body: RESTORED },
    ]);
    renderApp("/settings?tab=export");
    // The export, the way back, is there without the settings.
    expect(await screen.findByRole("button", { name: "Export configuration" }, T)).toBeEnabled();
    await choose(user, file(JSON.stringify(doc)));
    await screen.findByTestId("export-head", undefined, T);
    await waitFor(() => expect(document.querySelector("[data-slot=impact-unknown]")).toHaveTextContent("whether the file's access settings and LAN CA zones match this server's"), T);
    await restore(user);
    await waitFor(async () => expect(await outcome()).toHaveAttribute("data-state", "restored"), T);
    expect(mutations(calls).filter((c) => c.path === "/config/export")).toHaveLength(1);
  });

  it("refuses before sending a file core would refuse: other LAN CA zones, a feed export, not an export, larger than 1 GiB; and only warns when it cannot tell", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi();
    renderApp("/settings?tab=export");
    await choose(user, file(JSON.stringify({ ...doc, configuration: { ...doc.configuration, settings: { ...doc.configuration.settings, "lanca.zones": ["example.arpa"] } } })));
    const blocked = (await screen.findByText("This file cannot be restored here yet", undefined, T)).closest("[role=alert]") as HTMLElement;
    expect(blocked).toHaveTextContent("Its LAN CA zones (example.arpa) differ from this server's (home.arpa)");
    expect(within(blocked).getByRole("link", { name: "LAN CA" })).toHaveAttribute("href", "/lan-ca");
    await user.click(screen.getByRole("checkbox", { name: "Restore without a fresh export of the current configuration" }));
    expect(screen.getByRole("button", { name: "Restore configuration…" })).toBeDisabled();
    await choose(user, file('{"picket_feed_export": 1, "feed": {}}', "feed.json"));
    expect(await screen.findByText("This is the export of one feed, not of the configuration. Import it under Feeds.", undefined, T)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Restore configuration…" })).toBeNull();
    await choose(user, file('{"configuration": {}}', "other.json"));
    expect(await screen.findByText("This is not a configuration export: it has no format_version at its top level.", undefined, T)).toBeInTheDocument();
    const big = file(JSON.stringify(doc), "big.json");
    Object.defineProperty(big, "size", { value: 1024 * 1024 * 1024 + 1 });
    await choose(user, big);
    expect(await screen.findByText("The file is larger than a configuration export can be (1 GiB).", undefined, T)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Restore configuration…" })).toBeNull();
    // Cut short before format_version: the page cannot tell, core can. It warns and still offers the restore.
    await choose(user, file('{"configuration": {"profiles": [', "cut.json"));
    expect(await screen.findByText(/The page could not find format_version at the file's top level/, undefined, T)).toBeInTheDocument();
    expect(await screen.findByText(/The page could not read the file's content: which secrets and edges it leaves out/, undefined, T)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Restore configuration…" })).toBeEnabled();
    expect(mutations(calls)).toHaveLength(0);
  });

  it("sends the file as it is, without a byte-order mark, and keeps the outcome on the page: missing secrets and core's warnings", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "PUT", path: "/config/export", body: { restored: true, generation: 1, missing_secrets: ["aws_secret"], warnings: ["the edges' configs could not be rendered yet"] } }]);
    renderApp("/settings?tab=export");
    const text = JSON.stringify(doc);
    const bytes = new Uint8Array([0xef, 0xbb, 0xbf, ...new TextEncoder().encode(text)]);
    await choose(user, file(bytes));
    await screen.findByTestId("export-head", undefined, T);
    await restore(user);
    const result = await outcome();
    expect(result).toHaveAttribute("data-state", "restored");
    expect(result).toHaveTextContent("Configuration restored");
    // The button that started it is gone: the outcome has the focus.
    await waitFor(() => expect(result).toHaveFocus(), T);
    expect(FakeXhr.sent).toEqual([{ method: "PUT", url: "/api/ui/v1/config/export" }]);
    expect(result).toHaveTextContent("1 secret has no value");
    expect(result).toHaveTextContent("aws_secret");
    expect(within(result).getByRole("link", { name: "open Secrets" })).toHaveAttribute("href", "/secrets");
    expect(result).toHaveTextContent("What uses it cannot sign in to its service until the value is set");
    expect(result).toHaveTextContent("Restored, with a warning from core");
    // What the restore "would do" no longer stands above what it did; another file starts over.
    expect(screen.queryByText("Replaced or removed")).toBeNull();
    expect(screen.queryByRole("button", { name: "Restore configuration…" })).toBeNull();
    expect(result).toHaveTextContent("the edges' configs could not be rendered yet");
    // Core read the body as JSON: the mark would have made it refuse the file.
    expect(mutations(calls).find((c) => c.path === "/config/export")!.body).toEqual(doc);
  });

  it("says nothing was changed for each of core's refusals, with the problems it named, and does not re-read as after a restore", async () => {
    const user = userEvent.setup();
    const answers = [
      coreError(409, "busy", "a restore is running; try again when it ends"),
      coreError(413, "too_large", "a config export is at most 1024 MiB"),
      coreError(507, "insufficient_storage", "the data disk has too little free space for the restore"),
      coreError(408, "timeout", "the request body did not arrive in time"),
      reply(422, captured("PUT /config/export (bad reference)").body),
    ];
    let n = 0;
    const { calls } = mockApi([{ method: "PUT", path: "/config/export", refuses: true, body: () => answers[n++] }]);
    const { queryClient } = renderApp("/settings?tab=export");
    await choose(user, file(JSON.stringify(doc)));
    await screen.findByTestId("export-head", undefined, T);
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    const identityReads = gets(calls, "/identity").length;
    for (const words of ["Another restore is running", "larger than a config export can be (1 GiB)", "Free space on core's data disk", "The upload stalled before core had the whole document"]) {
      await restore(user);
      await waitFor(async () => expect(await outcome()).toHaveTextContent(words), T);
      expect(await outcome()).toHaveAttribute("data-state", "refused");
      expect(await outcome()).toHaveTextContent("Core refused the restore. Nothing was changed.");
    }
    await restore(user);
    await waitFor(async () => expect(within(await outcome()).getByRole("list", { name: "What the file fails" })).toBeInTheDocument(), T);
    // A refusal changed nothing: the page does not read everything again.
    expect(gets(calls, "/identity")).toHaveLength(identityReads);
  });

  it("without an answer says it is not known whether the restore ran, reads everything again, and says so when core reports a restore", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "PUT", path: "/config/export", status: 502, body: { error: { code: "bad_gateway", message: "upstream closed the connection" } } }]);
    const { queryClient } = renderApp("/settings?tab=export");
    await choose(user, file(JSON.stringify(doc)));
    await screen.findByTestId("export-head", undefined, T);
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    const before = gets(calls, "/identity").length;
    act(() => socket().open());
    await restore(user);
    const result = await outcome();
    await waitFor(() => expect(result).toHaveAttribute("data-state", "unknown"), T);
    expect(result).toHaveTextContent("No answer from core: it is not known whether the restore ran");
    expect(result).toHaveTextContent("The whole file had been sent when the answer was lost, so the restore may have run or may still be running.");
    await waitFor(() => expect(gets(calls, "/identity").length).toBeGreaterThan(before), T);
    act(() => socket().emit(capturedEvent("restore")));
    await waitFor(() => expect(result).toHaveTextContent("Core reports that a restore ran"), T);
  });

  it("says nothing was changed when the connection broke before the whole file was sent, and does not re-read as after a restore", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "PUT", path: "/config/export", body: RESTORED }]);
    const { queryClient } = renderApp("/settings?tab=export");
    await choose(user, file(JSON.stringify(doc)));
    await screen.findByTestId("export-head", undefined, T);
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    const before = gets(calls, "/identity").length;
    fakeXhr("break-before-sent");
    await restore(user);
    const result = await outcome();
    await waitFor(() => expect(result).toHaveAttribute("data-state", "not-sent"), T);
    expect(result).toHaveTextContent("The file did not reach core whole. Nothing was changed.");
    expect(result).toHaveTextContent("core starts a restore only once it has the whole file");
    expect(result).not.toHaveTextContent("not known");
    // Core never had the request, and the page does not read everything again.
    expect(mutations(calls)).toHaveLength(0);
    expect(gets(calls, "/identity")).toHaveLength(before);
    // The same file can be sent again.
    fakeXhr();
    await restore(user);
    await waitFor(async () => expect(await outcome()).toHaveAttribute("data-state", "restored"), T);
  });

  it("lets core's report of a restore overrule \"not sent whole\": the browser learns what was sent a moment late", async () => {
    const user = userEvent.setup();
    mockApi();
    renderApp("/settings?tab=export");
    await choose(user, file(JSON.stringify(doc)));
    await screen.findByTestId("export-head", undefined, T);
    act(() => socket().open());
    fakeXhr("break-before-sent");
    await restore(user);
    const result = await outcome();
    await waitFor(() => expect(result).toHaveAttribute("data-state", "not-sent"), T);
    act(() => socket().emit(capturedEvent("restore")));
    await waitFor(() => expect(result).toHaveAttribute("data-state", "unknown"), T);
    expect(result).toHaveTextContent("Core reports that a restore ran");
    expect(result).not.toHaveTextContent("Nothing was changed");
  });

  it("with the whole file sent and the answer lost, a restore core reported while the request was out settles it at once", async () => {
    const user = userEvent.setup();
    let release: () => void = () => undefined;
    const { calls } = mockApi([{ method: "PUT", path: "/config/export", body: () => new Promise((r) => (release = () => r(RESTORED))) }]);
    renderApp("/settings?tab=export");
    await choose(user, file(JSON.stringify(doc)));
    await screen.findByTestId("export-head", undefined, T);
    act(() => socket().open());
    fakeXhr("break-after-sent");
    await restore(user);
    // Core has the whole file and is at work: its answer is still out.
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    // Core's event comes first, the request still out; then the connection breaks without the answer.
    act(() => socket().emit(capturedEvent("restore")));
    expect(screen.queryByTestId("restore-outcome")).toBeNull();
    release();
    const result = await outcome();
    expect(result).toHaveAttribute("data-state", "unknown");
    expect(result).toHaveTextContent("Core reports that a restore ran");
    expect(result).toHaveTextContent("core has reported a restore since the file was sent");
  });

  it("re-reads everything once for a restore when core's event comes before its answer", async () => {
    const user = userEvent.setup();
    const ev = capturedEvent("restore") as { data: { generation: number } };
    let release: () => void = () => undefined;
    const { calls } = mockApi([{ method: "PUT", path: "/config/export", body: () => new Promise((r) => (release = () => r({ ...RESTORED, generation: ev.data.generation }))) }]);
    renderApp("/settings?tab=export");
    const heard: string[] = [];
    renderHook(() => useUiEvent((e) => e.type === "resync" && heard.push(e.type)));
    await choose(user, file(JSON.stringify(doc)));
    await screen.findByTestId("export-head", undefined, T);
    act(() => socket().open());
    await restore(user);
    // Core has the whole file and is at work: its answer is still out.
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    act(() => socket().emit(ev));
    await waitFor(() => expect(heard).toEqual(["resync"]), T);
    release();
    await waitFor(async () => expect(await outcome()).toHaveAttribute("data-state", "restored"), T);
    await pause(100);
    // The answer carries the generation the event did: already read for.
    expect(heard).toEqual(["resync"]);
  });

  it("re-reads everything once for a restore when core's answer comes before its event", async () => {
    const user = userEvent.setup();
    const ev = capturedEvent("restore") as { data: { generation: number } };
    mockApi([{ method: "PUT", path: "/config/export", body: { ...RESTORED, generation: ev.data.generation } }]);
    renderApp("/settings?tab=export");
    const heard: string[] = [];
    renderHook(() => useUiEvent((e) => e.type === "resync" && heard.push(e.type)));
    await choose(user, file(JSON.stringify(doc)));
    await screen.findByTestId("export-head", undefined, T);
    act(() => socket().open());
    await restore(user);
    await waitFor(async () => expect(await outcome()).toHaveAttribute("data-state", "restored"), T);
    expect(heard).toEqual(["resync"]);
    // The restore's own event, after its answer: already read for.
    act(() => socket().emit(ev));
    await new Promise((r) => setTimeout(r, 100));
    expect(heard).toEqual(["resync"]);
  });

  it("shows the restored secrets, marks every cached read stale, and drops a cached manual file (its editor's next open reads it)", async () => {
    const user = userEvent.setup();
    let restored = false;
    const before = { items: [{ name: "old_secret", has_value: true, source: "local", writable: true, edges: [] }], next_cursor: null };
    const after = { items: [{ name: "aws_secret", has_value: false, source: "local", writable: true, edges: [] }], next_cursor: null };
    const { calls } = mockApi([
      { method: "GET", path: "/secrets", body: () => (restored ? after : before) },
      { method: "PUT", path: "/config/export", body: () => ((restored = true), { ...RESTORED, missing_secrets: ["aws_secret"] }) },
    ]);
    const { queryClient, router } = renderApp("/secrets");
    // What an open manual-feed editor listens for to check its file (api/events.ts resync).
    const heard: string[] = [];
    renderHook(() => useUiEvent((ev) => heard.push(ev.type)));
    expect(await screen.findByText("old_secret", undefined, T)).toBeInTheDocument();
    queryClient.setQueryData(qk.manualFile("manual-block"), { content: "||a.example^\n", saved_at: "2026-11-24T00:00:00.000000Z" });
    await act(() => router.navigate({ to: "/settings", search: { tab: "export" } }));
    await choose(user, file(JSON.stringify(doc)));
    await screen.findByTestId("export-head", undefined, T);
    const at = Date.now();
    await restore(user);
    const result = await outcome();
    expect(heard).toEqual(["resync"]);
    // Every read cached before the restore is stale or read again after it, except a manual file's.
    for (const q of queryClient.getQueryCache().getAll()) {
      if (q.queryKey[0] === "manual-file") continue;
      expect(q.state.isInvalidated || q.state.dataUpdatedAt >= at, JSON.stringify(q.queryKey)).toBe(true);
    }
    // A closed editor's cached file is dropped, never downloaded here: a restore can take its save
    // time back, so the next open reads it rather than start from it.
    expect(queryClient.getQueryState(qk.manualFile("manual-block"))).toBeUndefined();
    await user.click(within(result).getByRole("link", { name: "open Secrets" }));
    const table = await screen.findByRole("table", { name: "Secrets" }, T);
    expect(await within(table).findByText("aws_secret", undefined, T)).toBeInTheDocument();
    expect(within(table).queryByText("old_secret")).toBeNull();
    expect(within(table).getByText("No value")).toBeInTheDocument();
    expect(gets(calls, "/feeds/manual-block/file")).toHaveLength(0);
  });

  it("the navigation shows the restored open alerts when its first read was still out at the restore", async () => {
    const user = userEvent.setup();
    const alert = (id: number) => ({ id, type: "operational", severity: "warning", state: "open", kind: "edge_offline", area: areaOfKind("edge_offline"), title: `Alert ${id}`, count: 1, first_seen: "2026-11-24T02:00:00.000000Z", last_seen: "2026-11-24T02:00:00.000000Z", details: {} });
    let send: (v: unknown) => void = () => undefined;
    const first = new Promise((r) => (send = r));
    let restored = false;
    let reads = 0;
    mockApi([
      { method: "GET", path: "/alerts", body: () => (++reads === 1 ? first : { items: restored ? [alert(7)] : [alert(1), alert(2), alert(3)], next_cursor: null }) },
      { method: "PUT", path: "/config/export", body: () => ((restored = true), RESTORED) },
    ]);
    renderApp("/settings?tab=export");
    await waitFor(() => expect(reads).toBe(1), T);
    await choose(user, file(JSON.stringify(doc)));
    await screen.findByTestId("export-head", undefined, T);
    await restore(user);
    await outcome();
    // The read sent before the restore answers now, with the old alerts.
    await act(async () => send({ items: [alert(1), alert(2), alert(3)], next_cursor: null }));
    expect(await screen.findAllByLabelText("1 open alert", undefined, T)).not.toHaveLength(0);
    await pause(100);
    expect(screen.queryAllByLabelText("3 open alerts")).toHaveLength(0);
  });
});

describe("the tab that restored waits for the restore's own event before placing runs again", () => {
  /** A restore of the captured export from Settings; its answer (with `generation`) waits for `release` when `hold` is set. */
  async function restoreFromSettings({ open, generation = 1, hold = false }: { open: boolean; generation?: number; hold?: boolean }) {
    const user = userEvent.setup();
    let release: () => void = () => undefined;
    const held = hold ? new Promise<void>((r) => (release = r)) : null;
    mockApi([{ method: "PUT", path: "/config/export", body: async () => (await held, { ...RESTORED, generation }) }]);
    const n = sockets().length;
    const { queryClient } = renderApp("/settings?tab=export");
    await choose(user, file(JSON.stringify(doc)));
    await screen.findByTestId("export-head", undefined, T);
    await waitFor(() => expect(sockets().length).toBe(n + 1), T);
    if (open) act(() => socket().open());
    await restore(user);
    if (!hold) await outcome();
    return { queryClient, release };
  }
  /** Core restarts: the socket closes, and the page opens a new one (after the 1 s backoff). */
  async function reconnect() {
    const n = sockets().length;
    act(() => socket().onclose?.());
    await waitFor(() => expect(sockets().length).toBe(n + 1), T);
    act(() => socket().open());
  }

  it("on an open socket: until the restore event of its generation comes (an earlier restore's doesn't end it)", async () => {
    const { queryClient: qc } = await restoreFromSettings({ open: true, generation: 2 });
    expect(beforeRestoreEvent(qc)).toBe(true);
    act(() => socket().emit(restoreEvent(1)));
    expect(beforeRestoreEvent(qc)).toBe(true);
    act(() => socket().emit(restoreEvent(2)));
    expect(beforeRestoreEvent(qc)).toBe(false);
  });

  it("not while the socket is down (no events to wait for)", async () => {
    expect(beforeRestoreEvent((await restoreFromSettings({ open: false })).queryClient)).toBe(false);
  });

  it("not once the socket closes (its reconnect reads everything)", async () => {
    const { queryClient: qc } = await restoreFromSettings({ open: true });
    expect(beforeRestoreEvent(qc)).toBe(true);
    act(() => socket().onclose?.());
    expect(beforeRestoreEvent(qc)).toBe(false);
  });

  it("an event of a later restore ends the wait too (generations only grow on one socket)", async () => {
    mockApi([]);
    const n = sockets().length;
    const { queryClient } = renderApp("/");
    await waitFor(() => expect(sockets().length).toBe(n + 1), T);
    act(() => socket().open());
    act(() => resyncForRestore(queryClient, 2, restoreSent()));
    expect(beforeRestoreEvent(queryClient)).toBe(true);
    act(() => socket().emit(restoreEvent(3)));
    expect(beforeRestoreEvent(queryClient)).toBe(false);
  });

  it("a socket that reconnects while the restore is out doesn't wait for its event", async () => {
    const { queryClient, release } = await restoreFromSettings({ open: true, hold: true });
    await pause(100);
    await reconnect();
    release();
    await outcome();
    expect(beforeRestoreEvent(queryClient)).toBe(false);
  });

  it("a socket open throughout waits for it", async () => {
    const { queryClient, release } = await restoreFromSettings({ open: true, hold: true });
    await pause(100);
    release();
    await outcome();
    expect(beforeRestoreEvent(queryClient)).toBe(true);
  });
});

describe("a restore that moves a network's addresses", () => {
  it("warns of lost access when the web port names the same network with other addresses (CodeRabbit)", async () => {
    const user = userEvent.setup();
    const settings = fixtures["/settings"] as { settings: Record<string, unknown> };
    const allow = [{ network: "office" }];
    mockApi([
      { method: "GET", path: "/settings", body: { ...settings, settings: { ...settings.settings, web: { ...(settings.settings.web as object), allow_networks: allow } } } },
      { method: "GET", path: "/networks", body: { items: [{ id: "office", name: "Office", entries: ["192.168.1.0/24"], system: false }], next_cursor: null } },
    ]);
    renderApp("/settings?tab=export");
    await choose(user, file(JSON.stringify({ format_version: 1, configuration: { settings: { "web.allow_networks": allow }, networks: [{ id: "office", name: "Office", entries: ["10.0.0.0/8"] }] } })));
    const warning = (await screen.findByText("This browser may lose access.", undefined, T)).closest("li") as HTMLElement;
    expect(warning).toHaveTextContent("Who may open this page");
  });
});
