// Regression tests for live feed imports (latest-input invalidation, reverse completion order,
// switching to pasted text, cancelling, and error isolation) and the manual file editor (first
// save on a new manual feed with expected 404, real load errors, and 409 version conflicts).
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { resync } from "@/api/events";
import { qk } from "@/api/queries/keys";
import type { EntryView } from "@/api/types";
import { DEFAULT_DOWNLOAD_MIB } from "@/lib/import-file";
import { makeQueryClient } from "@/lib/query-client";
import { feedRunFrame } from "@/test/events";
import fixtures from "@/test/fixtures/core.json";
import { manualCore } from "@/test/manual-core";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { socket } from "@/test/sockets";
import { clickFeedFileAction, openFeedFiles } from "@/test/feed-files";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function deferredFile(name: string, content: string) {
  let resolveGate!: () => void;
  let rejectGate!: (err: Error) => void;
  const gate = new Promise<void>((resolve, reject) => {
    resolveGate = resolve;
    rejectGate = reject;
  });
  const file = new File([content], name, { type: "text/plain" });
  const origSlice = file.slice.bind(file);
  vi.spyOn(file, "slice").mockImplementation((...args) => {
    const blob = origSlice(...args);
    const origText = blob.text.bind(blob);
    vi.spyOn(blob, "text").mockImplementation(async () => {
      await gate;
      return origText();
    });
    return blob;
  });
  return {
    file,
    resolve: () => resolveGate(),
    reject: (message: string) => rejectGate(new Error(message)),
  };
}

async function flushMicrotasks() {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 15));
  });
}

async function readCallBodyText(call: Call | undefined): Promise<string> {
  if (!call) return "";
  if (typeof call.body === "string") return call.body;
  if (call.body instanceof Blob) return await call.body.text();
  return "";
}

function manualFeedRoutes(id: string, name: string, entries: EntryView[] = []) {
  return [
    {
      method: "GET" as const,
      path: "/feeds",
      body: {
        items: [{ id, name, format: "adblock", category: "mixed", enabled: true }],
        next_cursor: null,
      },
    },
    { method: "GET" as const, path: "/feed-status", body: { items: [], next_cursor: null } },
    {
      method: "GET" as const,
      path: `/feeds/${id}/status`,
      body: { ...fixtures["/feeds/manual-block/status"], feed: id, name },
    },
    { method: "GET" as const, path: `/feeds/${id}/summaries`, body: [] },
    { method: "GET" as const, path: `/feeds/${id}/entries`, body: { items: entries, next_cursor: null } },
    { method: "GET" as const, path: "/bundles", body: { items: [], next_cursor: null } },
    { method: "GET" as const, path: "/profiles", body: { items: [], next_cursor: null } },
  ];
}

async function reopenManualEditor(beforeReopen: () => void) {
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  await waitFor(() => {
    expect(screen.queryByLabelText("Manual feed rules")).not.toBeInTheDocument();
  });
  beforeReopen();
  await clickFeedFileAction("Edit file");
}

function manualFileReply(file: { content: string; version: string } | null) {
  if (!file) {
    return reply(404, { error: { code: "not_found", message: "the feed has no file yet" } });
  }
  return {
    content: file.content,
    version: file.version,
    saved_at: "2026-12-19T12:00:00Z",
    size: file.content.length,
  };
}

async function expectConflictAndLoadLatest(
  textarea: HTMLTextAreaElement,
  draftValue: string,
  remoteVersion: string,
  remoteContent: string,
) {
  expect(await screen.findByText(new RegExp(`the file changed \\(version ${remoteVersion}\\)`, "i"))).toBeInTheDocument();
  expect(await screen.findByText("File changed elsewhere")).toBeInTheDocument();
  // Operator's draft stays intact until they choose Load latest.
  expect(textarea.value).toBe(draftValue);

  fireEvent.click(screen.getByRole("button", { name: "Load latest" }));
  await waitFor(() => {
    expect(textarea.value).toBe(remoteContent);
    expect(screen.queryByText("File changed elsewhere")).not.toBeInTheDocument();
  });
}

function submitImportButton(): HTMLButtonElement {
  const buttons = screen.getAllByRole<HTMLButtonElement>("button", { name: "Import" });
  return buttons.at(-1)!;
}

async function openNewFeedImport(importedFeedId = "imported", extraRoutes: Route[] = []) {
  const api = mockApi([
    { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
    { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
    ...extraRoutes,
    {
      method: "POST",
      path: "/feeds/import",
      body: { feed: importedFeedId, created: true, mode: "replace", added: 1, removed: 0, unchanged: 0, errors: 0 },
    },
  ]);

  renderLive("/feeds");
  fireEvent.click(await screen.findByRole("button", { name: "Import feed" }));
  return {
    api,
    fileInput: screen.getByLabelText<HTMLInputElement>("Import file"),
    textarea: screen.getByLabelText<HTMLTextAreaElement>("Import content"),
  };
}

describe("live feed import input invalidation and latest-choice semantics (#1065)", () => {
  it("invalidates a prior file immediately while a second file is inspecting and blocks saving stale content after failure", async () => {
    const { api, fileInput, textarea } = await openNewFeedImport("imported", [
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: {
          version: "v1",
          stored: ["feeds"],
          release_keys: [],
          settings: { feeds: { max_download_mib: 1 } },
          lanca: { zones: ["home.arpa"], fingerprint: "SHA256:test", clock_synced: true, listeners: [] },
        },
      },
    ]);

    const first = new File(["||first.example^\n"], "first.txt", { type: "text/plain" });
    fireEvent.change(fileInput, { target: { files: [first] } });

    expect(await screen.findByText(/Detected input:.*first\.txt/)).toBeInTheDocument();
    expect(submitImportButton()).toBeEnabled();

    // Selecting a second slow file must immediately invalidate `first.txt` so it cannot be submitted.
    const second = deferredFile("second.txt", "||second.example^\n");
    fireEvent.change(fileInput, { target: { files: [second.file] } });

    expect(screen.getByText("Reading file…")).toBeInTheDocument();
    expect(screen.queryByText(/first\.txt/)).not.toBeInTheDocument();
    expect(submitImportButton()).toBeDisabled();

    // Failing the second file must leave no stale prior file eligible for import.
    second.reject("could not read second.txt");
    expect(await screen.findByText("could not read second.txt")).toBeInTheDocument();
    expect(screen.queryByText("Reading file…")).not.toBeInTheDocument();
    expect(submitImportButton()).toBeDisabled();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/feeds/import")).toHaveLength(0);

    // Selecting an oversized file after valid pasted text also invalidates the pasted text.
    fireEvent.change(textarea, { target: { value: "||pasted-valid.example^\n" } });
    expect(submitImportButton()).toBeEnabled();

    const oversized = new File(["x".repeat(1024 * 1024 + 64)], "huge.txt", { type: "text/plain" });
    fireEvent.change(fileInput, { target: { files: [oversized] } });

    expect(await screen.findByText(/core takes at most/i)).toBeInTheDocument();
    expect(textarea.value).toBe("");
    expect(submitImportButton()).toBeDisabled();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/feeds/import")).toHaveLength(0);
  });

  it("holds a file to core's default size limit, and says so, when the settings can't be read", async () => {
    const { api, fileInput } = await openNewFeedImport("imported", [
      { method: "GET", path: "/settings", status: 503, body: { error: { code: "unavailable", message: "core is busy" } } },
    ]);
    const huge = new File(["||a.example^\n"], "huge.txt", { type: "text/plain" });
    Object.defineProperty(huge, "size", { value: DEFAULT_DOWNLOAD_MIB * 1024 * 1024 + 1 });
    fireEvent.change(fileInput, { target: { files: [huge] } });

    expect(await screen.findByText(/core's default for feeds\.max_download_mib: the settings couldn't be read/)).toBeInTheDocument();
    expect(submitImportButton()).toBeDisabled();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/feeds/import")).toHaveLength(0);
  });

  it("ignores out-of-order earlier completions, keeps the reading note on the latest file, and imports the latest choice", async () => {
    const { api, fileInput } = await openNewFeedImport("latest-list");
    const first = deferredFile("first.txt", "||first.example^\n");
    const second = deferredFile("second.txt", "||second.example^\n");

    fireEvent.change(fileInput, { target: { files: [first.file] } });
    fireEvent.change(fileInput, { target: { files: [second.file] } });

    // First completes while second is still reading: reading indicator must remain and first must be ignored.
    first.resolve();
    await flushMicrotasks();
    expect(screen.getByText("Reading file…")).toBeInTheDocument();
    expect(screen.queryByText(/first\.txt/)).not.toBeInTheDocument();
    expect(submitImportButton()).toBeDisabled();

    // Second completes: now ready with second.txt.
    second.resolve();
    expect(await screen.findByText(/Detected input:.*second\.txt/)).toBeInTheDocument();
    expect(screen.queryByText("Reading file…")).not.toBeInTheDocument();
    expect(submitImportButton()).toBeEnabled();

    // Reverse completion order: third starts slow, fourth finishes first, then third settles late.
    const third = deferredFile("third.txt", "||third.example^\n");
    const fourth = new File(["||fourth.example^\n"], "fourth.txt", { type: "text/plain" });
    fireEvent.change(fileInput, { target: { files: [third.file] } });
    expect(submitImportButton()).toBeDisabled();
    fireEvent.change(fileInput, { target: { files: [fourth] } });

    expect(await screen.findByText(/Detected input:.*fourth\.txt/)).toBeInTheDocument();
    expect(submitImportButton()).toBeEnabled();

    third.resolve();
    await flushMicrotasks();
    expect(screen.getByText(/Detected input:.*fourth\.txt/)).toBeInTheDocument();
    expect(screen.queryByText(/third\.txt/)).not.toBeInTheDocument();

    fireEvent.click(submitImportButton());
    await waitFor(() => {
      expect(api.calls.some((c) => c.method === "POST" && c.path === "/feeds/import")).toBe(true);
    });
    const post = api.calls.find((c) => c.method === "POST" && c.path === "/feeds/import");
    expect(await readCallBodyText(post)).toBe("||fourth.example^\n");
  });

  it("keeps pasted text when a prior slow file later resolves or fails, and imports the pasted text", async () => {
    const { api, fileInput, textarea } = await openNewFeedImport("pasted-list");

    // Start slow file 1, switch to pasted text, then let slow file 1 resolve late.
    const slowSuccess = deferredFile("late-ok.txt", "||late-file.example^\n");
    fireEvent.change(fileInput, { target: { files: [slowSuccess.file] } });
    expect(screen.getByText("Reading file…")).toBeInTheDocument();

    fireEvent.change(textarea, { target: { value: "||pasted-one.example^\n" } });
    expect(screen.queryByText("Reading file…")).not.toBeInTheDocument();
    expect(submitImportButton()).toBeEnabled();

    slowSuccess.resolve();
    await flushMicrotasks();
    expect(textarea.value).toBe("||pasted-one.example^\n");
    expect(screen.queryByText(/late-ok\.txt/)).not.toBeInTheDocument();

    // Start slow file 2, switch to pasted text, then let slow file 2 reject late.
    const slowFailure = deferredFile("late-fail.txt", "||fail.example^\n");
    fireEvent.change(fileInput, { target: { files: [slowFailure.file] } });
    expect(submitImportButton()).toBeDisabled();

    fireEvent.change(textarea, { target: { value: "||pasted-final.example^\n" } });
    expect(submitImportButton()).toBeEnabled();

    slowFailure.reject("stale read failure");
    await flushMicrotasks();
    expect(textarea.value).toBe("||pasted-final.example^\n");
    expect(screen.queryByText("stale read failure")).not.toBeInTheDocument();
    expect(submitImportButton()).toBeEnabled();

    fireEvent.click(submitImportButton());
    await waitFor(() => {
      expect(api.calls.some((c) => c.method === "POST" && c.path === "/feeds/import")).toBe(true);
    });
    const post = api.calls.find((c) => c.method === "POST" && c.path === "/feeds/import");
    expect(await readCallBodyText(post)).toBe("||pasted-final.example^\n");
  });

  it("ignores late completions after clearing the file input or cancelling and reopening the panel", async () => {
    await openNewFeedImport();

    // 1. Clearing the file input cancels the reading state and ignores late completion.
    const cleared = deferredFile("cleared.txt", "||cleared.example^\n");
    fireEvent.change(screen.getByLabelText("Import file"), { target: { files: [cleared.file] } });
    expect(screen.getByText("Reading file…")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Import file"), { target: { files: [] } });
    expect(screen.queryByText("Reading file…")).not.toBeInTheDocument();
    expect(submitImportButton()).toBeDisabled();

    cleared.resolve();
    await flushMicrotasks();
    expect(screen.queryByText(/cleared\.txt/)).not.toBeInTheDocument();
    expect(submitImportButton()).toBeDisabled();

    // 2. Cancelling while inspecting prevents late completion from populating the reopened panel.
    const cancelledOk = deferredFile("cancelled-ok.txt", "||cancelled.example^\n");
    fireEvent.change(screen.getByLabelText("Import file"), { target: { files: [cancelledOk.file] } });
    expect(screen.getByText("Reading file…")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(screen.queryByLabelText("Import file")).not.toBeInTheDocument();
    });

    // Reopen before the cancelled file settles, then resolve it.
    fireEvent.click(screen.getByRole("button", { name: "Import feed" }));
    expect(await screen.findByLabelText("Import file")).toBeInTheDocument();
    expect(submitImportButton()).toBeDisabled();

    cancelledOk.resolve();
    await flushMicrotasks();
    expect(screen.queryByText(/cancelled-ok\.txt/)).not.toBeInTheDocument();
    expect(submitImportButton()).toBeDisabled();

    // 3. Closing via the header close button while inspecting ignores late rejection too.
    const cancelledErr = deferredFile("cancelled-err.txt", "||err.example^\n");
    fireEvent.change(screen.getByLabelText("Import file"), { target: { files: [cancelledErr.file] } });
    expect(screen.getByText("Reading file…")).toBeInTheDocument();

    const closeButtons = screen.getAllByRole("button", { name: "Close details" });
    fireEvent.click(closeButtons.at(-1)!);
    await waitFor(() => {
      expect(screen.queryByLabelText("Import file")).not.toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Import feed" }));
    expect(await screen.findByLabelText("Import file")).toBeInTheDocument();

    cancelledErr.reject("late cancel error");
    await flushMicrotasks();
    expect(screen.queryByText("late cancel error")).not.toBeInTheDocument();
    expect(submitImportButton()).toBeDisabled();
  });

  it("waits for an existing manual feed's file version refetch before enabling Import", async () => {
    let releaseVersion!: () => void;
    const versionGate = new Promise<void>((resolve) => {
      releaseVersion = resolve;
    });

    const api = mockApi([
      ...manualFeedRoutes("manual-ver", "Manual ver"),
      {
        method: "GET",
        path: "/feeds/manual-ver/file",
        body: async () => {
          await versionGate;
          return {
            content: "||old.example^\n",
            version: "ver-fresh",
            saved_at: "2026-12-19T12:00:00Z",
            size: 15,
          };
        },
      },
      {
        method: "POST",
        path: "/feeds/manual-ver/import",
        body: { feed: "manual-ver", created: false, mode: "merge", added: 1, removed: 0, unchanged: 0, errors: 0 },
      },
    ]);

    renderLive("/feeds/manual-ver/records");
    await clickFeedFileAction("Import");

    fireEvent.change(await screen.findByLabelText("Import content"), { target: { value: "||new.example^\n" } });
    // File version is still loading, so Import stays disabled rather than sending a missing base_version.
    expect(submitImportButton()).toBeDisabled();

    releaseVersion();
    await waitFor(() => expect(submitImportButton()).toBeEnabled());

    fireEvent.click(submitImportButton());
    await waitFor(() => {
      const post = api.calls.find((c) => c.method === "POST" && c.path === "/feeds/manual-ver/import");
      expect(post?.query.get("base_version")).toBe("ver-fresh");
    });
  });
});

const accepted: EntryView = {
  id: 1, key: "example.target", raw: "||target.example^", line_no: 2, first_run: 1,
  first_seen_at: "2026-11-23T10:00:00Z", last_seen_at: "2026-11-23T10:00:00Z",
  rule_type: "dns", kind: "dns_subdomains", effect: "block", source: "manual",
  flags: 0, disabled: false, permanent_allow_eligible: false,
};

async function expandAcceptedRule() {
  fireEvent.click(await screen.findByRole("button", { name: /target\.example/, expanded: false }));
}

describe("editing one accepted rule from Feed records", () => {
  async function openRule(content: string) {
    const core = manualCore("manual-edit", { content });
    const api = mockApi([...core.routes, ...manualFeedRoutes("manual-edit", "Manual rules", [accepted])]);
    const { qc } = renderLive("/feeds/manual-edit/records");
    await expandAcceptedRule();
    fireEvent.click(screen.getByRole("button", { name: "Edit rule" }));
    const editor = within(await screen.findByRole("dialog", { name: "Edit rule" }));
    return { core, api, editor, qc };
  }

  it("does not offer edits on a retained rule that has left the source", async () => {
    const dropped = { ...accepted, dropped_at: "2026-11-24T10:00:00Z" };
    mockApi(manualFeedRoutes("manual-edit", "Manual rules", [dropped]));
    renderLive("/feeds/manual-edit/records");
    await expandAcceptedRule();
    expect(screen.getByText("Left source")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Edit rule" })).not.toBeInTheDocument();
  });

  it("finds a moved rule while keeping comments, neighbouring lines and whitespace", async () => {
    const before = "! ||target.example^\r\n||keep.example^\r\n\r\n  ||target.example^  \r\n! tail";
    const { core, api, editor, qc } = await openRule(before);
    const base = core.st.version;
    const input = await editor.findByRole("textbox", { name: "Rule" });
    await waitFor(() => expect(input).toHaveValue(accepted.raw));
    fireEvent.change(input, { target: { value: "||updated.example^" } });
    // A refreshed records page can drop the row while its editor is open.
    qc.setQueriesData({ queryKey: qk.feed("manual-edit", "entries") }, { items: [], next_cursor: null });
    await screen.findByText("No matching records.");
    expect(input).toHaveValue("||updated.example^");
    fireEvent.click(editor.getByRole("button", { name: "Save rule" }));
    await screen.findByText("Feed file saved");
    const put = api.calls.find((call) => call.method === "PUT");
    expect(put?.query.get("base_version")).toBe(base);
    expect(put?.query.get("review_broad")).toBe("true");
    expect(core.st.content).toBe("! ||target.example^\r\n||keep.example^\r\n\r\n  ||updated.example^  \r\n! tail");
  });

  it.each([
    ["missing", "! ||target.example^\n||keep.example^\n"],
    ["ambiguous", "||target.example^\n||target.example^\n"],
    ["lossy", "! \ufffd\n||target.example^\n"],
  ])("refuses a %s source match", async (_, content) => {
    const { api, editor } = await openRule(content);
    await editor.findByText("Cannot identify one source line");
    expect(editor.getByRole("button", { name: "Save rule" })).toBeDisabled();
    expect(api.calls.some((call) => call.method === "PUT")).toBe(false);
  });

  it("preserves a conflicting draft until reload and rechecks the source before allowing another edit", async () => {
    const { core, editor } = await openRule("! header\n||target.example^\n");
    const input = await editor.findByRole("textbox", { name: "Rule" });
    await waitFor(() => expect(input).toHaveValue(accepted.raw));
    fireEvent.change(input, { target: { value: "||draft.example^" } });
    const newer = "||another.example^\n";
    core.save(newer);
    fireEvent.click(editor.getByRole("button", { name: "Save rule" }));
    await editor.findByText("File changed elsewhere");
    expect(input).toHaveValue("||draft.example^");
    fireEvent.click(editor.getByRole("button", { name: "Load latest" }));
    await editor.findByText("Cannot identify one source line");
    expect(editor.getByRole("button", { name: "Save rule" })).toBeDisabled();
    expect(core.st.content).toBe(newer);
  });

  it("retains the draft but blocks saving after the feed format changes", async () => {
    const { qc, editor } = await openRule("! header\n||target.example^\n");
    const input = await editor.findByRole("textbox", { name: "Rule" });
    fireEvent.change(input, { target: { value: "||draft.example^" } });
    const save = editor.getByRole("button", { name: "Save rule" });
    expect(save).toBeEnabled();
    qc.setQueryData(qk.config("feeds"), [{ id: "manual-edit", name: "Manual rules", format: "plain", enabled: true }]);
    await editor.findByText("Feed format changed");
    expect(input).toHaveValue("||draft.example^");
    expect(save).toBeDisabled();
  });

  it("blocks blank and multi-line changes and cancels without writing", async () => {
    const { api, editor } = await openRule("! header\n||target.example^\n");
    const input = await editor.findByRole("textbox", { name: "Rule" });
    await waitFor(() => expect(input).toHaveValue(accepted.raw));
    for (const value of [" ", "first.example\nsecond.example"]) {
      fireEvent.change(input, { target: { value } });
      expect(editor.getByRole("button", { name: "Save rule" })).toBeDisabled();
    }
    fireEvent.click(editor.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Edit rule" })).not.toBeInTheDocument());
    expect(api.calls.some((call) => call.method === "PUT")).toBe(false);
  });
});

describe("live manual file editor for new feeds, load errors, and version conflicts (#1065)", () => {
  it("permits editing and saving a brand-new manual feed without a file (404), then sends base_version on subsequent saves", async () => {
    let savedFile: { content: string; version: string } | null = null;

    const api = mockApi([
      ...manualFeedRoutes("manual-new", "Manual new"),
      {
        method: "GET",
        path: "/feeds/manual-new/file",
        body: () => manualFileReply(savedFile),
      },
      {
        method: "PUT",
        path: "/feeds/manual-new/file",
        body: (call: Call) => {
          const content = typeof call.body === "string" ? call.body : "";
          const nextVersion = savedFile ? "ver-2" : "ver-1";
          savedFile = { content, version: nextVersion };
          return { version: nextVersion, saved_at: "2026-12-19T12:00:00Z", size: content.length };
        },
      },
    ]);

    renderLive("/feeds/manual-new/records");
    await clickFeedFileAction("Edit file");

    const textarea = await screen.findByLabelText<HTMLTextAreaElement>("Manual feed rules");
    await waitFor(() => {
      expect(textarea).toBeEnabled();
    });
    expect(textarea.value).toBe("");
    expect(screen.queryByText("Could not load file")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save file" })).toBeEnabled();

    fireEvent.change(textarea, { target: { value: "||first-rule.example^\n" } });
    fireEvent.click(screen.getByRole("button", { name: "Save file" }));

    expect(await screen.findByText("Feed file saved")).toBeInTheDocument();
    const firstPut = api.calls.find((c) => c.method === "PUT" && c.path === "/feeds/manual-new/file");
    expect(firstPut?.query.get("base_version")).toBeNull();
    expect(firstPut?.body).toBe("||first-rule.example^\n");

    // Reopen: loads the saved content and sends base_version on the second save.
    await clickFeedFileAction("Edit file");
    const reloadedTextarea = await screen.findByLabelText<HTMLTextAreaElement>("Manual feed rules");
    await waitFor(() => {
      expect(reloadedTextarea).toBeEnabled();
      expect(reloadedTextarea.value).toBe("||first-rule.example^\n");
    });

    fireEvent.change(reloadedTextarea, { target: { value: "||first-rule.example^\n||second-rule.example^\n" } });
    fireEvent.click(screen.getByRole("button", { name: "Save file" }));

    await waitFor(() => {
      const puts = api.calls.filter((c) => c.method === "PUT" && c.path === "/feeds/manual-new/file");
      expect(puts).toHaveLength(2);
      expect(puts[1]?.query.get("base_version")).toBe("ver-1");
      expect(puts[1]?.body).toBe("||first-rule.example^\n||second-rule.example^\n");
    });
  });

  it.each([
    { from: "file", tab: "records", open: "Edit file", save: "Save file" },
    { from: "lines", tab: "records", open: "Edit rules & comments", save: "Save changes" },
  ])("shows the broad blocks a removed cancellation restores before saving ($from editor)", async ({ from, tab, open, save }) => {
    const before = "||pl.ua^\n||pl.ua^$badfilter\n";
    const api = mockApi([
      ...manualFeedRoutes("manual-bf", "Manual corrections"),
      {
        method: "GET",
        path: "/feeds/manual-bf/file",
        body: { content: before, version: "ver-1", saved_at: "2026-12-19T12:00:00Z", size: before.length },
      },
      {
        method: "PUT",
        path: "/feeds/manual-bf/file",
        body: (call: Call) =>
          call.query.get("review_broad") === "true"
            ? reply(409, {
                error: {
                  code: "broad_blocks_review",
                  message: "review",
                  details: { total: 1, rules: [{ feed: "manual-bf", rule: "||pl.ua^", line: 1, breadth: "public_suffix" }] },
                },
              })
            : { version: "ver-2", saved_at: "2026-12-19T12:00:01Z", changed: true },
      },
    ]);
    renderLive(`/feeds/manual-bf/${tab}`);
    await clickFeedFileAction(open);
    if (from === "file") {
      const text = await screen.findByLabelText<HTMLTextAreaElement>("Manual feed rules");
      await waitFor(() => expect(text.value).toBe(before));
      fireEvent.change(text, { target: { value: "||pl.ua^\n" } });
    } else {
      const row = (await screen.findByText("||pl.ua^$badfilter")).closest("tr") as HTMLElement;
      fireEvent.click(within(row).getByRole("button", { name: /Remove/ }));
    }
    fireEvent.click(screen.getByRole("button", { name: save }));
    expect(await screen.findByText("This change makes 1 broad block effective")).toBeInTheDocument();
    expect(screen.getAllByText("||pl.ua^", { selector: "li code" })[0]?.closest("li")).toHaveTextContent(
      "||pl.ua^ in Manual corrections, line 1 (public suffix)",
    );
    expect(screen.queryByText(/changed elsewhere/i)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Save anyway" }));
    expect(await screen.findByText("Feed file saved")).toBeInTheDocument();
    const puts = api.calls.filter((c) => c.method === "PUT");
    expect(puts.map((c) => [c.query.get("base_version"), c.query.get("review_broad"), c.body])).toEqual([
      ["ver-1", "true", "||pl.ua^\n"],
      ["ver-1", null, "||pl.ua^\n"],
    ]);
  });

  it("keeps real load errors visible, blocks saving stale cached content on reopen failure, recovers on background refetch, and rejects unexpected 404s", async () => {
    let mode: "500" | "ok" | "reopen-500" | "deleted-404" | "proxy-404" = "500";

    mockApi([
      ...manualFeedRoutes("manual-err", "Manual err"),
      {
        method: "GET",
        path: "/feeds/manual-err/file",
        body: () => {
          if (mode === "500") {
            return reply(500, { error: { code: "internal", message: "blob store unavailable" } });
          }
          if (mode === "reopen-500") {
            return reply(500, { error: { code: "internal", message: "disk offline" } });
          }
          if (mode === "deleted-404") {
            return reply(404, { error: { code: "not_found", message: 'no feed "manual-err"' } });
          }
          if (mode === "proxy-404") {
            return reply(404, "not found");
          }
          return {
            content: "||cached.example^\n",
            version: "ver-1",
            saved_at: "2026-12-19T12:00:00Z",
            size: 18,
          };
        },
      },
    ]);

    const { qc } = renderLive("/feeds/manual-err/records");
    await clickFeedFileAction("Edit file");

    expect(await screen.findByText("Could not load file")).toBeInTheDocument();
    expect(screen.getByText("blob store unavailable")).toBeInTheDocument();
    expect(screen.getByLabelText("Manual feed rules")).toBeDisabled();
    expect(screen.getByRole("button", { name: "Save file" })).toBeDisabled();

    // Background refetch (e.g. invalidation or focus) after an initial 500 error unlocks the editor.
    mode = "ok";
    await act(async () => {
      await qc.invalidateQueries({ queryKey: qk.manualFile("manual-err") });
    });
    const textarea = screen.getByLabelText<HTMLTextAreaElement>("Manual feed rules");
    await waitFor(() => {
      expect(textarea).toBeEnabled();
      expect(textarea.value).toBe("||cached.example^\n");
    });
    expect(screen.queryByText("Could not load file")).not.toBeInTheDocument();

    // Close and reopen while Core returns 500: cached content must NOT become editable or savable.
    await reopenManualEditor(() => {
      mode = "reopen-500";
    });
    expect(await screen.findByText("disk offline")).toBeInTheDocument();
    expect(screen.getByLabelText<HTMLTextAreaElement>("Manual feed rules").value).toBe("");
    expect(screen.getByLabelText("Manual feed rules")).toBeDisabled();
    expect(screen.getByRole("button", { name: "Save file" })).toBeDisabled();

    // Retry button also recovers when Core responds again.
    mode = "ok";
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => {
      expect(screen.getByLabelText<HTMLTextAreaElement>("Manual feed rules")).toBeEnabled();
      expect(screen.getByLabelText<HTMLTextAreaElement>("Manual feed rules").value).toBe("||cached.example^\n");
    });

    // Close and reopen when Core returns 404 for a deleted feed: must stay a real load error.
    await reopenManualEditor(() => {
      mode = "deleted-404";
    });
    expect(await screen.findByText('no feed "manual-err"')).toBeInTheDocument();
    expect(screen.getByText("Could not load file")).toBeInTheDocument();
    expect(screen.getByLabelText("Manual feed rules")).toBeDisabled();
    expect(screen.getByRole("button", { name: "Save file" })).toBeDisabled();

    // An unexpected non-Core 404 (e.g. reverse proxy) must also stay a load error, not an empty new file.
    await reopenManualEditor(() => {
      mode = "proxy-404";
    });
    expect(await screen.findByText("Could not load file")).toBeInTheDocument();
    expect(screen.getByLabelText("Manual feed rules")).toBeDisabled();
    expect(screen.getByRole("button", { name: "Save file" })).toBeDisabled();
  });

  it("keeps 409 version conflicts visible for new and existing manual feeds and recovers with Load latest", async () => {
    let remoteFile: { content: string; version: string } | null = null;

    const api = mockApi([
      ...manualFeedRoutes("manual-conflict", "Manual conflict"),
      {
        method: "GET",
        path: "/feeds/manual-conflict/file",
        body: () => manualFileReply(remoteFile),
      },
      {
        method: "PUT",
        path: "/feeds/manual-conflict/file",
        refuses: true,
        body: (call: Call) => {
          const base = call.query.get("base_version");
          const current = remoteFile?.version ?? null;
          if (base !== current) {
            return reply(409, {
              error: {
                code: "conflict",
                message: `the file changed (version ${current ?? "none"}); reload it and save again`,
              },
            });
          }
          const content = typeof call.body === "string" ? call.body : "";
          const nextVersion = current ? `${current}-next` : "ver-1";
          remoteFile = { content, version: nextVersion };
          return { version: nextVersion, saved_at: "2026-12-19T12:00:00Z", size: content.length };
        },
      },
    ]);

    renderLive("/feeds/manual-conflict/records");
    await clickFeedFileAction("Edit file");

    // 1. Conflict on first save (started from 404, another writer created ver-remote-1 first).
    const textarea = await screen.findByLabelText<HTMLTextAreaElement>("Manual feed rules");
    await waitFor(() => expect(textarea).toBeEnabled());
    fireEvent.change(textarea, { target: { value: "||my-draft.example^\n" } });

    remoteFile = { content: "||remote-first.example^\n", version: "ver-remote-1" };
    fireEvent.click(screen.getByRole("button", { name: "Save file" }));
    await expectConflictAndLoadLatest(textarea, "||my-draft.example^\n", "ver-remote-1", "||remote-first.example^\n");

    // 2. Conflict on existing version (ver-remote-1 -> ver-remote-2), then Load latest and save.
    fireEvent.change(textarea, { target: { value: "||second-draft.example^\n" } });
    remoteFile = { content: "||remote-second.example^\n", version: "ver-remote-2" };
    fireEvent.click(screen.getByRole("button", { name: "Save file" }));
    await expectConflictAndLoadLatest(textarea, "||second-draft.example^\n", "ver-remote-2", "||remote-second.example^\n");

    fireEvent.change(textarea, { target: { value: "||remote-second.example^\n||merged.example^\n" } });
    fireEvent.click(screen.getByRole("button", { name: "Save file" }));

    expect(await screen.findByText("Feed file saved")).toBeInTheDocument();
    const lastPut = api.calls.filter((c) => c.method === "PUT" && c.path === "/feeds/manual-conflict/file").at(-1);
    expect(lastPut?.query.get("base_version")).toBe("ver-remote-2");
    expect(lastPut?.body).toBe("||remote-second.example^\n||merged.example^\n");
  });

  it("blocks upload on failed version read with Retry, allows empty 404 manual feed, warns on replace, and validates mismatches (#1297)", async () => {
    let fileMode: "500" | "404" | "ok" | "conflict" = "500";
    const api = mockApi([
      ...manualFeedRoutes("manual-imp", "Manual imp"),
      {
        method: "GET",
        path: "/feeds/manual-imp/file",
        body: () => {
          if (fileMode === "500") return reply(500, { error: { code: "internal", message: "disk busy" } });
          if (fileMode === "404") return reply(404, { error: { code: "not_found", message: 'feed "manual-imp" has no file yet' } });
          if (fileMode === "conflict") {
            return { content: "||v2.example^\n", version: "ver-2", saved_at: "2026-12-19T12:01:00Z", size: 14 };
          }
          return { content: "||v1.example^\n", version: "ver-1", saved_at: "2026-12-19T12:00:00Z", size: 14 };
        },
      },
      {
        method: "POST",
        path: "/feeds/manual-imp/import",
        refuses: true,
        body: (call: Call) => {
          if (fileMode === "conflict" && call.query.get("base_version") !== "ver-2") {
            return reply(409, { error: { code: "conflict", message: "file changed elsewhere" } });
          }
          return { feed: "manual-imp", created: false, mode: call.query.get("mode") ?? "merge", added: 1, removed: 0, unchanged: 0, errors: 0 };
        },
      },
    ]);

    renderLive("/feeds/manual-imp/records");
    await clickFeedFileAction("Import");

    // 1. Failed version read blocks Import and offers Retry.
    expect(await screen.findByText("Could not check current file version")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Import content"), { target: { value: "||a.example^\n" } });
    expect(submitImportButton()).toBeDisabled();

    // 2. Retry succeeds with 404 (brand-new empty manual feed): allows import without base_version and warns on replace.
    fileMode = "404";
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(submitImportButton()).toBeEnabled());

    fireEvent.click(screen.getByRole("switch", { name: "Replace existing entries" }));
    expect(screen.getByText(/Replacing overwrites every existing rule and comment in Manual imp/i)).toBeInTheDocument();

    // Format mismatch in export is blocked before upload.
    const wrongFormatExport = JSON.stringify({
      picket_feed_export: 1,
      feed: { id: "other", format: "hosts", category: "mixed" },
      entries: [{ raw: "0.0.0.0 bad.example" }],
    });
    fireEvent.change(screen.getByLabelText("Import content"), { target: { value: wrongFormatExport } });
    expect(submitImportButton()).toBeDisabled();

    // Mixed-format export is also blocked before upload.
    const mixedExport = "# picket-feed-export: 1\n# feed: other\n# format: adblock\n# mixed_format_settings: true\n||a.example^\n";
    fireEvent.change(screen.getByLabelText("Import content"), { target: { value: mixedExport } });
    expect(submitImportButton()).toBeDisabled();

    // Valid content submits without base_version for the 404 empty feed.
    fireEvent.change(screen.getByLabelText("Import content"), { target: { value: "||fresh.example^\n" } });
    await waitFor(() => expect(submitImportButton()).toBeEnabled());
    fireEvent.click(submitImportButton());
    await waitFor(() => {
      const imp = api.calls.find((c) => c.method === "POST" && c.path === "/feeds/manual-imp/import");
      expect(imp?.query.get("mode")).toBe("replace");
      expect(imp?.query.get("base_version")).toBeNull();
    });

    // 3. Reopen with existing version, hit 409 conflict, verify refetch refreshes to ver-2 and second submit succeeds.
    fileMode = "ok";
    await clickFeedFileAction("Import");
    fireEvent.change(await screen.findByLabelText("Import content"), { target: { value: "||next.example^\n" } });
    await waitFor(() => expect(submitImportButton()).toBeEnabled());

    fileMode = "conflict";
    fireEvent.click(submitImportButton());
    expect(await screen.findByText(/file changed elsewhere/i)).toBeInTheDocument();

    await waitFor(() => {
      const fileGets = api.calls.filter((c) => c.method === "GET" && c.path === "/feeds/manual-imp/file");
      expect(fileGets.length).toBeGreaterThanOrEqual(4);
    });
    fireEvent.click(submitImportButton());
    await waitFor(() => {
      const imps = api.calls.filter((c) => c.method === "POST" && c.path === "/feeds/manual-imp/import");
      expect(imps.at(-1)?.query.get("base_version")).toBe("ver-2");
    });
  });

  it("omits default category when MISP metadata appears past 256 KiB and sends plain-list options for bare lists (#1297)", async () => {
    const { api, fileInput } = await openNewFeedImport("late-misp-feed");

    // 1. Late MISP picket_feed beyond HEAD_BYTES: query must omit default category=mixed.
    const padList = Array.from({ length: 12000 }, (_, i) => `item-${String(i).padStart(5, "0")}.example.com`);
    const lateMisp = JSON.stringify({
      name: "Late MISP",
      type: "hostname",
      list: padList,
      picket_feed: { id: "late-misp-feed", name: "Late MISP", format: "misp-warninglist", category: "security" },
    });
    const lateFile = new File([lateMisp], "late-misp.json", { type: "application/json" });
    fireEvent.change(fileInput, { target: { files: [lateFile] } });
    await waitFor(() => expect(submitImportButton()).toBeEnabled());
    fireEvent.click(submitImportButton());

    await waitFor(() => {
      const call = api.calls.find((c) => c.method === "POST" && c.path === "/feeds/import");
      expect(call).toBeDefined();
      expect(call?.query.get("category")).toBeNull();
      expect(call?.query.get("format")).toBeNull();
      expect(call?.query.get("id")).toBeNull();
    });

    // 2. Bare plain list passes domains_as=subdomains and strict_hostnames=true.
    fireEvent.click(await screen.findByRole("button", { name: "Import feed" }));
    fireEvent.change(await screen.findByLabelText("Import content"), { target: { value: "example.org\n" } });
    fireEvent.click(screen.getByRole("combobox", { name: "Import format" }));
    const plainOpt = await screen.findByRole("option", { name: "Plain domains" });
    fireEvent.pointerDown(plainOpt);
    fireEvent.mouseUp(plainOpt);
    fireEvent.click(plainOpt);

    fireEvent.click(await screen.findByRole("combobox", { name: "Import domain matching" }));
    const subOpt = await screen.findByRole("option", { name: /subdomains/i });
    fireEvent.pointerDown(subOpt);
    fireEvent.mouseUp(subOpt);
    fireEvent.click(subOpt);

    fireEvent.click(screen.getByRole("switch", { name: "Strict hostnames" }));
    fireEvent.click(submitImportButton());

    await waitFor(() => {
      const calls = api.calls.filter((c) => c.method === "POST" && c.path === "/feeds/import");
      expect(calls).toHaveLength(2);
      expect(calls[1]?.query.get("format")).toBe("plain");
      expect(calls[1]?.query.get("domains_as")).toBe("subdomains");
      expect(calls[1]?.query.get("strict_hostnames")).toBe("true");
    });
  });

  it("reconciles open manual file changes via feed_run, reconnect, and dataset replacement, and tracks accepted/rejected save outcomes (#1299)", async () => {
    const core = manualCore("manual-block", { content: "||original.example^\n" });
    const rejectedSamples = [{ line_no: 2, reason: "invalid rule syntax", text: "bad:::rule" }];

    mockApi([
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [{ id: "manual-block", name: "Manual block", format: "adblock", category: "mixed", enabled: true }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds/manual-block/entries", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds/manual-block/summaries", body: [] },
      {
        method: "GET",
        path: /^\/feeds\/manual-block\/runs\/\d+$/,
        body: (call: Call) => {
          const id = Number(call.path.split("/").at(-1));
          const row = core.st.runs.find((r) => r.id === id) ?? core.st.runs[0];
          return {
            policy_drops: [],
            run: {
              ...row,
              parse: { error_samples: rejectedSamples, errors: 1, lines: 2, kept: 0 },
            },
          };
        },
      },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      ...core.routes,
    ]);

    const { qc } = renderLive("/feeds/manual-block/records");
    await clickFeedFileAction("Edit file");

    const textarea = await screen.findByLabelText<HTMLTextAreaElement>("Manual feed rules");
    await waitFor(() => expect(textarea.value).toBe("||original.example^\n"));
    const readsAfterOpen = core.st.fileReads;

    // 1. Unrelated feed_run event must NOT redownload the open manual file or show conflict.
    fireEvent.change(textarea, { target: { value: "||my-local-draft.example^\n" } });
    act(() => socket().emit(feedRunFrame([{ feed: "other-feed", run: 99 }])));
    await flushMicrotasks();
    expect(core.st.fileReads).toBe(readsAfterOpen);
    expect(screen.queryByText("File changed elsewhere")).not.toBeInTheDocument();

    // 2. Concurrent write by another session triggers feed_run -> warns immediately without redownloading yet.
    const otherVer = core.save("||remote-edit.example^\n");
    const otherRun = core.finishRun(otherVer);
    act(() => socket().emit({ type: "feed_run", data: core.event(otherRun) }));

    expect(await screen.findByText("File changed elsewhere")).toBeInTheDocument();
    expect(textarea.value).toBe("||my-local-draft.example^\n");
    expect(core.st.fileReads).toBe(readsAfterOpen);

    // Explicit Load latest fetches the latest content and clears the warning. It replaces the draft, so nothing can be
    // typed into it meanwhile.
    fireEvent.click(screen.getByRole("button", { name: "Load latest" }));
    expect(textarea).toHaveAttribute("readonly");
    await waitFor(() => {
      expect(textarea.value).toBe("||remote-edit.example^\n");
      expect(screen.queryByText("File changed elsewhere")).not.toBeInTheDocument();
    });

    // 3. Dataset replacement flags recovery without discarding the draft.
    fireEvent.change(textarea, { target: { value: "||draft-before-recovery.example^\n" } });
    core.replace("||backup.example^\n", "2026-11-20T08:00:00.000000Z");
    act(() => resync(qc, true));
    expect(await screen.findByText("Core data was replaced")).toBeInTheDocument();
    expect(textarea.value).toBe("||draft-before-recovery.example^\n");

    fireEvent.click(screen.getByRole("button", { name: "Load latest" }));
    await waitFor(() => expect(textarea.value).toBe("||backup.example^\n"));

    // 4. Save valid rules -> shows processing state, then accepted outcome when matching run finishes.
    fireEvent.change(textarea, { target: { value: "||backup.example^\n||added.example^\n" } });
    fireEvent.click(screen.getByRole("button", { name: "Save file" }));
    expect(await screen.findByText("File saved — processing rules…")).toBeInTheDocument();

    const acceptedRun = core.finishRun(core.st.version, {
      status: "accepted",
      added: { dns: 1, ip: 0, browser: 0 },
      removed: { dns: 0, ip: 0, browser: 0 },
      total: { dns: 2, ip: 0, browser: 0 },
    });
    act(() => socket().emit({ type: "feed_run", data: core.event(acceptedRun) }));
    expect(await screen.findByText("Saved file accepted")).toBeInTheDocument();

    // 5. Save invalid rules rejected for parse errors -> distinguishes stored text from rejected run & shows samples.
    await clickFeedFileAction("Edit file");
    const textarea2 = await screen.findByLabelText<HTMLTextAreaElement>("Manual feed rules");
    await waitFor(() => expect(textarea2.value).toBe("||backup.example^\n||added.example^\n"));
    fireEvent.change(textarea2, { target: { value: "||backup.example^\nbad:::rule\n" } });
    fireEvent.click(screen.getByRole("button", { name: "Save file" }));
    expect(await screen.findByText("File saved — processing rules…")).toBeInTheDocument();

    const rejectedRun = core.finishRun(core.st.version, {
      status: "rejected",
      gate: "parse_errors",
      error: "too many unreadable lines",
    });
    act(() => socket().emit({ type: "feed_run", data: core.event(rejectedRun) }));
    expect(await screen.findByText("Saved file rejected — active entries unchanged")).toBeInTheDocument();
    expect(await screen.findByText(/invalid rule syntax/i)).toBeInTheDocument();
  });

  it("keeps a loaded manual file editable after a failed background read and supports saving against original version (success and real 409) (#1299)", async () => {
    let failGet = false;
    let remote = { content: "||v1.example^\n", version: "ver-1", saved_at: "2026-12-19T12:00:00Z" };

    const api = mockApi([
      ...manualFeedRoutes("manual-bg", "Manual bg"),
      {
        method: "GET",
        path: "/feeds/manual-bg/file",
        refuses: true,
        body: () => {
          if (failGet) return reply(503, { error: { code: "unavailable", message: "storage timeout" } });
          return { ...remote, size: remote.content.length };
        },
      },
      {
        method: "PUT",
        path: "/feeds/manual-bg/file",
        refuses: true,
        body: (call: Call) => {
          if (call.query.get("base_version") !== remote.version) {
            return reply(409, {
              error: { code: "conflict", message: `the file changed (version ${remote.version}); reload it and save again` },
            });
          }
          const next = typeof call.body === "string" ? call.body : "";
          remote = { content: next, version: "ver-2", saved_at: "2026-12-19T12:05:00Z" };
          return { version: remote.version, saved_at: remote.saved_at, changed: true };
        },
      },
      { method: "GET", path: "/feeds/manual-bg/runs", body: { items: [], next_cursor: null } },
    ]);

    const { qc } = renderLive("/feeds/manual-bg/records");
    await clickFeedFileAction("Edit file");
    const textarea = await screen.findByLabelText<HTMLTextAreaElement>("Manual feed rules");
    await waitFor(() => expect(textarea.value).toBe("||v1.example^\n"));

    // Edit draft, then fail a background refetch of the file.
    fireEvent.change(textarea, { target: { value: "||v1.example^\n||saved-after-bg-fail.example^\n" } });
    failGet = true;
    await act(async () => {
      await qc.invalidateQueries({ queryKey: qk.manualFile("manual-bg") });
    });

    // Warning appears, but textarea and Save stay enabled with the draft preserved.
    expect(await screen.findByText("Could not refresh file")).toBeInTheDocument();
    expect(textarea).toBeEnabled();
    expect(textarea.value).toBe("||v1.example^\n||saved-after-bg-fail.example^\n");
    expect(screen.getByRole("button", { name: "Save file" })).toBeEnabled();

    // 1. Save against original ver-1 succeeds while Core still holds ver-1.
    fireEvent.click(screen.getByRole("button", { name: "Save file" }));
    expect(await screen.findByText("Feed file saved")).toBeInTheDocument();
    const firstPut = api.calls.find((c) => c.method === "PUT" && c.path === "/feeds/manual-bg/file");
    expect(firstPut?.query.get("base_version")).toBe("ver-1");

    // 2. Reopen on ver-2, fail background read, another writer moves Core to ver-3 -> real 409 conflict.
    failGet = false;
    await clickFeedFileAction("Edit file");
    const textarea2 = await screen.findByLabelText<HTMLTextAreaElement>("Manual feed rules");
    await waitFor(() => expect(textarea2.value).toBe("||v1.example^\n||saved-after-bg-fail.example^\n"));

    fireEvent.change(textarea2, { target: { value: "||conflict-draft.example^\n" } });
    failGet = true;
    await act(async () => {
      await qc.invalidateQueries({ queryKey: qk.manualFile("manual-bg") });
    });
    expect(await screen.findByText("Could not refresh file")).toBeInTheDocument();

    remote = { content: "||someone-else.example^\n", version: "ver-3", saved_at: "2026-12-19T12:10:00Z" };
    fireEvent.click(screen.getByRole("button", { name: "Save file" }));
    expect(await screen.findByText(/the file changed \(version ver-3\)/i)).toBeInTheDocument();
    expect(textarea2.value).toBe("||conflict-draft.example^\n");

    // Once Core recovers, Load latest loads ver-3 cleanly.
    failGet = false;
    fireEvent.click(screen.getByRole("button", { name: "Load latest" }));
    await waitFor(() => expect(textarea2.value).toBe("||someone-else.example^\n"));
  });

  it("supports inline editing of manual rules and comments preserving repeated lines and layout, labels MISP JSON, and keeps provider feeds read-only (#1321)", async () => {
    const initialText = "! Header comment\n\n||dup.example^\n||dup.example^\n||keep.example^\n";
    const core = manualCore("manual-lines", { content: initialText });

    const api = mockApi([
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            { id: "manual-lines", name: "Manual lines", format: "adblock", category: "mixed", enabled: true },
            { id: "manual-misp", name: "Manual MISP", format: "misp-warninglist", category: "security", enabled: true },
            { id: "prov-ro", name: "Provider RO", provider: "gh", file: "list.txt", format: "adblock", category: "privacy", enabled: true },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds/manual-lines/entries", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds/manual-lines/summaries", body: [] },
      { method: "GET", path: "/feeds/manual-misp/status", body: { ...(fixtures["/feeds/manual-block/status"] as object), feed: "manual-misp" } },
      { method: "GET", path: "/feeds/manual-misp/entries", body: { items: [{ ...accepted, raw: "target.example" }], next_cursor: null } },
      { method: "GET", path: "/feeds/manual-misp/file", body: { content: '{"type":"hostname","list":["example.com"]}', version: "m1", saved_at: "2026-12-19T12:00:00Z", size: 42 } },
      { method: "GET", path: "/feeds/manual-misp/summaries", body: [] },
      { method: "GET", path: "/feeds/prov-ro/status", body: { ...(fixtures["/feeds/manual-block/status"] as object), feed: "prov-ro", manual: false, provider: "gh" } },
      { method: "GET", path: "/feeds/prov-ro/entries", body: { items: [{ ...accepted, source: "provider" }], next_cursor: null } },
      { method: "GET", path: "/feeds/prov-ro/summaries", body: [] },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      ...core.routes,
    ]);

    // 1. Line-based manual feed: edit repeated line #3, comment out line #2, add comment, cancel, then save.
    const manualView = renderLive("/feeds/manual-lines/records");
    await clickFeedFileAction("Edit rules & comments");

    expect(await screen.findByText("! Header comment")).toBeInTheDocument();
    expect(screen.getAllByText("||dup.example^")).toHaveLength(2);

    // Edit ONLY the second repeated line (physical file line 4; line 2 is blank) and comment out line 3.
    fireEvent.click(screen.getByRole("button", { name: "Edit line 4" }));
    fireEvent.change(screen.getByLabelText("Line 4 text"), { target: { value: "||second-only.example^" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply line" }));

    // Switching back to Accepted records while dirty asks for confirmation before discarding.
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValueOnce(false);
    fireEvent.click(screen.getByRole("button", { name: "Accepted records" }));
    expect(confirmSpy).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("table", { name: "Manual source lines" })).toBeInTheDocument();
    confirmSpy.mockRestore();

    // Discard restores both repeated lines without calling PUT.
    fireEvent.click(screen.getByRole("button", { name: "Discard changes" }));
    expect(screen.getAllByText("||dup.example^")).toHaveLength(2);
    expect(api.calls.some((c) => c.method === "PUT" && c.path === "/feeds/manual-lines/file")).toBe(false);

    // Re-apply edits, comment out line 3, add a new comment line, and save.
    fireEvent.click(screen.getByRole("button", { name: "Comment out line 3" }));
    fireEvent.click(screen.getByRole("button", { name: "Edit line 4" }));
    fireEvent.change(screen.getByLabelText("Line 4 text"), { target: { value: "||second-only.example^" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply line" }));

    fireEvent.change(screen.getByLabelText("New rule or comment"), { target: { value: "Added note" } });
    fireEvent.click(screen.getByRole("checkbox", { name: "Add as comment" }));
    fireEvent.click(screen.getByRole("button", { name: "Add line" }));
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));

    await waitFor(() => {
      const put = api.calls.find((c) => c.method === "PUT" && c.path === "/feeds/manual-lines/file");
      expect(put).toBeDefined();
      expect(put?.body).toBe("! Header comment\n\n! ||dup.example^\n||second-only.example^\n||keep.example^\n! Added note\n");
    });
    manualView.unmount();

    // 2. MISP warninglist manual feed: no line editor, clear JSON note and JSON textarea label.
    const mispView = renderLive("/feeds/manual-misp/records");
    expect(await screen.findByText(/MISP warning lists are stored as JSON/i)).toBeInTheDocument();
    await expandAcceptedRule();
    expect(screen.queryByRole("button", { name: "Edit rule" })).not.toBeInTheDocument();
    const mispFiles = await openFeedFiles();
    expect(mispFiles.queryByRole("button", { name: "Edit rules & comments" })).not.toBeInTheDocument();
    fireEvent.click(mispFiles.getByRole("button", { name: "Edit file" }));
    expect(await screen.findByLabelText("MISP warning list JSON")).toBeInTheDocument();
    mispView.unmount();

    // 3. Provider feed: completely read-only (no Edit file, no Edit rules & comments).
    const provView = renderLive("/feeds/prov-ro/records");
    await screen.findByRole("table", { name: "Feed records" });
    await expandAcceptedRule();
    expect(screen.queryByRole("button", { name: "Edit rule" })).not.toBeInTheDocument();
    const providerFiles = await openFeedFiles();
    expect(providerFiles.queryByRole("button", { name: "Edit file" })).not.toBeInTheDocument();
    expect(providerFiles.queryByRole("button", { name: "Edit rules & comments" })).not.toBeInTheDocument();
    provView.unmount();
  });

  it("pages the lines of a manual file, shows an added line, and keeps the open one in reach", async () => {
    const content = Array.from({ length: 60 }, (_, i) => `||host-${i + 1}.example^`).join("\n") + "\n";
    mockApi([
      ...manualFeedRoutes("manual-block", "Manual block"),
      { method: "GET", path: "/feeds/manual-block/file", body: { content, version: "v1", saved_at: "2026-12-19T12:00:00Z", size: content.length } },
    ]);
    renderLive("/feeds/manual-block/records");
    // A list with one page has the same bar.
    expect(await screen.findByText("Page 1 of 1 · 0 shown")).toBeInTheDocument();
    await clickFeedFileAction("Edit rules & comments");
    expect(await screen.findByText("||host-50.example^")).toBeInTheDocument();
    expect(screen.queryByText("||host-51.example^")).not.toBeInTheDocument();
    expect(screen.getByText("Page 1 of 2 · 50 shown")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Edit line 3" }));
    fireEvent.click(screen.getByRole("button", { name: "Next lines page" }));
    expect(screen.getByText("||host-60.example^")).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: "Line 3 text" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel edit" }));

    fireEvent.click(screen.getByRole("button", { name: "Previous lines page" }));
    fireEvent.change(screen.getByRole("textbox", { name: "New rule or comment" }), { target: { value: "||added.example^" } });
    fireEvent.click(screen.getByRole("button", { name: "Add line" }));
    expect(screen.getByText("||added.example^")).toBeInTheDocument();
    expect(screen.getByText("Page 2 of 2 · 11 shown")).toBeInTheDocument();
  });

  it("shows the lines Core reads as comments, // ones too, also after a save (#1784)", async () => {
    const core = manualCore("manual-block", { content: "// my notes\nads.example.com\n//t100.ru^$third-party\n" });
    const api = mockApi([
      {
        method: "GET",
        path: "/feeds",
        body: { items: [{ id: "manual-block", name: "Manual block", format: "plain", category: "mixed", enabled: true }], next_cursor: null },
      },
      { method: "GET", path: "/feeds/manual-block/entries", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      ...core.routes,
    ]);
    renderLive("/feeds/manual-block/records");
    await clickFeedFileAction("Edit rules & comments");

    const kinds = () =>
      within(screen.getByRole("table", { name: "Manual source lines" }))
        .getAllByRole("button", { name: /^(Comment out|Uncomment) line/ })
        .map((b) => b.getAttribute("aria-label"));
    expect(await screen.findByText("// my notes")).toBeInTheDocument();
    expect(kinds()).toEqual(["Uncomment line 1", "Comment out line 2", "Comment out line 3"]);

    fireEvent.click(screen.getByRole("button", { name: "Edit line 1" }));
    fireEvent.change(screen.getByLabelText("Line 1 text"), { target: { value: "our notes" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply line" }));
    fireEvent.change(screen.getByLabelText("New rule or comment"), { target: { value: "// a note" } });
    fireEvent.click(screen.getByRole("button", { name: "Add line" }));
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() =>
      expect(api.calls.find((c) => c.method === "PUT")?.body).toBe("# our notes\nads.example.com\n//t100.ru^$third-party\n// a note\n"),
    );
    await waitFor(() => expect(kinds()).toEqual(["Uncomment line 1", "Comment out line 2", "Comment out line 3", "Uncomment line 4"]));
  });

  it("separates appended lines when a manual file lacks a trailing newline and handles 409 conflicts with Load latest (#1321)", async () => {
    const core = manualCore("manual-notrail", { content: "||first.example^" });

    const api = mockApi([
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [{ id: "manual-notrail", name: "No Trailing NL", format: "adblock", category: "mixed", enabled: true }],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds/manual-notrail/entries", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds/manual-notrail/summaries", body: [] },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      ...core.routes,
    ]);

    renderLive("/feeds/manual-notrail/records");
    await clickFeedFileAction("Edit rules & comments");
    expect(await screen.findByText("||first.example^")).toBeInTheDocument();

    // 1. Append a rule to a file lacking a trailing newline -> must separate lines with \n, never merge into one rule!
    fireEvent.change(screen.getByLabelText("New rule or comment"), { target: { value: "||second.example^" } });
    fireEvent.click(screen.getByRole("button", { name: "Add line" }));
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));

    await waitFor(() => {
      const put = api.calls.find((c) => c.method === "PUT" && c.path === "/feeds/manual-notrail/file");
      expect(put?.body).toBe("||first.example^\n||second.example^\n");
    });

    // Own save must NOT trigger a false "File changed elsewhere" conflict banner.
    expect(screen.queryByText("File changed elsewhere")).not.toBeInTheDocument();

    // 2. Concurrent remote write causes 409 on next inline save -> shows conflict, preserves draft, and Load latest reloads.
    core.save("||remote-latest.example^\n");
    fireEvent.change(screen.getByLabelText("New rule or comment"), { target: { value: "||local-conflict.example^" } });
    fireEvent.click(screen.getByRole("button", { name: "Add line" }));
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));

    expect(await screen.findByText("File changed elsewhere")).toBeInTheDocument();
    expect(screen.getByText("||local-conflict.example^")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Load latest" }));
    expect(await screen.findByText("||remote-latest.example^")).toBeInTheDocument();
    expect(screen.queryByText("File changed elsewhere")).not.toBeInTheDocument();
  });

  async function openLines(id: string, content: string, first: Route[] = []) {
    const core = manualCore(id, { content });
    const api = mockApi([
      ...first,
      {
        method: "GET",
        path: "/feeds",
        body: { items: [{ id, name: "Manual lines", format: "adblock", category: "mixed", enabled: true }], next_cursor: null },
      },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      { method: "GET", path: `/feeds/${id}/entries`, body: { items: [], next_cursor: null } },
      { method: "GET", path: `/feeds/${id}/summaries`, body: [] },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      ...core.routes,
    ]);
    renderLive(`/feeds/${id}/records`);
    await clickFeedFileAction("Edit rules & comments");
    await screen.findByRole("table", { name: "Manual source lines" });
    return api;
  }

  async function savedBody(api: ReturnType<typeof mockApi>, id: string) {
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    let body: unknown;
    await waitFor(() => {
      const put = api.calls.find((c) => c.method === "PUT" && c.path === `/feeds/${id}/file`);
      expect(put).toBeDefined();
      body = put?.body;
    });
    return body;
  }

  describe("removing a line while another line is open in the editor (#1507)", () => {
    it("applies the edit to its own row after a row above it is removed", async () => {
      const api = await openLines("manual-shift", "||a.example^\n||b.example^\n||c.example^\n||d.example^\n");
      expect(await screen.findByText("||c.example^")).toBeInTheDocument();

      fireEvent.click(screen.getByRole("button", { name: "Edit line 3" }));
      fireEvent.change(screen.getByLabelText("Line 3 text"), { target: { value: "||c-edited.example^" } });
      fireEvent.click(screen.getByRole("button", { name: "Remove line 1" }));

      // The editor stays on line 3 with the typed text; its neighbour is untouched.
      expect(screen.getByLabelText<HTMLInputElement>("Line 3 text").value).toBe("||c-edited.example^");
      expect(screen.getByText("||d.example^")).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Apply line" }));

      expect(screen.getByText("||c-edited.example^")).toBeInTheDocument();
      expect(screen.getByText("||d.example^")).toBeInTheDocument();
      expect(await savedBody(api, "manual-shift")).toBe("||b.example^\n||c-edited.example^\n||d.example^\n");
    });

    it("keeps the edit on its row with a search filter and repeated lines", async () => {
      const api = await openLines("manual-filter", "||dup.example^\n||other.example^\n||dup.example^\n||last.example^\n");
      expect(await screen.findByText("||other.example^")).toBeInTheDocument();

      fireEvent.change(screen.getByLabelText(/Search records/i), { target: { value: "dup" } });
      await waitFor(() => {
        expect(screen.queryByText("||other.example^")).not.toBeInTheDocument();
      });
      expect(screen.getAllByText("||dup.example^")).toHaveLength(2);

      fireEvent.click(screen.getByRole("button", { name: "Edit line 3" }));
      fireEvent.change(screen.getByLabelText("Line 3 text"), { target: { value: "||dup-edited.example^" } });
      fireEvent.click(screen.getByRole("button", { name: "Remove line 1" }));

      expect(screen.getByLabelText<HTMLInputElement>("Line 3 text").value).toBe("||dup-edited.example^");
      fireEvent.click(screen.getByRole("button", { name: "Apply line" }));
      expect(screen.getByText("||dup-edited.example^")).toBeInTheDocument();
      expect(screen.queryByText("||dup.example^")).not.toBeInTheDocument();

      expect(await savedBody(api, "manual-filter")).toBe("||other.example^\n||dup-edited.example^\n||last.example^\n");
    });

    it("keeps editing the last row after an earlier row is removed and a line is appended", async () => {
      const api = await openLines("manual-last", "||a.example^\n||b.example^\n||c.example^\n");
      expect(await screen.findByText("||c.example^")).toBeInTheDocument();

      fireEvent.click(screen.getByRole("button", { name: "Edit line 3" }));
      fireEvent.change(screen.getByLabelText("Line 3 text"), { target: { value: "||c-edited.example^" } });
      fireEvent.click(screen.getByRole("button", { name: "Remove line 1" }));
      expect(screen.getByLabelText<HTMLInputElement>("Line 3 text").value).toBe("||c-edited.example^");

      // Append a line repeating the edited row's original text.
      fireEvent.change(screen.getByLabelText("New rule or comment"), { target: { value: "||c.example^" } });
      fireEvent.click(screen.getByRole("button", { name: "Add line" }));
      expect(screen.getByText("||c.example^")).toBeInTheDocument();
      expect(screen.getAllByRole("button", { name: "Apply line" })).toHaveLength(1);

      fireEvent.click(screen.getByRole("button", { name: "Apply line" }));
      // The visible draft matches what is saved.
      const table = screen.getByRole("table", { name: "Manual source lines" });
      const cells = Array.from(table.querySelectorAll("code"), (el) => el.textContent);
      expect(cells).toEqual(["||b.example^", "||c-edited.example^", "||c.example^"]);
      expect(await savedBody(api, "manual-last")).toBe("||b.example^\n||c-edited.example^\n||c.example^\n");
    });
  });

  describe("saving while something isn't applied yet (#1996)", () => {
    const puts = (api: ReturnType<typeof mockApi>) => api.calls.filter((c) => c.method === "PUT");
    const field = (name: string) => screen.getByLabelText<HTMLInputElement>(name);
    const type = (name: string, value: string) => fireEvent.change(screen.getByLabelText(name), { target: { value } });
    const click = (name: string) => fireEvent.click(screen.getByRole("button", { name }));

    async function applyLine1(id: string, first: Route[] = []) {
      const api = await openLines(id, "||a.example^\n||b.example^\n||c.example^\n", first);
      await screen.findByText("||a.example^");
      click("Edit line 1");
      type("Line 1 text", "||a-edited.example^");
      click("Apply line");
      return api;
    }

    it("refuses the save while an open line has changes, and saves once they are applied", async () => {
      const api = await applyLine1("manual-open");
      click("Edit line 2");
      type("Line 2 text", "||b-edited.example^");
      click("Save changes");
      expect(await screen.findByRole("alert")).toHaveTextContent(/Line 2 has changes that aren't applied/);
      expect(field("Line 2 text").value).toBe("||b-edited.example^");
      expect(puts(api)).toHaveLength(0);

      click("Apply line");
      expect(screen.queryByRole("alert")).not.toBeInTheDocument();
      expect(await savedBody(api, "manual-open")).toBe("||a-edited.example^\n||b-edited.example^\n||c.example^\n");
    });

    it("keeps an open line with changes when another line's Edit is selected, and in view under a search", async () => {
      await applyLine1("manual-switch");
      click("Edit line 2");
      fireEvent.click(screen.getByRole("checkbox", { name: "Comment" }));
      click("Edit line 3");
      expect(await screen.findByRole("alert")).toHaveTextContent(/Line 2 has changes that aren't applied/);
      expect(field("Line 2 text").value).toBe("||b.example^");
      expect(field("Line 2 text")).toHaveFocus();
      expect(field("Line 2 text").closest("tr")).toContainElement(screen.getByRole("alert"));
      expect(screen.queryByLabelText("Line 3 text")).not.toBeInTheDocument();

      fireEvent.change(screen.getByLabelText(/Search records/i), { target: { value: "c.example" } });
      await waitFor(() => expect(screen.queryByText("||a-edited.example^")).not.toBeInTheDocument());
      expect(screen.getByLabelText("Line 2 text")).toBeInTheDocument();
      click("Cancel edit");
      expect(screen.queryByRole("alert")).not.toBeInTheDocument();
      click("Edit line 3");
      expect(screen.getByLabelText("Line 3 text")).toBeInTheDocument();
    });

    it("refuses the save while the new-line field holds text that wasn't added", async () => {
      const api = await applyLine1("manual-new");
      type("New rule or comment", "||new.example^");
      click("Save changes");
      expect(await screen.findByRole("alert")).toHaveTextContent(/new line hasn't been added/);
      expect(field("New rule or comment").value).toBe("||new.example^");
      expect(puts(api)).toHaveLength(0);

      click("Add line");
      expect(await savedBody(api, "manual-new")).toBe("||a-edited.example^\n||b.example^\n||c.example^\n||new.example^\n");
    });

    it("lets an open line without changes be saved over and switched away from", async () => {
      const api = await applyLine1("manual-clean");
      click("Edit line 2");
      click("Edit line 3");
      expect(screen.queryByLabelText("Line 2 text")).not.toBeInTheDocument();
      expect(screen.getByLabelText("Line 3 text")).toBeInTheDocument();
      expect(await savedBody(api, "manual-clean")).toBe("||a-edited.example^\n||b.example^\n||c.example^\n");
    });

    it("takes no edits in the line view or the whole-file editor while a save is under way", async () => {
      let answer!: (value: unknown) => void;
      const slow = (id: string): Route => ({
        method: "PUT",
        path: `/feeds/${id}/file`,
        body: () => new Promise((resolve) => { answer = resolve; }),
      });
      const refused = reply(500, { error: { code: "internal", message: "disk full" } });

      const api = await applyLine1("manual-slow", [slow("manual-slow")]);
      click("Save changes");
      await waitFor(() => expect(puts(api)).toHaveLength(1));
      expect(screen.getByRole("button", { name: "Edit line 2" })).toBeDisabled();
      expect(field("New rule or comment")).toBeDisabled();
      answer(refused);
      await waitFor(() => expect(screen.getByRole("button", { name: "Edit line 2" })).toBeEnabled());

      await clickFeedFileAction("Edit file");
      await waitFor(() => expect(field("Manual feed rules")).toBeEnabled());
      type("Manual feed rules", "||whole.example^\n");
      click("Save file");
      await waitFor(() => expect(puts(api)).toHaveLength(2));
      expect(field("Manual feed rules")).toHaveAttribute("readonly");
      answer(refused);
      await waitFor(() => expect(field("Manual feed rules")).not.toHaveAttribute("readonly"));
      expect(field("Manual feed rules").value).toBe("||whole.example^\n");
    });
  });

  it.each([
    ["an open line with changes", () => {
      fireEvent.click(screen.getByRole("button", { name: "Edit line 1" }));
      fireEvent.change(screen.getByLabelText("Line 1 text"), { target: { value: "||a-edited.example^" } });
    }, "||a-edited.example^"],
    ["a new line that wasn't added", () => {
      fireEvent.change(screen.getByLabelText("New rule or comment"), { target: { value: "||new.example^" } });
    }, "||new.example^"],
    ["an open line without changes", () => {
      fireEvent.click(screen.getByRole("button", { name: "Edit line 1" }));
    }, null],
  ])("asks before leaving the line view only when text would be lost: %s (#2002)", async (_, act, text) => {
    const asks = text !== null;
    await openLines("manual-leave", "||a.example^\n||b.example^\n");
    await screen.findByText("||a.example^");
    act();
    // What the console's own prompts on leaving the page go by.
    expect(document.querySelector("[data-unsaved]") !== null).toBe(asks);
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    fireEvent.click(screen.getByRole("button", { name: "Accepted records" }));
    expect(confirm).toHaveBeenCalledTimes(asks ? 1 : 0);
    expect(screen.queryByRole("table", { name: "Manual source lines" }) !== null).toBe(asks);
    if (asks) expect(screen.getByDisplayValue(text)).toBeInTheDocument();
    confirm.mockRestore();
  });

  it("says before importing which rule types an export leaves out (#1844)", async () => {
    const exported = (as: "json" | "file") => {
      const modes = { dns: { mode: "drop" }, ip: { mode: "replace" }, browser: { mode: "replace" } };
      return as === "json"
        ? JSON.stringify({ picket_feed_export: 1, feed: { id: "src", format: "adblock", modes }, entries: [] })
        : `! picket-feed-export: 1\n! feed: src\n! format: adblock\n! modes: ${JSON.stringify(modes)}\n@@||a.example/\n`;
    };
    const { textarea } = await openNewFeedImport();
    // What the export itself leaves out.
    for (const value of [
      JSON.stringify({ picket_feed_export: 1, feed: { id: "src", format: "adblock", left_out: 3 }, entries: [] }),
      "! picket-feed-export: 1\n! feed: src\n! format: adblock\n! left_out: 3\n||a.example^\n",
    ]) {
      fireEvent.change(textarea, { target: { value } });
      expect(await screen.findByText(/Browser rules left out of this export: 3\./)).toBeInTheDocument();
      fireEvent.change(textarea, { target: { value: "||a.example^\n" } });
      await waitFor(() => expect(screen.queryByText(/left out of this export/)).not.toBeInTheDocument());
    }
    for (const as of ["json", "file"] as const) {
      fireEvent.change(textarea, { target: { value: exported(as) } });
      expect(await screen.findByText(/Not stored in the new feed, as in the exported one: DNS rules\./)).toBeInTheDocument();
      fireEvent.change(textarea, { target: { value: "||a.example^\n" } });
      await waitFor(() => expect(screen.queryByText(/Not stored in the new feed/)).not.toBeInTheDocument());
    }
    cleanup();

    mockApi([
      ...manualFeedRoutes("manual-imp", "Manual imp"),
      { method: "GET", path: "/feeds/manual-imp/file", body: manualFileReply(null) },
    ]);
    renderLive("/feeds/manual-imp/records");
    await clickFeedFileAction("Import");
    fireEvent.change(await screen.findByLabelText("Import content"), { target: { value: exported("file") } });
    expect(await screen.findByText(/not in the exported one: DNS rules\. Lines that would add these are left out: DNS rules\.$/)).toBeInTheDocument();
    cleanup();

    // An import adds to a provider feed only the types it keeps adding to.
    for (const [dns, warns] of [["aggregate", true], ["replace", false]] as const) {
      const routes = manualFeedRoutes("got", "Got");
      const provided = { id: "got", name: "Got", provider: "http", format: "adblock", category: "mixed", enabled: true, modes: { dns: { mode: dns } } };
      mockApi(routes.map((r) => (r.path === "/feeds" ? { ...r, body: { items: [provided], next_cursor: null } } : r)));
      renderLive("/feeds/got/records");
      await clickFeedFileAction("Import");
      fireEvent.change(await screen.findByLabelText("Import content"), { target: { value: exported("file") } });
      expect(await screen.findByText(/Detected input/)).toBeInTheDocument();
      expect(screen.queryAllByText(/Stored in this feed, but not in the exported one/)).toHaveLength(warns ? 1 : 0);
      cleanup();
    }

    // A browser rule may come with a DNS rule that must not be lost.
    const routes = manualFeedRoutes("all", "All");
    const takesAll = { id: "all", name: "All", format: "adblock", category: "mixed", enabled: true, modes: { browser: { mode: "replace" } } };
    mockApi([
      ...routes.map((r) => (r.path === "/feeds" ? { ...r, body: { items: [takesAll], next_cursor: null } } : r)),
      { method: "GET", path: "/feeds/all/file", body: manualFileReply(null) },
    ]);
    renderLive("/feeds/all/records");
    await clickFeedFileAction("Import");
    fireEvent.change(await screen.findByLabelText("Import content"), {
      target: { value: '! picket-feed-export: 1\n! feed: src\n! format: adblock\n! modes: {"browser":{"mode":"drop"}}\n||a.example^$all\n' },
    });
    expect(await screen.findByText(/not in the exported one: Browser rules\. The import may add some of these: Browser rules\.$/)).toBeInTheDocument();
  });

  it("sends bare-list rule policy options (redirects, client_rules, browser_changes) on adblock import (#1297)", async () => {
    const { api, textarea } = await openNewFeedImport("bare-policy");

    fireEvent.change(textarea, { target: { value: "||example.org^\n" } });
    expect(await screen.findByText(/Detected input: a plain list file/i)).toBeInTheDocument();

    for (const label of ["Import redirects policy", "Import client-specific rules policy", "Import browser changes policy"]) {
      fireEvent.click(screen.getByRole("combobox", { name: label }));
      const dropOpt = await screen.findByRole("option", { name: "Drop" });
      fireEvent.pointerDown(dropOpt);
      fireEvent.mouseUp(dropOpt);
      fireEvent.click(dropOpt);
    }

    fireEvent.click(submitImportButton());
    await waitFor(() => {
      const post = api.calls.find((c) => c.method === "POST" && c.path === "/feeds/import");
      expect(post?.query.get("format")).toBe("adblock");
      expect(post?.query.get("redirects")).toBe("drop");
      expect(post?.query.get("client_rules")).toBe("drop");
      expect(post?.query.get("browser_changes")).toBe("drop");
    });
  });
});
