// Manual file recovery when GET /feeds/{id}/file fails verification or returns incomplete data:
// fresh navigation shows the full-replacement recovery flow, preserves optimistic base_version
// locking (409), keeps partial/unverified content out of the editor, and recovers via PUT or
// Import… -> Replace (for both new content and same-digest repair).
import { describe, expect, it } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { EditorView } from "@codemirror/view";
import { mockApi, mutations, reply, type Call, type Route } from "@/test/mock-api";
import { manualCore } from "@/test/manual-core";
import { renderApp } from "@/test/render";
import { feedRunFrame } from "@/test/events";
import { resync } from "@/api/events";
import { qk } from "@/api/queries";
import type { FeedFile } from "@/api/types";
import { socket } from "@/test/sockets";
import captured from "@/test/fixtures/core.json";
import { fetchManualFile } from "./data";

const T = { timeout: 8000 };
const FILE_PATH = "/feeds/manual-block/file";
const IMPORT_PATH = "/feeds/manual-block/import";
const STATUS_PATH = "/feeds/manual-block/status";

function editorView(): EditorView {
  const host = screen.getByTestId("code-editor");
  return EditorView.findFromDOM(host.querySelector(".cm-editor") as HTMLElement)!;
}

async function setEditorText(text: string) {
  await screen.findByTestId("code-editor", undefined, T);
  const view = editorView();
  act(() => view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: text } }));
}

function unreadableReply(version: string, savedAt: string, size: number) {
  return reply(500, {
    error: {
      code: "file_unreadable",
      message: "the stored file failed its integrity check; replace it to recover",
      details: { version, saved_at: savedAt, size },
    },
  });
}

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

type ManualCore = ReturnType<typeof manualCore>;
interface RecoveryState {
  damaged: boolean;
  partial: boolean;
}

interface RecoveryMockOptions {
  content?: string;
  damaged?: boolean;
  partial?: boolean;
  withPut?: boolean;
  withImport?: boolean;
  withStatus?: boolean;
  checkImportBase?: boolean;
  beforeFile?: (c: Call) => Promise<void> | void;
  beforePut?: (c: Call) => Promise<void> | void;
  beforePost?: () => Promise<void> | void;
  beforeStatus?: () => Promise<void> | void;
  onPost?: () => void;
}

function fileRoute(core: ManualCore, state: RecoveryState, beforeFile?: (c: Call) => Promise<void> | void): Route {
  return {
    method: "GET",
    path: FILE_PATH,
    refuses: true,
    body: async (c: Call) => {
      core.st.fileReads++;
      if (beforeFile) await beforeFile(c);
      if (state.damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
      if (state.partial) return { version: core.st.version, saved_at: core.st.savedAt, size: core.st.content.length };
      return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
    },
  };
}

function putRoute(core: ManualCore, state: RecoveryState, beforePut?: (c: Call) => Promise<void> | void): Route {
  return {
    method: "PUT",
    path: FILE_PATH,
    refuses: true,
    body: async (c: Call) => {
      if (beforePut) await beforePut(c);
      if ((c.query.get("base_version") ?? null) !== core.st.version) {
        return reply(409, { error: { code: "conflict", message: `the file changed since it was read (version ${core.st.version})` } });
      }
      state.damaged = false;
      state.partial = false;
      const raw = typeof c.body === "string" ? c.body : "";
      // Match core `body::copy_text`, which strips at most one leading UTF-8 BOM.
      const text = raw.startsWith("\uFEFF") ? raw.slice(1) : raw;
      const changed = text !== core.st.content;
      if (changed) core.save(text);
      return { version: core.st.version, saved_at: core.st.savedAt, changed };
    },
  };
}

function importRoute(core: ManualCore, state: RecoveryState, sentVersions: (string | null)[], opts: RecoveryMockOptions): Route {
  return {
    method: "POST",
    path: IMPORT_PATH,
    refuses: true,
    body: async (c: Call) => {
      opts.onPost?.();
      const base = c.query.get("base_version");
      sentVersions.push(base);
      if (opts.beforePost) await opts.beforePost();
      if ((opts.checkImportBase ?? true) && base !== core.st.version) {
        return reply(409, { error: { code: "conflict", message: `the file changed (version ${core.st.version})` } });
      }
      state.damaged = false;
      state.partial = false;
      const text = typeof c.body === "string" ? c.body : "";
      const changed = text !== core.st.content;
      if (changed) core.save(text);
      return { feed: "manual-block", created: false, version: core.st.version, saved_at: core.st.savedAt, changed, run_queued: false, entries: null };
    },
  };
}

function statusRoute(core: ManualCore, beforeStatus?: () => Promise<void> | void): Route {
  return {
    method: "GET",
    path: STATUS_PATH,
    body: async () => {
      core.st.statusReads++;
      if (beforeStatus) await beforeStatus();
      return { ...captured["/feeds/manual-block/status"], version: core.st.version, saved_at: core.st.savedAt };
    },
  };
}

function setupRecoveryMock(opts: RecoveryMockOptions = {}) {
  const core = manualCore("manual-block", opts.content === undefined ? undefined : { content: opts.content });
  const state: RecoveryState = { damaged: opts.damaged ?? false, partial: opts.partial ?? false };
  const sentVersions: (string | null)[] = [];
  const skip = new Set<string>([`GET ${FILE_PATH}`]);
  if (opts.withPut) skip.add(`PUT ${FILE_PATH}`);
  if (opts.withImport) skip.add(`POST ${IMPORT_PATH}`);
  if (opts.withStatus) skip.add(`GET ${STATUS_PATH}`);

  const routes: Route[] = [
    ...core.routes.filter((r) => !skip.has(`${r.method ?? ""} ${typeof r.path === "string" ? r.path : ""}`)),
    fileRoute(core, state, opts.beforeFile),
  ];
  if (opts.withPut) routes.push(putRoute(core, state, opts.beforePut));
  if (opts.withImport) routes.push(importRoute(core, state, sentVersions, opts));
  if (opts.withStatus) routes.push(statusRoute(core, opts.beforeStatus));
  const { calls } = mockApi(routes);
  return { core, state, calls, sentVersions };
}

async function openImportWithFile(user: ReturnType<typeof userEvent.setup>, text: string, filename: string) {
  await user.click(screen.getByRole("button", { name: /Import…/ }));
  const dialog = await screen.findByRole("dialog");
  await user.upload(within(dialog).getByLabelText("File"), new File([text], filename));
  await within(dialog).findByText(/a plain list file/, undefined, T);
  return dialog;
}

describe("manual file recovery on GET /file failure", () => {
  it("restores the verified bytes when a clean CRLF document becomes unreadable", async () => {
    const content = "one.example\r\ntwo.example\r\n";
    const { core, state, calls } = setupRecoveryMock({ content });
    const version = core.st.version;
    const user = userEvent.setup();
    const { queryClient } = renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    state.damaged = true;
    await act(async () => {
      await queryClient.refetchQueries({ queryKey: qk.manualFile("manual-block"), exact: true });
    });
    await user.click(await screen.findByRole("button", { name: "Restore file" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.method === "PUT")).toBe(true), T);
    const put = mutations(calls).find((c) => c.method === "PUT")!;
    expect(put.query.get("base_version")).toBe(version);
    expect(put.body).toBe(content);
  });

  it("opens fresh navigation in recovery mode without loading corrupt text and replaces with new content", async () => {
    const user = userEvent.setup();
    const { core, calls } = setupRecoveryMock({ damaged: true, withPut: true });
    const v1 = core.st.version;

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/Unverified contents were not loaded/)).toBeInTheDocument();
    expect(editorView().state.doc.toString()).toBe("");
    expect(screen.getByRole("button", { name: "Replace file" })).toBeDisabled();
    // Authoritative version came directly from 500 file_unreadable details without needing /status.
    expect(core.st.statusReads).toBe(0);

    await setEditorText("||recovered.example^\n");
    expect(screen.getByRole("button", { name: "Replace file" })).toBeEnabled();
    await user.click(screen.getByRole("button", { name: "Replace file" }));

    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    expect(editorView().state.doc.toString()).toBe("||recovered.example^\n");
    expect(screen.getByText(/Replaced the file/)).toBeInTheDocument();
    expect(screen.getByText(/Waiting for the update's result/)).toBeInTheDocument();

    const put = mutations(calls).find((c) => c.method === "PUT" && c.path === FILE_PATH)!;
    expect(put.query.get("base_version")).toBe(v1);
  });

  it("supports same-digest repair (changed: false) from recovery mode", async () => {
    const user = userEvent.setup();
    const { core, calls } = setupRecoveryMock({ damaged: true, withPut: true });
    const original = core.st.content;
    const v1 = core.st.version;

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    await setEditorText(original);
    await user.click(screen.getByRole("button", { name: "Replace file" }));

    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    expect(editorView().state.doc.toString()).toBe(original);
    expect(screen.getByText("Restored the stored file.")).toBeInTheDocument();
    const put = mutations(calls).find((c) => c.method === "PUT" && c.path === FILE_PATH)!;
    expect(put.query.get("base_version")).toBe(v1);
  });

  it("preserves optimistic 409 conflict handling in recovery mode and reloads to the newer version", async () => {
    const user = userEvent.setup();
    const { core, calls } = setupRecoveryMock({ damaged: true, withPut: true });
    const v1 = core.st.version;

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    await setEditorText("||replacement.example^\n");

    // Another writer advances the authoritative version while the stored blob remains unreadable.
    const v2 = core.save("||concurrent.example^\n");
    await user.click(screen.getByRole("button", { name: "Replace file" }));

    expect(await screen.findByText("The file changed since you opened it", undefined, T)).toBeInTheDocument();
    expect(editorView().state.doc.toString()).toBe("||replacement.example^\n");

    // Reload picks up v2 without discarding the typed replacement and lets the retry succeed.
    await user.click(screen.getByRole("button", { name: /Reload the file/ }));
    await waitFor(() => expect(screen.queryByText("The file changed since you opened it")).toBeNull(), T);
    expect(editorView().state.doc.toString()).toBe("||replacement.example^\n");

    await user.click(screen.getByRole("button", { name: "Replace file" }));
    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    expect(editorView().state.doc.toString()).toBe("||replacement.example^\n");

    const puts = mutations(calls).filter((c) => c.method === "PUT" && c.path === FILE_PATH);
    expect(puts.map((c) => c.query.get("base_version"))).toEqual([v1, v2]);
  });

  it("rejects partial 200 GET /file payloads and falls back to /status for authoritative base_version", async () => {
    const user = userEvent.setup();
    const { core, calls } = setupRecoveryMock({ partial: true, withPut: true });
    const v1 = core.st.version;

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    expect(core.st.statusReads).toBeGreaterThanOrEqual(1);
    expect(editorView().state.doc.toString()).toBe("");

    await setEditorText("||full-replacement.example^\n");
    await user.click(screen.getByRole("button", { name: "Replace file" }));
    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    expect(editorView().state.doc.toString()).toBe("||full-replacement.example^\n");

    const put = mutations(calls).find((c) => c.method === "PUT" && c.path === FILE_PATH)!;
    expect(put.query.get("base_version")).toBe(v1);
  });

  it("refetches the File tab after Import… -> Replace repairs an unreadable file (same-digest)", async () => {
    const user = userEvent.setup();
    const { core, calls } = setupRecoveryMock({ damaged: true, withImport: true });
    const original = core.st.content;
    const v1 = core.st.version;

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();

    const dialog = await openImportWithFile(user, original, "repair.txt");
    await user.click(within(dialog).getByRole("button", { name: "Import" }));

    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    expect(editorView().state.doc.toString()).toBe(original);
    expect(screen.getByText("Restored the stored file.")).toBeInTheDocument();

    const post = mutations(calls).find((c) => c.method === "POST" && c.path === IMPORT_PATH)!;
    expect(post.query.get("mode")).toBe("replace");
    expect(post.query.get("base_version")).toBe(v1);
  });

  it("loads the current file into the editor when Reload after a 409 finds a readable version", async () => {
    const user = userEvent.setup();
    const { core, state } = setupRecoveryMock({ damaged: true });

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    await setEditorText("||stale-attempt.example^\n");

    // Another writer replaces and repairs the file on core before we submit.
    core.save("||healthy-elsewhere.example^\n");
    state.damaged = false;

    await user.click(screen.getByRole("button", { name: "Replace file" }));
    expect(await screen.findByText("The file changed since you opened it", undefined, T)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Reload the file/ }));
    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    expect(editorView().state.doc.toString()).toBe("||healthy-elsewhere.example^\n");
  });

  it("accepts the captured healthy payload and an empty saved file", async () => {
    const file = captured["/feeds/manual-block/file"];
    let empty = false;
    mockApi([{ method: "GET", path: FILE_PATH, body: () => (empty ? { ...file, content: "", size: 0 } : file) }]);
    expect(await fetchManualFile("manual-block")).toEqual(file);
    empty = true;
    expect((await fetchManualFile("manual-block"))?.content).toBe("");
  });

  it("retains the recovery page version for Import… -> Replace through a concurrent save until explicit conflict retry", async () => {
    const user = userEvent.setup();
    const { core, sentVersions } = setupRecoveryMock({ damaged: true, withImport: true });
    const opened = core.st.version;

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();

    const dialog = await openImportWithFile(user, "||imported.example^\n", "new.txt");

    // Concurrent save happens before the user submits Import.
    const concurrentVersion = core.save("||someone-else.example^\n");
    await user.click(within(dialog).getByRole("button", { name: "Import" }));

    // Must send the version the user saw on the recovery page and receive 409 rather than silently overwriting.
    expect(await within(dialog).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
    expect(sentVersions).toEqual([opened]);

    // Explicit retry after 409 fetches the current version and succeeds.
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    expect(sentVersions).toEqual([opened, concurrentVersion]);
    expect(editorView().state.doc.toString()).toBe("||imported.example^\n");
  });

  it("preserves edits made while a recovery PUT is pending and binds clean baseline and saved version", async () => {
    const user = userEvent.setup();
    const gate = deferred();
    let holdFirstPut = true;
    const { core, calls } = setupRecoveryMock({
      damaged: true,
      withPut: true,
      beforePut: async () => {
        if (holdFirstPut) {
          holdFirstPut = false;
          await gate.promise;
        }
      },
    });

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    await setEditorText("sent.example\n");
    await user.click(screen.getByRole("button", { name: "Replace file" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.method === "PUT")).toBe(true), T);

    // User keeps editing while the recovery PUT is still in flight.
    await setEditorText("later.example\n");
    await act(async () => gate.resolve());

    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    const savedVersion = core.st.version;
    expect(editorView().state.doc.toString()).toBe("later.example\n");
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Discard" })).toBeInTheDocument();

    // Discard reverts to the exact clean baseline submitted by the recovery PUT.
    await user.click(screen.getByRole("button", { name: "Discard" }));
    expect(editorView().state.doc.toString()).toBe("sent.example\n");
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();

    // Typing again and saving sends base_version equal to the first replacement's saved version.
    await setEditorText("later.example\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(mutations(calls).filter((c) => c.method === "PUT")).toHaveLength(2), T);
    const secondPut = mutations(calls).filter((c) => c.method === "PUT")[1]!;
    expect(secondPut.query.get("base_version")).toBe(savedVersion);
    expect(secondPut.body).toBe("later.example\n");
    expect(core.st.content).toBe("later.example\n");
  });

  it("pins fallback /status recovery base across feed_run and lagged events while Import… dialog is open", async () => {
    const user = userEvent.setup();
    const { core, sentVersions } = setupRecoveryMock({ partial: true, withImport: true });
    const v1 = core.st.version;

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    expect(screen.getByTestId("file-recovery-alert")).toHaveTextContent(v1.slice(0, 16));
    const statusReadsAtPin = core.st.statusReads;
    expect(statusReadsAtPin).toBeGreaterThanOrEqual(1);

    // Keep a draft in the recovery editor behind the Import dialog.
    await setEditorText("||typed-draft.example^\n");
    act(() => socket().open());
    await new Promise((r) => setTimeout(r, 100));

    const dialog = await openImportWithFile(user, "||imported-fresh.example^\n", "new.txt");

    // Another writer saves v2 and core broadcasts feed_run + lagged while the Import dialog is open.
    const v2 = core.save("||concurrent-writer.example^\n");
    const run = core.finishRun(v2);
    act(() => socket().emit(feedRunFrame([core.item(run)])));
    act(() => socket().emit({ type: "lagged", data: { missed: 3 } }));
    await new Promise((r) => setTimeout(r, 150));

    // Background invalidations must not refetch fallback /status or drift the pinned recovery base.
    expect(core.st.statusReads).toBe(statusReadsAtPin);

    // Submitting Import must send pinned v1 and get 409 rather than silently overwriting v2.
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    expect(await within(dialog).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
    expect(sentVersions).toEqual([v1]);

    // Cancelling the dialog after 409 leaves the recovery screen behind it pinned at v1 with its draft intact.
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    expect(screen.getByTestId("file-recovery-alert")).toHaveTextContent(v1.slice(0, 16));
    expect(editorView().state.doc.toString()).toBe("||typed-draft.example^\n");

    // Reopening Import still respects pinned v1 until explicit 409 retry inside the dialog.
    const dialog2 = await openImportWithFile(user, "||imported-fresh.example^\n", "new.txt");
    await user.click(within(dialog2).getByRole("button", { name: "Import" }));
    expect(await within(dialog2).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
    expect(sentVersions).toEqual([v1, v1]);

    // Explicit retry after 409 reads current v2 and succeeds cleanly: the recovery editor's live
    // draft is carried into the normal editor with the changed-elsewhere banner, and Reload loads
    // the imported file.
    await user.click(within(dialog2).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    expect(sentVersions).toEqual([v1, v1, v2]);
    expect(editorView().state.doc.toString()).toBe("||typed-draft.example^\n");
    expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Reload the file" }));
    await waitFor(() => expect(editorView().state.doc.toString()).toBe("||imported-fresh.example^\n"), T);
  });

  it("pins fallback /status recovery base for direct PUT across background feed_run, lagged, and tab remounts", async () => {
    const user = userEvent.setup();
    const { core, calls } = setupRecoveryMock({ partial: true, withPut: true });
    const v1 = core.st.version;

    const { queryClient } = renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    expect(screen.getByTestId("file-recovery-alert")).toHaveTextContent(v1.slice(0, 16));
    const readsAfterInitial = core.st.fileReads;
    const statusAfterInitial = core.st.statusReads;

    // Clean tab switch (File -> Overview -> File) while another writer saves v2 and events fire.
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);

    const v2 = core.save("||concurrent.example^\n");
    const run = core.finishRun(v2);
    act(() => socket().open());
    act(() => socket().emit(feedRunFrame([core.item(run)])));
    act(() => socket().emit({ type: "lagged", data: { missed: 1 } }));
    act(() => resync(queryClient, false));
    await new Promise((r) => setTimeout(r, 150));

    // Returning to File tab stays pinned at v1 without refetching /file or fallback /status,
    // even though Overview's live status query already read v2 while we were on Overview.
    const statusBeforeReturn = core.st.statusReads;
    expect(statusBeforeReturn).toBeGreaterThan(statusAfterInitial);
    await user.click(screen.getByRole("tab", { name: "File" }));
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    expect(screen.getByTestId("file-recovery-alert")).toHaveTextContent(v1.slice(0, 16));
    expect(core.st.fileReads).toBe(readsAfterInitial);
    expect(core.st.statusReads).toBe(statusBeforeReturn);

    // Typing a draft, switching tabs while dirty, and receiving more events preserves draft and v1.
    await setEditorText("||my-replacement.example^\n");
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    act(() => socket().emit(feedRunFrame([core.item(run)])));
    act(() => resync(queryClient, false));
    await new Promise((r) => setTimeout(r, 100));
    await user.click(screen.getByRole("tab", { name: /File/ }));
    expect(editorView().state.doc.toString()).toBe("||my-replacement.example^\n");
    expect(screen.getByTestId("file-recovery-alert")).toHaveTextContent(v1.slice(0, 16));

    // Direct PUT sends pinned v1 -> 409; explicit Reload updates to v2 without losing draft -> second PUT succeeds.
    await user.click(screen.getByRole("button", { name: "Replace file" }));
    expect(await screen.findByText("The file changed since you opened it", undefined, T)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Reload the file/ }));
    await waitFor(() => expect(screen.getByTestId("file-recovery-alert")).toHaveTextContent(v2.slice(0, 16)), T);
    expect(editorView().state.doc.toString()).toBe("||my-replacement.example^\n");

    await user.click(screen.getByRole("button", { name: "Replace file" }));
    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    expect(editorView().state.doc.toString()).toBe("||my-replacement.example^\n");
    const puts = mutations(calls).filter((c) => c.method === "PUT" && c.path === FILE_PATH);
    expect(puts.map((c) => c.query.get("base_version"))).toEqual([v1, v2]);
  });

  it("handles genuine instance replacement from recovery mode: clean reload, dirty draft preservation, and still-unreadable update", async () => {
    const user = userEvent.setup();

    // Case 1: Dirty recovery draft + recovered instance has readable file -> draft preserved with changed-elsewhere banner.
    {
      const { core, state, calls } = setupRecoveryMock({ damaged: true, withPut: true });
      const v1 = core.st.version;
      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
      await setEditorText("||unsaved-recovery-draft.example^\n");

      core.replace("||backup-healthy.example^\n", "2026-11-20T08:00:00.000000Z");
      state.damaged = false;
      act(() => resync(queryClient, true));

      expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();
      expect(screen.queryByTestId("file-recovery-alert")).toBeNull();
      expect(editorView().state.doc.toString()).toBe("||unsaved-recovery-draft.example^\n");

      await user.click(screen.getByRole("button", { name: "Save" }));
      expect(await screen.findByText("The file changed since you opened it", undefined, T)).toBeInTheDocument();
      expect(mutations(calls).filter((c) => c.method === "PUT")[0]!.query.get("base_version")).toBe(v1);

      await user.click(screen.getByRole("button", { name: /Reload the file/ }));
      await waitFor(() => expect(editorView().state.doc.toString()).toBe("||backup-healthy.example^\n"), T);
      unmount();
    }

    // Case 2: Clean recovery screen + recovered instance has readable file -> loads recovered file directly.
    {
      const { core, state } = setupRecoveryMock({ damaged: true });
      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();

      core.replace("||clean-backup.example^\n", "2026-11-20T08:00:00.000000Z");
      state.damaged = false;
      act(() => resync(queryClient, true));

      await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
      expect(editorView().state.doc.toString()).toBe("||clean-backup.example^\n");
      expect(screen.getByText("An instance recovery replaced the file: reloaded.")).toBeInTheDocument();
      unmount();
    }

    // Case 3: Dirty recovery draft + recovered instance is still unreadable at a new version -> updates base and keeps draft.
    {
      const { core, calls } = setupRecoveryMock({ damaged: true, withPut: true });
      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
      await setEditorText("||keep-this-draft.example^\n");

      const recoveredVersion = core.replace("||still-corrupt-backup.example^\n", "2026-11-20T08:00:00.000000Z");
      act(() => resync(queryClient, true));

      await waitFor(() => expect(screen.getByTestId("file-recovery-alert")).toHaveTextContent(recoveredVersion.slice(0, 16)), T);
      expect(editorView().state.doc.toString()).toBe("||keep-this-draft.example^\n");

      await user.click(screen.getByRole("button", { name: "Replace file" }));
      await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
      expect(mutations(calls).filter((c) => c.method === "PUT")[0]!.query.get("base_version")).toBe(recoveredVersion);
      expect(editorView().state.doc.toString()).toBe("||keep-this-draft.example^\n");
      unmount();
    }

    // Case 4: Clean recovery screen unmounted on Overview tab + genuine instance replacement -> drops stale pin and loads recovered file on return.
    {
      const { core, state } = setupRecoveryMock({ damaged: true });
      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();

      await user.click(screen.getByRole("tab", { name: "Overview" }));
      await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);

      core.replace("||recovered-while-away.example^\n", "2026-11-20T08:00:00.000000Z");
      state.damaged = false;
      act(() => resync(queryClient, true));
      await new Promise((r) => setTimeout(r, 100));

      await user.click(screen.getByRole("tab", { name: "File" }));
      await screen.findByTestId("code-editor", undefined, T);
      expect(screen.queryByTestId("file-recovery-alert")).toBeNull();
      expect(editorView().state.doc.toString()).toBe("||recovered-while-away.example^\n");
      unmount();
    }
  });

  it.each(["partial", "unavailable"])("binds the first recovery version displayed after choosing a file (%s)", async (response) => {
    const user = userEvent.setup();
    const core = manualCore();
    const original = core.st.version;
    const sent: (string | null)[] = [];
    const statusGate = deferred();
    const { calls } = mockApi([
      {
        method: "GET",
        path: FILE_PATH,
        refuses: true,
        body: () => (response === "partial" ? { version: core.st.version } : reply(500, { error: { code: "internal", message: "file unavailable" } })),
      },
      statusRoute(core, () => statusGate.promise),
      {
        method: "POST",
        path: IMPORT_PATH,
        refuses: true,
        body: (call: Call) => {
          sent.push(call.query.get("base_version"));
          return reply(409, { error: { code: "conflict", message: "file changed" } });
        },
      },
      ...core.routes,
    ]);
    const { queryClient } = renderApp("/feeds/manual-block");
    await waitFor(() => expect(calls.some((c) => c.path === STATUS_PATH)).toBe(true), T);
    const dialog = await openImportWithFile(user, "||example.org^\n", "list.txt");
    await act(async () => statusGate.resolve());
    const recovery = await screen.findByTestId("file-recovery-alert", undefined, T);
    expect(recovery).toHaveTextContent(original);
    const restored = core.replace("||restored.example^\n", "2026-11-20T08:00:00.000000Z");
    act(() => resync(queryClient, true));
    await waitFor(() => expect(screen.getByTestId("file-recovery-alert")).toHaveTextContent(restored), T);
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(sent).toEqual([original]), T);
  });

  it("binds open Import… dialog first submission to the user's displayed version across instance replacement (readable or unreadable backup)", async () => {
    const user = userEvent.setup();

    for (const scenario of [
      { name: "recovery -> readable backup", startDamaged: true, backupDamaged: false },
      { name: "recovery -> unreadable backup", startDamaged: true, backupDamaged: true },
      { name: "healthy editor -> readable backup", startDamaged: false, backupDamaged: false },
    ]) {
      const { core, state, sentVersions } = setupRecoveryMock({ damaged: scenario.startDamaged, withImport: true });
      const v1 = core.st.version;

      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      if (scenario.startDamaged) {
        expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
      } else {
        await screen.findByTestId("code-editor", undefined, T);
      }

      const dialog = await openImportWithFile(user, "||old-selected.example^\n", "old.txt");

      // Instance replacement lands while the Import dialog is open with the old selected file.
      const backupVersion = core.replace(`||backup-${scenario.name}.example^\n`, "2026-11-20T08:00:00.000000Z");
      state.damaged = scenario.backupDamaged;
      act(() => resync(queryClient, true));
      await new Promise((r) => setTimeout(r, 150));

      // First submission must bind to v1 (displayed before replacement) and receive 409.
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      expect(await within(dialog).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
      expect(sentVersions).toEqual([v1]);

      // Explicit retry after 409 refreshes to the backup version and succeeds.
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
      expect(sentVersions).toEqual([v1, backupVersion]);
      expect(editorView().state.doc.toString()).toBe("||old-selected.example^\n");
      unmount();
    }
  });

  it("protects text typed while Retry reading (started empty) awaits a healthy response", async () => {
    const user = userEvent.setup();
    let holdRetry = false;
    const retryGate = deferred();
    const { core, state, calls } = setupRecoveryMock({
      damaged: true,
      beforeFile: async () => {
        if (holdRetry) await retryGate.promise;
      },
    });
    const v1 = core.st.version;

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    expect(editorView().state.doc.toString()).toBe("");

    // Start Retry reading while the recovery editor is empty, then type before the healthy reply lands.
    holdRetry = true;
    state.damaged = false;
    core.save("||healthy-v2.example^\n");
    await user.click(screen.getByRole("button", { name: /Retry reading/ }));
    await waitFor(() => expect(core.st.fileReads).toBe(2), T);

    await setEditorText("||typed-while-awaiting.example^\n");
    holdRetry = false;
    await act(async () => retryGate.resolve());

    // Typed text must stay protected with the changed-elsewhere banner; Save uses stale v1 (409); Reload loads healthy text.
    expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();
    expect(screen.queryByTestId("file-recovery-alert")).toBeNull();
    expect(editorView().state.doc.toString()).toBe("||typed-while-awaiting.example^\n");

    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("The file changed since you opened it", undefined, T)).toBeInTheDocument();
    expect(mutations(calls).filter((c) => c.method === "PUT")[0]!.query.get("base_version")).toBe(v1);

    await user.click(screen.getByRole("button", { name: /Reload the file/ }));
    await waitFor(() => expect(editorView().state.doc.toString()).toBe("||healthy-v2.example^\n"), T);
  });

  it("fetches current fallback /status after full page departure and return while retaining pin across tab switches", async () => {
    const user = userEvent.setup();
    const { core, calls } = setupRecoveryMock({ partial: true, withPut: true });
    const v1 = core.st.version;

    const { router } = renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    expect(screen.getByTestId("file-recovery-alert")).toHaveTextContent(v1.slice(0, 16));

    // Tab switch on the same feed retains the v1 pin even when core advances to v2.
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    core.save("||v2-while-on-overview.example^\n");
    await user.click(screen.getByRole("tab", { name: "File" }));
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    expect(screen.getByTestId("file-recovery-alert")).toHaveTextContent(v1.slice(0, 16));

    // Full page departure to /feeds, concurrent save to v3, and fresh return to /feeds/manual-block
    // must fetch current /file and fallback /status (v3), not reuse stale cached v1.
    await act(async () => {
      await router.navigate({ to: "/feeds" });
    });
    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);

    const v3 = core.save("||v3-while-away.example^\n");
    await act(async () => {
      await router.navigate({ to: "/feeds/$feedId", params: { feedId: "manual-block" } });
    });
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    expect(screen.getByTestId("file-recovery-alert")).toHaveTextContent(v3.slice(0, 16));

    // Direct replacement on the fresh page submits current v3 and succeeds cleanly.
    await setEditorText("||fresh-page-replacement.example^\n");
    await user.click(screen.getByRole("button", { name: "Replace file" }));
    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    const put = mutations(calls).find((c) => c.method === "PUT" && c.path === FILE_PATH)!;
    expect(put.query.get("base_version")).toBe(v3);
    expect(editorView().state.doc.toString()).toBe("||fresh-page-replacement.example^\n");
  });

  it("binds Import… to the dirty editor's displayed stale baseOverride after Retry reading or instance replacement while cache holds readable B", async () => {
    const user = userEvent.setup();

    // Case 1: Retry reading preserves dirty draft displaying base A while cache now holds readable B.
    {
      let holdRetry = false;
      const retryGate = deferred();
      const { core, state, sentVersions } = setupRecoveryMock({
        damaged: true,
        withImport: true,
        beforeFile: async () => {
          if (holdRetry) await retryGate.promise;
        },
      });
      const baseA = core.st.version;

      const { unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();

      holdRetry = true;
      state.damaged = false;
      const versionB = core.save("||readable-b.example^\n");
      await user.click(screen.getByRole("button", { name: /Retry reading/ }));
      await waitFor(() => expect(core.st.fileReads).toBe(2), T);
      await setEditorText("||preserved-draft.example^\n");
      holdRetry = false;
      await act(async () => retryGate.resolve());

      expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();
      expect(editorView().state.doc.toString()).toBe("||preserved-draft.example^\n");

      const dialog = await openImportWithFile(user, "||import-attempt.example^\n", "imp.txt");
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      expect(await within(dialog).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
      expect(sentVersions).toEqual([baseA]);

      await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      await user.click(screen.getByRole("tab", { name: "Overview" }));
      const dialog2 = await openImportWithFile(user, "||import-attempt.example^\n", "imp.txt");
      await user.click(within(dialog2).getByRole("button", { name: "Import" }));
      expect(await within(dialog2).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
      expect(sentVersions).toEqual([baseA, baseA]);

      await user.click(within(dialog2).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      expect(sentVersions).toEqual([baseA, baseA, versionB]);
      unmount();
    }

    // Case 2: Instance replacement preserves dirty recovery draft displaying base A while cache holds readable backup B.
    {
      const { core, state, sentVersions } = setupRecoveryMock({ damaged: true, withImport: true });
      const baseA = core.st.version;

      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
      await setEditorText("||unsaved-recovery-draft.example^\n");

      const backupB = core.replace("||readable-backup-b.example^\n", "2026-11-20T08:00:00.000000Z");
      state.damaged = false;
      act(() => resync(queryClient, true));
      expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();
      expect(editorView().state.doc.toString()).toBe("||unsaved-recovery-draft.example^\n");

      const dialog = await openImportWithFile(user, "||import-after-replace.example^\n", "rep.txt");
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      expect(await within(dialog).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
      expect(sentVersions).toEqual([baseA]);

      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      expect(sentVersions).toEqual([baseA, backupB]);
      unmount();
    }

    // Case 3: Import opened while BOTH healthy GET /file and GET /status are still pending binds
    // via subscribeDisplayedBase to first displayed editor version A across replacement to B.
    for (const dismiss of [true, false]) {
      let holdFirst = true;
      const firstGate = deferred();
      let holdStatus = true;
      const statusGate = deferred();
      const { core, sentVersions } = setupRecoveryMock({
        withImport: true,
        withStatus: true,
        beforeFile: async () => {
          if (holdFirst) {
            holdFirst = false;
            await firstGate.promise;
          }
        },
        beforeStatus: async () => {
          if (holdStatus) await statusGate.promise;
        },
      });
      const versionA = core.st.version;

      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      await waitFor(() => expect(core.st.fileReads).toBe(1), T);
      const dialog = await openImportWithFile(user, "||early-pick.example^\n", "early.txt");

      const statusReads = core.st.statusReads;
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(core.st.statusReads).toBeGreaterThan(statusReads), T);
      if (dismiss) await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
      await act(async () => firstGate.resolve());
      await screen.findByTestId("code-editor", undefined, T);

      const backupB = core.replace("||replaced-healthy-b.example^\n", "2026-11-20T08:00:00.000000Z");
      act(() => resync(queryClient, true));
      holdStatus = false;
      await act(async () => statusGate.resolve());
      if (dismiss) {
        await waitFor(() => expect(queryClient.isMutating()).toBe(0), T);
        expect(sentVersions).toEqual([]);
        expect(core.st.version).toBe(backupB);
        unmount();
        continue;
      }
      await waitFor(() => expect(editorView().state.doc.toString()).toBe("||replaced-healthy-b.example^\n"), T);

      expect(await within(dialog).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
      expect(sentVersions).toEqual([versionA]);

      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      expect(sentVersions).toEqual([versionA, backupB]);
      unmount();
    }

    // Case 4: Dirty healthy editor after feed_run (changed-elsewhere banner) keeps Import… bound
    // to displayed base A until explicitly retried or reloaded.
    {
      const { core, sentVersions } = setupRecoveryMock({ withImport: true });
      const baseA = core.st.version;

      const { unmount } = renderApp("/feeds/manual-block");
      await screen.findByTestId("code-editor", undefined, T);
      await setEditorText("||dirty-healthy-draft.example^\n");

      const versionB = core.append("||elsewhere-b.example^");
      const run = core.finishRun(versionB);
      act(() => socket().emit(feedRunFrame([core.item(run)])));
      expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();

      const dialog = await openImportWithFile(user, "||import-after-run.example^\n", "run.txt");
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      expect(await within(dialog).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
      expect(sentVersions).toEqual([baseA]);

      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      const versionC = core.st.version;
      expect(sentVersions).toEqual([baseA, versionB]);

      await user.click(screen.getByRole("button", { name: /Reload the file/ }));
      await waitFor(() => expect(editorView().state.doc.toString()).toBe("||import-after-run.example^\n"), T);
      const dialog2 = await openImportWithFile(user, "||import-after-reload.example^\n", "rel.txt");
      await user.click(within(dialog2).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      expect(sentVersions).toEqual([baseA, versionB, versionC]);
      unmount();
    }
  });

  it("aborts a pending Import… before POST on route unmount and keeps already-dispatched success bookkeeping on cancel or unmount", async () => {
    const user = userEvent.setup();

    // Case 1: Route unmount while /status is pending aborts before POST and settles cleanly.
    {
      let holdFile = true;
      const fileGate = deferred();
      let holdStatus = true;
      const statusGate = deferred();
      let postCalls = 0;
      const { core } = setupRecoveryMock({
        withImport: true,
        withStatus: true,
        checkImportBase: false,
        beforeFile: async () => {
          if (holdFile) await fileGate.promise;
        },
        beforeStatus: async () => {
          if (holdStatus) await statusGate.promise;
        },
        onPost: () => {
          postCalls++;
        },
      });
      const v1 = core.st.version;

      const { queryClient, router, unmount } = renderApp("/feeds/manual-block");
      await waitFor(() => expect(core.st.fileReads).toBe(1), T);
      const dialog = await openImportWithFile(user, "||unmounted-before-post.example^\n", "u.txt");

      const statusBefore = core.st.statusReads;
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(core.st.statusReads).toBeGreaterThan(statusBefore), T);

      await act(async () => {
        await router.navigate({ to: "/feeds" });
      });
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);

      holdFile = false;
      holdStatus = false;
      await act(async () => {
        fileGate.resolve();
        statusGate.resolve();
      });
      await waitFor(() => expect(queryClient.isMutating()).toBe(0), T);
      expect(postCalls).toBe(0);
      expect(core.st.version).toBe(v1);
      unmount();
    }

    // Case 2: Cancelling after POST is already dispatched still reconciles recovery/editor state and does not close a re-opened dialog.
    {
      let postDispatched = false;
      const postGate = deferred();
      setupRecoveryMock({
        damaged: true,
        withImport: true,
        checkImportBase: false,
        onPost: () => {
          postDispatched = true;
        },
        beforePost: () => postGate.promise,
      });

      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();

      const dialog = await openImportWithFile(user, "||dispatched-before-cancel.example^\n", "c.txt");
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(postDispatched).toBe(true), T);

      await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      await user.click(screen.getByRole("button", { name: /Import…/ }));
      expect(await screen.findByRole("dialog")).toBeInTheDocument();

      await act(async () => postGate.resolve());
      await waitFor(() => expect(queryClient.isMutating()).toBe(0), T);
      await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
      expect(editorView().state.doc.toString()).toBe("||dispatched-before-cancel.example^\n");
      expect(screen.getByRole("dialog")).toBeInTheDocument();
      unmount();
    }

    // Case 3: Route unmount after POST is already dispatched still invalidates caches so returning shows the imported file.
    {
      let postDispatched = false;
      const postGate = deferred();
      setupRecoveryMock({
        withImport: true,
        checkImportBase: false,
        onPost: () => {
          postDispatched = true;
        },
        beforePost: () => postGate.promise,
      });

      const { queryClient, router, unmount } = renderApp("/feeds/manual-block");
      await screen.findByTestId("code-editor", undefined, T);

      const dialog = await openImportWithFile(user, "||dispatched-before-unmount.example^\n", "m.txt");
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(postDispatched).toBe(true), T);

      await act(async () => {
        await router.navigate({ to: "/feeds" });
      });
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);

      await act(async () => postGate.resolve());
      await waitFor(() => expect(queryClient.isMutating()).toBe(0), T);
      await act(async () => {
        await router.navigate({ to: "/feeds/$feedId", params: { feedId: "manual-block" } });
      });
      await screen.findByTestId("code-editor", undefined, T);
      await waitFor(() => expect(editorView().state.doc.toString()).toBe("||dispatched-before-unmount.example^\n"), T);
      unmount();
    }
  });

  it("supports explicit confirmed empty replacement and keeps empty submit disabled by default", async () => {
    const user = userEvent.setup();
    const { core, calls } = setupRecoveryMock({ damaged: true, withPut: true });
    const v1 = core.st.version;
    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();

    const replaceBtn = screen.getByRole("button", { name: /Replace file/ });
    expect(replaceBtn).toBeDisabled();

    // Typing hides the empty-confirm checkbox; clearing leaves Replace disabled until re-confirmed.
    await setEditorText("||temp.example^\n");
    expect(screen.queryByRole("checkbox", { name: /Replace with an empty file/ })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Clear" }));
    expect(replaceBtn).toBeDisabled();

    const emptyBox = screen.getByRole("checkbox", { name: /Replace with an empty file/ });
    await user.click(emptyBox);
    expect(replaceBtn).toBeEnabled();
    await user.click(replaceBtn);

    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    const put = mutations(calls).find((c) => c.method === "PUT" && c.path === FILE_PATH);
    expect(put?.query.get("base_version")).toBe(v1);
    expect(put?.body).toBeUndefined();
    expect(core.st.content).toBe("");
    expect(editorView().state.doc.toString()).toBe("");
  });

  it("opens recovery after cached 404 and keeps current recovery pin when fallback status refetch fails", async () => {
    const user = userEvent.setup();
    // Case A: cached 404 ("No file yet") followed by file_unreadable on version B opens recovery for B.
    {
      const core = manualCore("manual-block");
      let phase: "empty" | "unreadable" = "empty";
      mockApi([
        {
          method: "GET",
          path: FILE_PATH,
          refuses: true,
          body: () =>
            phase === "empty"
              ? reply(404, { error: { code: "not_found", message: "no file yet" } })
              : unreadableReply(core.st.version, core.st.savedAt, core.st.content.length),
        },
        ...core.routes.filter((r) => !(r.method === "GET" && r.path === FILE_PATH)),
      ]);
      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      await screen.findByText(/No file yet/, undefined, T);
      const vB = core.save("||created-elsewhere.example^\n");
      phase = "unreadable";
      await act(async () => {
        await queryClient.invalidateQueries({ queryKey: qk.manualFile("manual-block"), refetchType: "active" });
      });
      const alert = await screen.findByTestId("file-recovery-alert", undefined, T);
      expect(alert).toHaveTextContent(vB);
      unmount();
    }

    // Case B: failed fallback status refetch must not move pin back to stale cached status version.
    {
      const core = manualCore("manual-block");
      const v1 = core.st.version;
      let statusFails = false;
      let fileMode: "partial" | "direct-v2" = "partial";
      mockApi([
        {
          method: "GET",
          path: FILE_PATH,
          refuses: true,
          body: () =>
            fileMode === "partial"
              ? { version: core.st.version, saved_at: core.st.savedAt, size: core.st.content.length }
              : unreadableReply(core.st.version, core.st.savedAt, core.st.content.length),
        },
        {
          method: "GET",
          path: STATUS_PATH,
          refuses: true,
          body: () =>
            statusFails
              ? reply(503, { error: { code: "unavailable", message: "status down" } })
              : { ...captured["/feeds/manual-block/status"], version: core.st.version, saved_at: core.st.savedAt },
        },
        ...core.routes.filter((r) => !(r.method === "GET" && (r.path === FILE_PATH || r.path === STATUS_PATH))),
      ]);
      const { unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toHaveTextContent(v1);

      const v2 = core.save("||v2.example^\n");
      fileMode = "direct-v2";
      await user.click(screen.getByRole("button", { name: /Retry reading/ }));
      await waitFor(() => expect(screen.getByTestId("file-recovery-alert")).toHaveTextContent(v2), T);

      fileMode = "partial";
      statusFails = true;
      await user.click(screen.getByRole("button", { name: /Retry reading/ }));
      expect(await screen.findByText(/The file was not reloaded/, undefined, T)).toBeInTheDocument();
      expect(screen.getByTestId("file-recovery-alert")).toHaveTextContent(v2);
      unmount();
    }
  });

  it("preserves recovery edits typed after cancelled import POST and reconciles across a new page Line", async () => {
    const user = userEvent.setup();
    // Case A: cancel dialog after POST starts, type a recovery draft -> draft survives into normal editor.
    {
      let postDispatched = false;
      const postGate = deferred();
      setupRecoveryMock({
        damaged: true,
        withImport: true,
        checkImportBase: false,
        onPost: () => {
          postDispatched = true;
        },
        beforePost: () => postGate.promise,
      });
      const { unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();

      const dialog = await openImportWithFile(user, "||imported.example^\n", "imp.txt");
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(postDispatched).toBe(true), T);

      await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      await setEditorText("||live-recovery-draft.example^\n");

      await act(async () => postGate.resolve());
      await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
      expect(editorView().state.doc.toString()).toBe("||live-recovery-draft.example^\n");
      expect(screen.getByText("The file changed elsewhere")).toBeInTheDocument();
      unmount();
    }

    // Case B: leave feed page and return (new Line pinning same unreadable version) before POST finishes -> new page reconciles out of recovery.
    {
      let postDispatched = false;
      const postGate = deferred();
      setupRecoveryMock({
        damaged: true,
        withImport: true,
        checkImportBase: false,
        onPost: () => {
          postDispatched = true;
        },
        beforePost: () => postGate.promise,
      });
      const { router, unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();

      const dialog = await openImportWithFile(user, "||imported-reconciled.example^\n", "rec.txt");
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(postDispatched).toBe(true), T);

      await act(async () => {
        await router.navigate({ to: "/feeds" });
      });
      await act(async () => {
        await router.navigate({ to: "/feeds/$feedId", params: { feedId: "manual-block" } });
      });
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();

      await act(async () => postGate.resolve());
      await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
      expect(editorView().state.doc.toString()).toBe("||imported-reconciled.example^\n");
      unmount();
    }
  });

  it("blocks Restore file on metadata-only carry, aborts pending import /status on Cancel, and stops fresh retry after instance replacement", async () => {
    const user = userEvent.setup();
    // Case A: metadata-only baseOverride (different version B read while recovery held draft on A) never offers Restore file after Discard.
    {
      const { core, state } = setupRecoveryMock({ damaged: true, content: "||orig-a.example^\n" });
      const vA = core.st.version;
      const { unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
      await setEditorText("||draft-on-a.example^\n");
      core.save("||other-b.example^\n");
      state.damaged = false;
      await user.click(screen.getByRole("button", { name: /Retry reading/ }));
      expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();

      await user.click(screen.getByRole("button", { name: "Discard" }));
      // Even when a reload reports file_unreadable for A, Restore file must NOT be offered on a
      // metadata-only base (instead recovery opens pinned to unreadable A).
      core.st.version = vA;
      state.damaged = true;
      await user.click(screen.getByRole("button", { name: "Reload the file" }));
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "Restore file" })).toBeNull();
      expect(screen.getByRole("button", { name: "Replace file" })).toBeDisabled();
      unmount();
    }

    // Case B: fresh retry after 409 aborts before POST when instance replacement lands while /status is in flight, and Cancel aborts /status.
    {
      const statusGate = deferred();
      let statusAborted = false;
      let holdStatus = false;
      const core = manualCore("manual-block");
      const sent: (string | null)[] = [];
      let refuseFirst = true;
      mockApi([
        {
          method: "GET",
          path: FILE_PATH,
          refuses: true,
          body: () => unreadableReply(core.st.version, core.st.savedAt, core.st.content.length),
        },
        {
          method: "GET",
          path: STATUS_PATH,
          body: async (c: Call) => {
            if (holdStatus) {
              await new Promise<void>((resolve, reject) => {
                c.signal?.addEventListener("abort", () => {
                  statusAborted = true;
                  reject(new DOMException("Aborted", "AbortError"));
                });
                void statusGate.promise.then(resolve);
              });
            }
            return { ...captured["/feeds/manual-block/status"], version: core.st.version, saved_at: core.st.savedAt };
          },
        },
        {
          method: "POST",
          path: IMPORT_PATH,
          refuses: true,
          body: (c: Call) => {
            sent.push(c.query.get("base_version"));
            if (refuseFirst) {
              refuseFirst = false;
              return reply(409, { error: { code: "conflict", message: "changed" } });
            }
            return { feed: "manual-block", created: false, version: core.st.version, saved_at: core.st.savedAt, changed: true, run_queued: false, entries: null };
          },
        },
        ...core.routes.filter((r) => ![FILE_PATH, STATUS_PATH, IMPORT_PATH].includes(typeof r.path === "string" ? r.path : "")),
      ]);

      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
      const dialog = await openImportWithFile(user, "||fresh-retry.example^\n", "f.txt");
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      expect(await within(dialog).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
      expect(sent).toHaveLength(1);

      // Start fresh retry while /status is held, then trigger instance replacement -> must NOT POST!
      holdStatus = true;
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      core.replace("||restored-after-409.example^\n", "2026-11-20T08:00:00.000000Z");
      act(() => resync(queryClient, true));
      await act(async () => statusGate.resolve());
      expect(await within(dialog).findByText(/An instance recovery replaced the file while preparing/, undefined, T)).toBeInTheDocument();
      expect(sent).toHaveLength(1);
      unmount();

      // Verify Cancel aborts a pending /status GET during importBaseVersion.
      const cancelGate = deferred();
      let statusStarted = false;
      statusAborted = false;
      mockApi([
        {
          method: "GET",
          path: STATUS_PATH,
          body: async (c: Call) => {
            statusStarted = true;
            await new Promise<void>((resolve, reject) => {
              if (c.signal?.aborted) {
                statusAborted = true;
                reject(new DOMException("Aborted", "AbortError"));
                return;
              }
              c.signal?.addEventListener("abort", () => {
                statusAborted = true;
                reject(new DOMException("Aborted", "AbortError"));
              });
              void cancelGate.promise.then(resolve);
            });
            return { ...captured["/feeds/manual-block/status"], version: core.st.version, saved_at: core.st.savedAt };
          },
        },
        ...core.routes.filter((r) => r.path !== STATUS_PATH),
      ]);
      const app2 = renderApp("/feeds/manual-block?tab=settings");
      await screen.findByRole("button", { name: /Import…/ }, T);
      const dialog2 = await openImportWithFile(user, "||cancel-status.example^\n", "s.txt");
      await user.click(within(dialog2).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(statusStarted).toBe(true), T);
      await user.click(within(dialog2).getByRole("button", { name: "Cancel" }));
      await waitFor(() => expect(statusAborted).toBe(true), T);
      await waitFor(() => expect(app2.queryClient.isMutating()).toBe(0), T);
      app2.unmount();
    }

    // Case C: late save reply from an unmounted editor must not overwrite a newly mounted dirty editor's displayed base in Line.
    {
      const putGate = deferred();
      let holdPut = true;
      const { core, sentVersions } = setupRecoveryMock({
        withPut: true,
        withImport: true,
        beforePut: async () => {
          if (holdPut) await putGate.promise;
        },
      });
      const vA = core.st.version;
      const { unmount } = renderApp("/feeds/manual-block");
      await screen.findByTestId("code-editor", undefined, T);

      await setEditorText("||first-save-to-b.example^\n");
      await user.click(screen.getByRole("button", { name: "Save" }));
      // Discard draft, switch tabs (unmounting Editor #1), reopen File (mounting Editor #2 on A), and type a draft on A.
      await user.click(screen.getByRole("button", { name: "Discard" }));
      await user.click(screen.getByRole("tab", { name: "Overview" }));
      await user.click(screen.getByRole("tab", { name: "File" }));
      await screen.findByTestId("code-editor", undefined, T);
      await setEditorText("||second-draft-on-a.example^\n");

      // Editor #1's late save reply (version B) now lands: cache & Line update, but Editor #2 still shows A.
      holdPut = false;
      await act(async () => putGate.resolve());
      expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();

      // Opening Import… must bind to Editor #2's displayed version A (receiving 409), NOT B!
      const dialog3 = await openImportWithFile(user, "||import-against-a.example^\n", "a.txt");
      await user.click(within(dialog3).getByRole("button", { name: "Import" }));
      expect(await within(dialog3).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
      expect(sentVersions).toEqual([vA]);
      unmount();
    }
  });

  it("preserves leading BOM on Restore, handles different unreadable versions (clean & dirty), reconciles reopened recovery PUTs, cancels Retry reads, and guards post-replacement import bases/409s", async () => {
    const user = userEvent.setup();

    // 1. [43] Restoring a verified file beginning with U+FEFF prepends one leading BOM so server
    //    normalization (`body::copy_text` stripping one BOM) preserves the exact stored bytes.
    {
      const storedWithBom = "\uFEFF||bom-kept.example^\r\n||second.example^\r\n";
      const putBodies: string[] = [];
      const { core, state } = setupRecoveryMock({
        content: storedWithBom,
        withPut: true,
        beforePut: (c) => {
          putBodies.push(typeof c.body === "string" ? c.body : "");
        },
      });
      const vA = core.st.version;
      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      await screen.findByTestId("code-editor", undefined, T);
      state.damaged = true;
      await act(async () => {
        await queryClient.refetchQueries({ queryKey: qk.manualFile("manual-block"), exact: true });
      });
      const restoreBtn = await screen.findByRole("button", { name: "Restore file" }, T);
      state.damaged = false;
      await user.click(restoreBtn);
      await waitFor(() => expect(putBodies).toHaveLength(1), T);
      expect(putBodies[0]).toBe(`\uFEFF${storedWithBom}`);
      expect(core.st.version).toBe(vA);
      unmount();
    }

    // 2. [40] Cached verified A followed by file_unreadable for different version B:
    //    clean editor opens recovery pinned to B; dirty editor preserves draft and offers recovery for B.
    {
      const { core, state, calls } = setupRecoveryMock({ content: "||a.example^\n", withPut: true });
      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      await screen.findByTestId("code-editor", undefined, T);
      const vB = core.save("||b-corrupt.example^\n");
      state.damaged = true;
      await act(async () => {
        await queryClient.refetchQueries({ queryKey: qk.manualFile("manual-block"), exact: true });
      });
      const alertEl = await screen.findByTestId("file-recovery-alert", undefined, T);
      expect(within(alertEl).getByText(new RegExp(vB.slice(0, 16)))).toBeInTheDocument();
      await setEditorText("||replaced-b.example^\n");
      state.damaged = false;
      await user.click(screen.getByRole("button", { name: "Replace file" }));
      const puts = () => mutations(calls).filter((c) => c.method === "PUT" && c.path === FILE_PATH);
      await waitFor(() => expect(puts()).toHaveLength(1), T);
      expect(puts()[0]?.query.get("base_version")).toBe(vB);
      unmount();
    }
    {
      const { core, state, calls } = setupRecoveryMock({ content: "||a.example^\n", withPut: true });
      const { unmount } = renderApp("/feeds/manual-block");
      await screen.findByTestId("code-editor", undefined, T);
      await setEditorText("||my-dirty-draft.example^\n");
      const vB = core.save("||b-corrupt.example^\n");
      state.damaged = true;
      await user.click(screen.getByRole("button", { name: "Save" }));
      expect(await screen.findByRole("button", { name: "Reload the file" }, T)).toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: "Reload the file" }));
      expect(await screen.findByTestId("dirty-unreadable-alert", undefined, T)).toBeInTheDocument();
      expect(screen.getByTestId("code-editor").textContent).toContain("my-dirty-draft.example");
      await user.click(screen.getByRole("button", { name: "Replace unreadable file" }));
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
      expect(screen.getByTestId("code-editor").textContent).toContain("my-dirty-draft.example");
      state.damaged = false;
      await user.click(screen.getByRole("button", { name: "Replace file" }));
      const puts = () => mutations(calls).filter((c) => c.method === "PUT" && c.path === FILE_PATH);
      await waitFor(() => expect(puts()).toHaveLength(2), T);
      expect(puts()[1]?.query.get("base_version")).toBe(vB);
      unmount();
    }

    // 3. [42] Recovery PUT cancels an in-flight Retry read (without stale A overwriting replaced B).
    {
      const putGate = deferred();
      const retryGate = deferred();
      let holdPut = true;
      let holdNextGet = false;
      let retryAborted = false;
      const core = manualCore("manual-block");
      let damaged = true;
      const staleSnapshot = { version: core.st.version, saved_at: core.st.savedAt, content: core.st.content };
      mockApi([
        {
          method: "GET",
          path: FILE_PATH,
          refuses: true,
          body: async (c: Call) => {
            if (holdNextGet) {
              holdNextGet = false;
              const capturedA = { ...staleSnapshot };
              await new Promise<void>((resolve, reject) => {
                if (c.signal?.aborted) {
                  retryAborted = true;
                  reject(new DOMException("Aborted", "AbortError"));
                  return;
                }
                c.signal?.addEventListener("abort", () => {
                  retryAborted = true;
                  reject(new DOMException("Aborted", "AbortError"));
                });
                void retryGate.promise.then(resolve);
              });
              return { version: capturedA.version, saved_at: capturedA.saved_at, size: capturedA.content.length, content: capturedA.content };
            }
            if (damaged) {
              return reply(500, {
                error: {
                  code: "file_unreadable",
                  message: "the stored file failed its integrity check; replace it to recover",
                  details: { version: core.st.version, saved_at: core.st.savedAt, size: core.st.content.length },
                },
              });
            }
            return { version: core.st.version, saved_at: core.st.savedAt, size: core.st.content.length, content: core.st.content };
          },
        },
        {
          method: "PUT",
          path: FILE_PATH,
          refuses: true,
          body: async (c: Call) => {
            if (holdPut) await putGate.promise;
            const body = typeof c.body === "string" ? c.body : "";
            const changed = body !== core.st.content;
            if (changed) core.save(body);
            damaged = false;
            return { version: core.st.version, saved_at: core.st.savedAt, changed };
          },
        },
        ...core.routes.filter((r) => r.path !== FILE_PATH),
      ]);
      const { unmount, queryClient } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
      await setEditorText("||new-b.example^\n");
      damaged = false;
      holdNextGet = true;
      await user.click(screen.getByRole("button", { name: /Retry reading/ }));
      await user.click(screen.getByRole("button", { name: "Replace file" }));
      holdPut = false;
      await act(async () => putGate.resolve());
      await waitFor(() => expect(retryAborted).toBe(true), T);
      await act(async () => retryGate.resolve());
      await waitFor(() => expect(queryClient.getQueryData<FeedFile>(qk.manualFile("manual-block"))?.content).toBe("||new-b.example^\n"), T);
      unmount();
    }

    // 4. [41] Recovery PUT started before leaving and reopening the feed reconciles with the new
    //    page's pinned recovery editor while preserving a draft typed on the reopened page.
    {
      const putGate = deferred();
      let holdPut = true;
      setupRecoveryMock({
        damaged: true,
        content: "||old-a.example^\n",
        withPut: true,
        beforePut: async () => {
          if (holdPut) await putGate.promise;
        },
      });
      const { unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
      await setEditorText("||first-page-replace.example^\n");
      await user.click(screen.getByRole("button", { name: "Replace file" }));
      await user.click(screen.getByRole("button", { name: "Clear" }));
      // Leave the feed page and reopen it on a new Line while the PUT is still pending.
      await user.click(screen.getAllByRole("link", { name: /^Feeds$/ })[0]!);
      await screen.findByText("Manual block", undefined, T);
      await user.click(screen.getAllByRole("link", { name: "Manual block" })[0]!);
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
      await setEditorText("||reopened-draft.example^\n");
      holdPut = false;
      await act(async () => putGate.resolve());
      await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
      expect(screen.getByTestId("code-editor").textContent).toContain("reopened-draft.example");
      unmount();
    }

    // 5. [38] & [39] Reject base first bound after instance replacement and do not enable fresh
    //    retry from a delayed pre-replacement 409.
    {
      const fileGate = deferred();
      const statusGate = deferred();
      const postGate = deferred();
      let holdFile = true;
      let holdStatus = true;
      let holdPost = false;
      let statusReads = 0;
      const sent: (string | null)[] = [];
      const core = manualCore("manual-block");
      mockApi([
        {
          method: "GET",
          path: FILE_PATH,
          body: async () => {
            if (holdFile) await fileGate.promise;
            return { version: core.st.version, saved_at: core.st.savedAt, size: core.st.content.length, content: core.st.content };
          },
        },
        {
          method: "GET",
          path: STATUS_PATH,
          body: async () => {
            statusReads++;
            if (holdStatus) {
              holdStatus = false;
              await statusGate.promise;
            }
            return { ...captured["/feeds/manual-block/status"], version: core.st.version, saved_at: core.st.savedAt };
          },
        },
        {
          method: "POST",
          path: IMPORT_PATH,
          refuses: true,
          body: async (c: Call) => {
            sent.push(c.query.get("base_version"));
            if (holdPost) {
              holdPost = false;
              await postGate.promise;
              return reply(409, { error: { code: "conflict", message: "stale" } });
            }
            return { feed: "manual-block", created: false, version: core.st.version, saved_at: core.st.savedAt, changed: true, run_queued: false, entries: 1 };
          },
        },
        ...core.routes.filter((r) => r.path !== FILE_PATH && r.path !== STATUS_PATH && r.path !== IMPORT_PATH),
      ]);

      // [38] Start import on the File tab before GET /file loads (boundBase is still null).
      //      Instance replacement lands while /status is pending, and the File editor then mounts
      //      and publishes replacement base B onto the line before /status resolves -> must reject.
      const app1 = renderApp("/feeds/manual-block");
      await screen.findByRole("button", { name: /Import…/ }, T);
      const dialog1 = await openImportWithFile(user, "||post-replace.example^\n", "r.txt");
      await user.click(within(dialog1).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(statusReads).toBe(1), T);
      core.replace("||backup-b.example^\n", "2026-11-19T08:00:00.000000Z");
      act(() => resync(app1.queryClient, true));
      holdFile = false;
      await act(async () => fileGate.resolve());
      await waitFor(() => expect(screen.getByTestId("code-editor").textContent).toContain("backup-b.example"), T);
      await act(async () => statusGate.resolve());
      expect(await within(dialog1).findByText(/An instance recovery replaced the file while preparing/, undefined, T)).toBeInTheDocument();
      expect(sent).toHaveLength(0);
      app1.unmount();

      // [39] Dialog bound to pinned version A sends POST; instance replacement arrives before the
      //      delayed 409 returns -> next click must stay pinned to A (NOT fresh-read backup C).
      const vPinned = core.st.version;
      const app2 = renderApp("/feeds/manual-block");
      await screen.findByTestId("code-editor", undefined, T);
      const dialog2 = await openImportWithFile(user, "||delayed-409.example^\n", "d.txt");
      holdPost = true;
      await user.click(within(dialog2).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(sent).toHaveLength(1), T);
      expect(sent[0]).toBe(vPinned);
      core.replace("||backup-c.example^\n", "2026-11-18T08:00:00.000000Z");
      act(() => resync(app2.queryClient, true));
      await act(async () => postGate.resolve());
      expect(await within(dialog2).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
      await user.click(within(dialog2).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(sent).toHaveLength(2), T);
      expect(sent[1]).toBe(vPinned);
      app2.unmount();
    }
  });

  it("offers Restore on matching fallback status, ignores stale-dataset Restore/Import replies, and keeps newer saves over delayed recovery PUTs", async () => {
    const user = userEvent.setup();

    // 1. [16] Verified editor A -> Retry gets incomplete /file -> fallback /status returns A ->
    //    Restore file is offered and sends PUT pinned to A.
    {
      let fileMode: "ok" | "partial" = "ok";
      const core = manualCore("manual-block", { content: "||verified-a.example^\n" });
      const vA = core.st.version;
      const putBases: (string | null)[] = [];
      mockApi([
        {
          method: "GET",
          path: FILE_PATH,
          refuses: true,
          body: () =>
            fileMode === "ok"
              ? { version: core.st.version, saved_at: core.st.savedAt, size: core.st.content.length, content: core.st.content }
              : { version: core.st.version, saved_at: core.st.savedAt, size: core.st.content.length },
        },
        {
          method: "GET",
          path: STATUS_PATH,
          body: () => ({ ...captured["/feeds/manual-block/status"], version: core.st.version, saved_at: core.st.savedAt }),
        },
        {
          method: "PUT",
          path: FILE_PATH,
          body: (c: Call) => {
            putBases.push(c.query.get("base_version"));
            return { version: core.st.version, saved_at: core.st.savedAt, changed: false, run_queued: false };
          },
        },
        ...core.routes.filter((r) => !(r.path === FILE_PATH || r.path === STATUS_PATH)),
      ]);
      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      await waitFor(() => expect(editorView().state.doc.toString()).toBe("||verified-a.example^\n"), T);

      fileMode = "partial";
      await act(async () => {
        await queryClient.refetchQueries({ queryKey: qk.manualFile("manual-block"), exact: true });
      });
      // Explicit Retry triggers fallback /status -> returns A matching verified editor base -> Restore offered.
      await user.click(await screen.findByRole("button", { name: "Retry" }, T));
      expect(await screen.findByRole("button", { name: "Restore file" }, T)).toBeEnabled();
      expect(screen.queryByTestId("file-recovery-alert")).toBeNull();
      await user.click(screen.getByRole("button", { name: "Restore file" }));
      await waitFor(() => expect(putBases).toEqual([vA]), T);
      expect(await screen.findByText("Restored the stored file.", undefined, T)).toBeInTheDocument();
      unmount();
    }

    // 2. [19] Delayed Restore reply arriving after user left and instance recovery installed C
    //    must not repopulate the shared File cache with A.
    {
      const putGate = deferred();
      const core = manualCore("manual-block", { content: "||restore-a.example^\n" });
      let damaged = false;
      mockApi([
        {
          method: "GET",
          path: FILE_PATH,
          refuses: true,
          body: () =>
            damaged
              ? unreadableReply(core.st.version, core.st.savedAt, core.st.content.length)
              : { version: core.st.version, saved_at: core.st.savedAt, size: core.st.content.length, content: core.st.content },
        },
        {
          method: "PUT",
          path: FILE_PATH,
          body: async () => {
            const replyBody = { version: core.st.version, saved_at: core.st.savedAt, changed: false, run_queued: false };
            await putGate.promise;
            return replyBody;
          },
        },
        ...core.routes.filter((r) => r.path !== FILE_PATH),
      ]);
      const { router, queryClient, unmount } = renderApp("/feeds/manual-block");
      await waitFor(() => expect(editorView().state.doc.toString()).toBe("||restore-a.example^\n"), T);

      damaged = true;
      await act(async () => {
        await queryClient.refetchQueries({ queryKey: qk.manualFile("manual-block"), exact: true });
      });
      await user.click(await screen.findByRole("button", { name: "Restore file" }, T));

      await act(async () => {
        await router.navigate({ to: "/feeds" });
      });
      core.replace("||recovered-c.example^\n", "2026-11-18T09:00:00.000000Z");
      damaged = false;
      act(() => resync(queryClient, true));
      await act(async () => putGate.resolve());
      // Inactive File query must NOT have been recreated with old A.
      expect(queryClient.getQueryData(qk.manualFile("manual-block"))).toBeUndefined();
      unmount();
    }

    // 3. [17] Delayed recovery PUT reply for B arriving after reopened page already saved newer C
    //    must not overwrite C in the shared File cache.
    {
      const putGate = deferred();
      const core = manualCore("manual-block", { content: "||broken-a.example^\n" });
      let damaged = true;
      let putCount = 0;
      mockApi([
        {
          method: "GET",
          path: FILE_PATH,
          refuses: true,
          body: () =>
            damaged
              ? unreadableReply(core.st.version, core.st.savedAt, core.st.content.length)
              : { version: core.st.version, saved_at: core.st.savedAt, size: core.st.content.length, content: core.st.content },
        },
        {
          method: "PUT",
          path: FILE_PATH,
          body: async (c: Call) => {
            putCount++;
            const v = core.save(typeof c.body === "string" ? c.body : "");
            const savedAt = core.st.savedAt;
            damaged = false;
            if (putCount === 1) {
              await putGate.promise;
            }
            return { version: v, saved_at: savedAt, changed: true, run_queued: true };
          },
        },
        ...core.routes.filter((r) => r.path !== FILE_PATH),
      ]);
      const { router, queryClient, unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
      await setEditorText("||saved-b.example^\n");
      await user.click(screen.getByRole("button", { name: "Replace file" }));
      await waitFor(() => expect(putCount).toBe(1), T);
      // Clear local draft so route navigation is not blocked by useDraft while the PUT is in flight.
      await user.click(screen.getByRole("button", { name: "Clear" }));

      // Leave and reopen the feed; core already committed B, then user saves newer C.
      await act(async () => {
        await router.navigate({ to: "/feeds" });
      });
      await act(async () => {
        await router.navigate({ to: "/feeds/$feedId", params: { feedId: "manual-block" } });
      });
      await waitFor(() => expect(editorView().state.doc.toString()).toBe("||saved-b.example^\n"), T);
      await setEditorText("||newer-c.example^\n");
      await user.click(screen.getByRole("button", { name: "Save" }));
      await waitFor(() => expect(putCount).toBe(2), T);
      const vC = core.st.version;

      // Now let the earlier delayed B reply land -> C must remain in the shared File cache.
      await act(async () => putGate.resolve());
      const cached = queryClient.getQueryData<{ version: string; content: string }>(qk.manualFile("manual-block"));
      expect(cached?.version).toBe(vC);
      expect(cached?.content).toBe("||newer-c.example^\n");
      unmount();
    }

    // 4. [15] Delayed import POST reply (committed BEFORE instance recovery) arriving after
    //    dataset replacement must not overwrite Core or reconcile onto a reopened page.
    {
      const postGate = deferred();
      let postCommitted = false;
      const core = manualCore("manual-block", { content: "||old-dataset.example^\n" });
      mockApi([
        {
          method: "POST",
          path: IMPORT_PATH,
          refuses: true,
          body: async (c: Call) => {
            const base = c.query.get("base_version");
            if (base && base !== core.st.version) {
              return reply(409, { error: { code: "conflict", message: "stale" } });
            }
            const text = typeof c.body === "string" ? c.body : "";
            const v = core.save(text);
            const replyBody = {
              feed: "manual-block",
              created: false,
              version: v,
              saved_at: core.st.savedAt,
              changed: true,
              run_queued: true,
              entries: 1,
            };
            postCommitted = true;
            await postGate.promise;
            return replyBody;
          },
        },
        ...core.routes.filter((r) => r.path !== IMPORT_PATH),
      ]);
      const { router, queryClient, unmount } = renderApp("/feeds/manual-block");
      await waitFor(() => expect(editorView().state.doc.toString()).toBe("||old-dataset.example^\n"), T);

      const dialog = await openImportWithFile(user, "||old-import.example^\n", "old.txt");
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(postCommitted).toBe(true), T);
      expect(core.st.content).toBe("||old-import.example^\n");

      await act(async () => {
        await router.navigate({ to: "/feeds" });
      });
      core.replace("||new-dataset.example^\n", "2026-11-18T10:00:00.000000Z");
      act(() => resync(queryClient, true));
      await act(async () => {
        await router.navigate({ to: "/feeds/$feedId", params: { feedId: "manual-block" } });
      });
      await waitFor(() => expect(editorView().state.doc.toString()).toBe("||new-dataset.example^\n"), T);

      await act(async () => postGate.resolve());
      expect(core.st.content).toBe("||new-dataset.example^\n");
      expect(editorView().state.doc.toString()).toBe("||new-dataset.example^\n");
      unmount();
    }

    // 5. [7] & [8] Newer pinned unreadable version C prevents a delayed older recovery PUT reply B
    //    from caching B, and keeps a live recovery draft intact when overtaken while mounted.
    {
      const putGate = deferred();
      const core = manualCore("manual-block", { content: "||broken-a.example^\n" });
      let putCommitted = false;
      mockApi([
        {
          method: "GET",
          path: FILE_PATH,
          refuses: true,
          body: () => unreadableReply(core.st.version, core.st.savedAt, core.st.content.length),
        },
        {
          method: "PUT",
          path: FILE_PATH,
          body: async (c: Call) => {
            const vB = core.save(typeof c.body === "string" ? c.body : "");
            const replyB = { version: vB, saved_at: core.st.savedAt, changed: true, run_queued: true };
            putCommitted = true;
            await putGate.promise;
            return replyB;
          },
        },
        ...core.routes.filter((r) => r.path !== FILE_PATH),
      ]);
      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
      await setEditorText("||saved-b.example^\n");
      await user.click(screen.getByRole("button", { name: "Replace file" }));
      await waitFor(() => expect(putCommitted).toBe(true), T);

      // While B's reply is held, another writer saves newer unreadable C, user retries and pins C,
      // and types a live recovery draft.
      const vC = core.save("||unreadable-c.example^\n");
      await user.click(screen.getByRole("button", { name: /Retry reading/ }));
      await waitFor(() => expect(screen.getByTestId("file-recovery-alert")).toHaveTextContent(vC), T);
      await setEditorText("||live-draft-overtaken.example^\n");

      await act(async () => putGate.resolve());
      // Must NOT publish older B to the File cache and must preserve both the recovery pin and draft.
      expect(queryClient.getQueryData(qk.manualFile("manual-block"))).toBeUndefined();
      await waitFor(() => expect(screen.getByTestId("file-recovery-alert")).toHaveTextContent(vC), T);
      expect(editorView().state.doc.toString()).toBe("||live-draft-overtaken.example^\n");
      unmount();
    }
  });
});
