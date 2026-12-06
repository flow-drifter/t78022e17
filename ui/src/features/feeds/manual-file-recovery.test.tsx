// Manual file recovery when GET /feeds/{id}/file fails verification or returns incomplete data:
// fresh navigation shows the full-replacement recovery flow, preserves optimistic base_version
// locking (409), keeps partial/unverified content out of the editor, and recovers via PUT or
// Import… -> Replace (for both new content and same-digest repair).
import { describe, expect, it } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { EditorView } from "@codemirror/view";
import { mockApi, mutations, reply, type Call } from "@/test/mock-api";
import { manualCore } from "@/test/manual-core";
import { renderApp } from "@/test/render";
import { feedRunFrame } from "@/test/events";
import { resync } from "@/api/events";
import { qk } from "@/api/queries";
import { socket } from "@/test/sockets";
import captured from "@/test/fixtures/core.json";
import { fetchManualFile } from "./data";

const T = { timeout: 8000 };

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

describe("manual file recovery on GET /file failure", () => {
  it("restores the verified bytes when a clean CRLF document becomes unreadable", async () => {
    const content = "one.example\r\ntwo.example\r\n";
    const core = manualCore("manual-block", { content });
    const path = "/feeds/manual-block/file";
    let damaged = false;
    const { calls } = mockApi([
      {
        method: "GET", path, refuses: true,
        body: () => damaged
          ? unreadableReply(core.st.version, core.st.savedAt, content.length)
          : { version: core.st.version, saved_at: core.st.savedAt, content, size: content.length },
      },
      ...core.routes,
    ]);
    const version = core.st.version;
    const user = userEvent.setup();
    const { queryClient } = renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    damaged = true;
    await act(async () => { await queryClient.refetchQueries({ queryKey: qk.manualFile("manual-block"), exact: true }); });
    await user.click(await screen.findByRole("button", { name: "Restore file" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.method === "PUT")).toBe(true), T);
    const put = mutations(calls).find((c) => c.method === "PUT")!;
    expect(put.query.get("base_version")).toBe(version);
    expect(put.body).toBe(content);
  });

  it("opens fresh navigation in recovery mode without loading corrupt text and replaces with new content", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const v1 = core.st.version;
    let damaged = true;
    const { calls } = mockApi([
      ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file") && !(r.method === "PUT" && r.path === "/feeds/manual-block/file")),
      {
        method: "GET",
        path: "/feeds/manual-block/file",
        refuses: true,
        body: () => {
          core.st.fileReads++;
          if (damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
          return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
        },
      },
      {
        method: "PUT",
        path: "/feeds/manual-block/file",
        body: (c: Call) => {
          if ((c.query.get("base_version") ?? null) !== core.st.version) {
            return reply(409, { error: { code: "conflict", message: `the file changed since it was read (version ${core.st.version})` } });
          }
          damaged = false;
          const text = typeof c.body === "string" ? c.body : "";
          const changed = text !== core.st.content;
          if (changed) core.save(text);
          return { version: core.st.version, saved_at: core.st.savedAt, changed };
        },
      },
    ]);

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

    const put = mutations(calls).find((c) => c.method === "PUT" && c.path === "/feeds/manual-block/file")!;
    expect(put.query.get("base_version")).toBe(v1);
  });

  it("supports same-digest repair (changed: false) from recovery mode", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const original = core.st.content;
    const v1 = core.st.version;
    let damaged = true;
    const { calls } = mockApi([
      ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file") && !(r.method === "PUT" && r.path === "/feeds/manual-block/file")),
      {
        method: "GET",
        path: "/feeds/manual-block/file",
        refuses: true,
        body: () => {
          core.st.fileReads++;
          if (damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
          return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
        },
      },
      {
        method: "PUT",
        path: "/feeds/manual-block/file",
        body: (c: Call) => {
          if ((c.query.get("base_version") ?? null) !== core.st.version) {
            return reply(409, { error: { code: "conflict", message: "conflict" } });
          }
          damaged = false;
          const text = typeof c.body === "string" ? c.body : "";
          return { version: core.st.version, saved_at: core.st.savedAt, changed: text !== core.st.content };
        },
      },
    ]);

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    await setEditorText(original);
    await user.click(screen.getByRole("button", { name: "Replace file" }));

    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    expect(editorView().state.doc.toString()).toBe(original);
    expect(screen.getByText("Restored the stored file.")).toBeInTheDocument();
    const put = mutations(calls).find((c) => c.method === "PUT" && c.path === "/feeds/manual-block/file")!;
    expect(put.query.get("base_version")).toBe(v1);
  });

  it("preserves optimistic 409 conflict handling in recovery mode and reloads to the newer version", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const v1 = core.st.version;
    let damaged = true;
    const { calls } = mockApi([
      ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file") && !(r.method === "PUT" && r.path === "/feeds/manual-block/file")),
      {
        method: "GET",
        path: "/feeds/manual-block/file",
        refuses: true,
        body: () => {
          core.st.fileReads++;
          if (damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
          return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
        },
      },
      {
        method: "PUT",
        path: "/feeds/manual-block/file",
        body: (c: Call) => {
          if ((c.query.get("base_version") ?? null) !== core.st.version) {
            return reply(409, { error: { code: "conflict", message: `the file changed since it was read (version ${core.st.version})` } });
          }
          damaged = false;
          const text = typeof c.body === "string" ? c.body : "";
          core.save(text);
          return { version: core.st.version, saved_at: core.st.savedAt, changed: true };
        },
      },
    ]);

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

    const puts = mutations(calls).filter((c) => c.method === "PUT" && c.path === "/feeds/manual-block/file");
    expect(puts.map((c) => c.query.get("base_version"))).toEqual([v1, v2]);
  });

  it("rejects partial 200 GET /file payloads and falls back to /status for authoritative base_version", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const v1 = core.st.version;
    let partial = true;
    const { calls } = mockApi([
      ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file") && !(r.method === "PUT" && r.path === "/feeds/manual-block/file")),
      {
        method: "GET",
        path: "/feeds/manual-block/file",
        refuses: true,
        body: () => {
          core.st.fileReads++;
          // Malformed/partial 200 payload missing `content` must never be accepted as editable text.
          if (partial) return { version: core.st.version, saved_at: core.st.savedAt, size: core.st.content.length };
          return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
        },
      },
      {
        method: "PUT",
        path: "/feeds/manual-block/file",
        body: (c: Call) => {
          if ((c.query.get("base_version") ?? null) !== core.st.version) {
            return reply(409, { error: { code: "conflict", message: "conflict" } });
          }
          partial = false;
          const text = typeof c.body === "string" ? c.body : "";
          core.save(text);
          return { version: core.st.version, saved_at: core.st.savedAt, changed: true };
        },
      },
    ]);

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    expect(core.st.statusReads).toBeGreaterThanOrEqual(1);
    expect(editorView().state.doc.toString()).toBe("");

    await setEditorText("||full-replacement.example^\n");
    await user.click(screen.getByRole("button", { name: "Replace file" }));
    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    expect(editorView().state.doc.toString()).toBe("||full-replacement.example^\n");

    const put = mutations(calls).find((c) => c.method === "PUT" && c.path === "/feeds/manual-block/file")!;
    expect(put.query.get("base_version")).toBe(v1);
  });

  it("refetches the File tab after Import… -> Replace repairs an unreadable file (same-digest)", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const original = core.st.content;
    const v1 = core.st.version;
    let damaged = true;
    const { calls } = mockApi([
      ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file")),
      {
        method: "GET",
        path: "/feeds/manual-block/file",
        refuses: true,
        body: () => {
          core.st.fileReads++;
          if (damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
          return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
        },
      },
      {
        method: "POST",
        path: "/feeds/manual-block/import",
        body: (c: Call) => {
          if ((c.query.get("base_version") ?? null) !== core.st.version) {
            return reply(409, { error: { code: "conflict", message: "conflict" } });
          }
          damaged = false;
          const text = typeof c.body === "string" ? c.body : "";
          const changed = text !== core.st.content;
          if (changed) core.save(text);
          return { feed: "manual-block", created: false, version: core.st.version, saved_at: core.st.savedAt, changed, run_queued: false, entries: null };
        },
      },
    ]);

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Import…/ }));
    const dialog = await screen.findByRole("dialog");
    await user.upload(within(dialog).getByLabelText("File"), new File([original], "repair.txt"));
    await within(dialog).findByText(/a plain list file/, undefined, T);
    await user.click(within(dialog).getByRole("button", { name: "Import" }));

    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    expect(editorView().state.doc.toString()).toBe(original);
    expect(screen.getByText("Restored the stored file.")).toBeInTheDocument();

    const post = mutations(calls).find((c) => c.method === "POST" && c.path === "/feeds/manual-block/import")!;
    expect(post.query.get("mode")).toBe("replace");
    expect(post.query.get("base_version")).toBe(v1);
  });

  it("loads the current file into the editor when Reload after a 409 finds a readable version", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    let damaged = true;
    mockApi([
      ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file")),
      {
        method: "GET",
        path: "/feeds/manual-block/file",
        refuses: true,
        body: () => {
          core.st.fileReads++;
          if (damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
          return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
        },
      },
    ]);

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    await setEditorText("||stale-attempt.example^\n");

    // Another writer replaces and repairs the file on core before we submit.
    core.save("||healthy-elsewhere.example^\n");
    damaged = false;

    await user.click(screen.getByRole("button", { name: "Replace file" }));
    expect(await screen.findByText("The file changed since you opened it", undefined, T)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Reload the file/ }));
    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    expect(editorView().state.doc.toString()).toBe("||healthy-elsewhere.example^\n");
  });

  it("accepts the captured healthy payload and an empty saved file", async () => {
    const file = captured["/feeds/manual-block/file"];
    let empty = false;
    mockApi([{ method: "GET", path: "/feeds/manual-block/file", body: () => (empty ? { ...file, content: "", size: 0 } : file) }]);
    expect(await fetchManualFile("manual-block")).toEqual(file);
    empty = true;
    expect((await fetchManualFile("manual-block"))?.content).toBe("");
  });

  it("retains the recovery page version for Import… -> Replace through a concurrent save until explicit conflict retry", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const opened = core.st.version;
    let damaged = true;
    const sentVersions: (string | null)[] = [];
    mockApi([
      ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file")),
      {
        method: "GET",
        path: "/feeds/manual-block/file",
        refuses: true,
        body: () => {
          core.st.fileReads++;
          if (damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
          return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
        },
      },
      {
        method: "POST",
        path: "/feeds/manual-block/import",
        refuses: true,
        body: (c: Call) => {
          const base = c.query.get("base_version");
          sentVersions.push(base);
          if (base !== core.st.version) {
            return reply(409, { error: { code: "conflict", message: `the file changed (version ${core.st.version})` } });
          }
          damaged = false;
          const text = typeof c.body === "string" ? c.body : "";
          core.save(text);
          return { feed: "manual-block", created: false, version: core.st.version, saved_at: core.st.savedAt, changed: true, run_queued: false, entries: null };
        },
      },
    ]);

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Import…/ }));
    const dialog = await screen.findByRole("dialog");
    await user.upload(within(dialog).getByLabelText("File"), new File(["||imported.example^\n"], "new.txt"));
    await within(dialog).findByText(/a plain list file/, undefined, T);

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
    const core = manualCore();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let damaged = true;
    const { calls } = mockApi([
      ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file") && !(r.method === "PUT" && r.path === "/feeds/manual-block/file")),
      {
        method: "GET",
        path: "/feeds/manual-block/file",
        refuses: true,
        body: () => {
          core.st.fileReads++;
          if (damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
          return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
        },
      },
      {
        method: "PUT",
        path: "/feeds/manual-block/file",
        refuses: true,
        body: async (c: Call) => {
          if (damaged) {
            await gate;
          }
          if ((c.query.get("base_version") ?? null) !== core.st.version) {
            return reply(409, { error: { code: "conflict", message: "conflict" } });
          }
          damaged = false;
          const text = typeof c.body === "string" ? c.body : "";
          core.save(text);
          return { version: core.st.version, saved_at: core.st.savedAt, changed: true };
        },
      },
    ]);

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    await setEditorText("sent.example\n");
    await user.click(screen.getByRole("button", { name: "Replace file" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.method === "PUT")).toBe(true), T);

    // User keeps editing while the recovery PUT is still in flight.
    await setEditorText("later.example\n");
    await act(async () => {
      release();
    });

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
    const core = manualCore();
    const v1 = core.st.version;
    let partial = true;
    const sentVersions: (string | null)[] = [];
    mockApi([
      ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file")),
      {
        method: "GET",
        path: "/feeds/manual-block/file",
        refuses: true,
        body: () => {
          core.st.fileReads++;
          if (partial) return { version: core.st.version, saved_at: core.st.savedAt, size: core.st.content.length };
          return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
        },
      },
      {
        method: "POST",
        path: "/feeds/manual-block/import",
        refuses: true,
        body: (c: Call) => {
          const base = c.query.get("base_version");
          sentVersions.push(base);
          if (base !== core.st.version) {
            return reply(409, { error: { code: "conflict", message: `the file changed (version ${core.st.version})` } });
          }
          partial = false;
          const text = typeof c.body === "string" ? c.body : "";
          core.save(text);
          return { feed: "manual-block", created: false, version: core.st.version, saved_at: core.st.savedAt, changed: true, run_queued: false, entries: null };
        },
      },
    ]);

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    expect(screen.getByTestId("file-recovery-alert")).toHaveTextContent(v1.slice(0, 16));
    const statusReadsAtPin = core.st.statusReads;
    expect(statusReadsAtPin).toBeGreaterThanOrEqual(1);

    // Keep a draft in the recovery editor behind the Import dialog.
    await setEditorText("||typed-draft.example^\n");
    act(() => socket().open());
    await new Promise((r) => setTimeout(r, 100));

    await user.click(screen.getByRole("button", { name: /Import…/ }));
    const dialog = await screen.findByRole("dialog");
    await user.upload(within(dialog).getByLabelText("File"), new File(["||imported-fresh.example^\n"], "new.txt"));
    await within(dialog).findByText(/a plain list file/, undefined, T);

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
    await user.click(screen.getByRole("button", { name: /Import…/ }));
    const dialog2 = await screen.findByRole("dialog");
    await user.upload(within(dialog2).getByLabelText("File"), new File(["||imported-fresh.example^\n"], "new.txt"));
    await within(dialog2).findByText(/a plain list file/, undefined, T);
    await user.click(within(dialog2).getByRole("button", { name: "Import" }));
    expect(await within(dialog2).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
    expect(sentVersions).toEqual([v1, v1]);

    // Explicit retry after 409 reads current v2 and succeeds cleanly.
    await user.click(within(dialog2).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
    expect(sentVersions).toEqual([v1, v1, v2]);
    expect(editorView().state.doc.toString()).toBe("||imported-fresh.example^\n");
  });

  it("pins fallback /status recovery base for direct PUT across background feed_run, lagged, and tab remounts", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const v1 = core.st.version;
    let partial = true;
    const { calls } = mockApi([
      ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file") && !(r.method === "PUT" && r.path === "/feeds/manual-block/file")),
      {
        method: "GET",
        path: "/feeds/manual-block/file",
        refuses: true,
        body: () => {
          core.st.fileReads++;
          if (partial) return { version: core.st.version, saved_at: core.st.savedAt, size: core.st.content.length };
          return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
        },
      },
      {
        method: "PUT",
        path: "/feeds/manual-block/file",
        refuses: true,
        body: (c: Call) => {
          if ((c.query.get("base_version") ?? null) !== core.st.version) {
            return reply(409, { error: { code: "conflict", message: `the file changed (version ${core.st.version})` } });
          }
          partial = false;
          const text = typeof c.body === "string" ? c.body : "";
          core.save(text);
          return { version: core.st.version, saved_at: core.st.savedAt, changed: true };
        },
      },
    ]);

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
    const puts = mutations(calls).filter((c) => c.method === "PUT" && c.path === "/feeds/manual-block/file");
    expect(puts.map((c) => c.query.get("base_version"))).toEqual([v1, v2]);
  });

  it("handles genuine instance replacement from recovery mode: clean reload, dirty draft preservation, and still-unreadable update", async () => {
    const user = userEvent.setup();

    // Case 1: Dirty recovery draft + recovered instance has readable file -> draft preserved with changed-elsewhere banner.
    {
      const core = manualCore();
      const v1 = core.st.version;
      let damaged = true;
      const { calls } = mockApi([
        ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file") && !(r.method === "PUT" && r.path === "/feeds/manual-block/file")),
        {
          method: "GET",
          path: "/feeds/manual-block/file",
          refuses: true,
          body: () => {
            core.st.fileReads++;
            if (damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
            return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
          },
        },
        {
          method: "PUT",
          path: "/feeds/manual-block/file",
          refuses: true,
          body: (c: Call) => {
            if ((c.query.get("base_version") ?? null) !== core.st.version) {
              return reply(409, { error: { code: "conflict", message: `the file changed (version ${core.st.version})` } });
            }
            const text = typeof c.body === "string" ? c.body : "";
            core.save(text);
            return { version: core.st.version, saved_at: core.st.savedAt, changed: true };
          },
        },
      ]);
      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
      await setEditorText("||unsaved-recovery-draft.example^\n");

      // Instance recovery replaces core with a healthy backup.
      core.replace("||backup-healthy.example^\n", "2026-11-20T08:00:00.000000Z");
      damaged = false;
      act(() => resync(queryClient, true));

      expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();
      expect(screen.queryByTestId("file-recovery-alert")).toBeNull();
      expect(editorView().state.doc.toString()).toBe("||unsaved-recovery-draft.example^\n");

      // Accidental Save without reloading sends stale pre-recovery v1 -> 409 rather than overwriting backup.
      await user.click(screen.getByRole("button", { name: "Save" }));
      expect(await screen.findByText("The file changed since you opened it", undefined, T)).toBeInTheDocument();
      expect(mutations(calls).filter((c) => c.method === "PUT")[0]!.query.get("base_version")).toBe(v1);

      // Explicit Reload adopts the recovered backup file.
      await user.click(screen.getByRole("button", { name: /Reload the file/ }));
      await waitFor(() => expect(editorView().state.doc.toString()).toBe("||backup-healthy.example^\n"), T);
      unmount();
    }

    // Case 2: Clean recovery screen + recovered instance has readable file -> loads recovered file directly.
    {
      const core = manualCore();
      let damaged = true;
      mockApi([
        ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file")),
        {
          method: "GET",
          path: "/feeds/manual-block/file",
          refuses: true,
          body: () => {
            core.st.fileReads++;
            if (damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
            return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
          },
        },
      ]);
      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();

      core.replace("||clean-backup.example^\n", "2026-11-20T08:00:00.000000Z");
      damaged = false;
      act(() => resync(queryClient, true));

      await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
      expect(editorView().state.doc.toString()).toBe("||clean-backup.example^\n");
      expect(screen.getByText("An instance recovery replaced the file: reloaded.")).toBeInTheDocument();
      unmount();
    }

    // Case 3: Dirty recovery draft + recovered instance is still unreadable at a new version -> updates base and keeps draft.
    {
      const core = manualCore();
      let damaged = true;
      const { calls } = mockApi([
        ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file") && !(r.method === "PUT" && r.path === "/feeds/manual-block/file")),
        {
          method: "GET",
          path: "/feeds/manual-block/file",
          refuses: true,
          body: () => {
            core.st.fileReads++;
            if (damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
            return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
          },
        },
        {
          method: "PUT",
          path: "/feeds/manual-block/file",
          refuses: true,
          body: (c: Call) => {
            if ((c.query.get("base_version") ?? null) !== core.st.version) {
              return reply(409, { error: { code: "conflict", message: "conflict" } });
            }
            damaged = false;
            const text = typeof c.body === "string" ? c.body : "";
            core.save(text);
            return { version: core.st.version, saved_at: core.st.savedAt, changed: true };
          },
        },
      ]);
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
      const core = manualCore();
      let damaged = true;
      mockApi([
        ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file")),
        {
          method: "GET",
          path: "/feeds/manual-block/file",
          refuses: true,
          body: () => {
            core.st.fileReads++;
            if (damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
            return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
          },
        },
      ]);
      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();

      await user.click(screen.getByRole("tab", { name: "Overview" }));
      await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);

      core.replace("||recovered-while-away.example^\n", "2026-11-20T08:00:00.000000Z");
      damaged = false;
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
    let release!: () => void;
    const statusGate = new Promise<void>((resolve) => { release = resolve; });
    const { calls } = mockApi([
      { method: "GET", path: "/feeds/manual-block/file", refuses: true, body: () =>
        response === "partial" ? { version: core.st.version } : reply(500, { error: { code: "internal", message: "file unavailable" } }) },
      { method: "GET", path: "/feeds/manual-block/status", body: async () => {
        await statusGate;
        return { ...captured["/feeds/manual-block/status"], version: core.st.version, saved_at: core.st.savedAt };
      } },
      { method: "POST", path: "/feeds/manual-block/import", refuses: true, body: (call: Call) => {
        sent.push(call.query.get("base_version"));
        return reply(409, { error: { code: "conflict", message: "file changed" } });
      } },
      ...core.routes,
    ]);
    const { queryClient } = renderApp("/feeds/manual-block");
    await waitFor(() => expect(calls.some((c) => c.path === "/feeds/manual-block/status")).toBe(true), T);
    await user.click(screen.getByRole("button", { name: /Import…/ }));
    const dialog = await screen.findByRole("dialog");
    await user.upload(within(dialog).getByLabelText("File"), new File(["||example.org^\n"], "list.txt"));
    await within(dialog).findByText(/a plain list file/, undefined, T);
    await act(async () => release());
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
      const core = manualCore();
      const v1 = core.st.version;
      let damaged = scenario.startDamaged;
      const sentVersions: (string | null)[] = [];
      mockApi([
        ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file")),
        {
          method: "GET",
          path: "/feeds/manual-block/file",
          refuses: true,
          body: () => {
            core.st.fileReads++;
            if (damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
            return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
          },
        },
        {
          method: "POST",
          path: "/feeds/manual-block/import",
          refuses: true,
          body: (c: Call) => {
            const base = c.query.get("base_version");
            sentVersions.push(base);
            if (base !== core.st.version) {
              return reply(409, { error: { code: "conflict", message: `the file changed (version ${core.st.version})` } });
            }
            damaged = false;
            const text = typeof c.body === "string" ? c.body : "";
            core.save(text);
            return { feed: "manual-block", created: false, version: core.st.version, saved_at: core.st.savedAt, changed: true, run_queued: false, entries: null };
          },
        },
      ]);

      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      if (scenario.startDamaged) {
        expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
      } else {
        await screen.findByTestId("code-editor", undefined, T);
      }

      // Open Import… and select a file while the page shows v1.
      await user.click(screen.getByRole("button", { name: /Import…/ }));
      const dialog = await screen.findByRole("dialog");
      await user.upload(within(dialog).getByLabelText("File"), new File(["||old-selected.example^\n"], "old.txt"));
      await within(dialog).findByText(/a plain list file/, undefined, T);

      // Instance replacement lands while the Import dialog is open with the old selected file.
      const backupVersion = core.replace(`||backup-${scenario.name}.example^\n`, "2026-11-20T08:00:00.000000Z");
      damaged = scenario.backupDamaged;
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
    const core = manualCore();
    const v1 = core.st.version;
    let damaged = true;
    let holdRetry = false;
    let releaseRetry!: () => void;
    const retryGate = new Promise<void>((resolve) => {
      releaseRetry = resolve;
    });
    const { calls } = mockApi([
      ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file")),
      {
        method: "GET",
        path: "/feeds/manual-block/file",
        refuses: true,
        body: async () => {
          core.st.fileReads++;
          if (holdRetry) await retryGate;
          if (damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
          return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
        },
      },
    ]);

    renderApp("/feeds/manual-block");
    expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
    expect(editorView().state.doc.toString()).toBe("");

    // Start Retry reading while the recovery editor is empty, then type before the healthy reply lands.
    holdRetry = true;
    damaged = false;
    core.save("||healthy-v2.example^\n");
    await user.click(screen.getByRole("button", { name: /Retry reading/ }));
    await waitFor(() => expect(core.st.fileReads).toBe(2), T);

    await setEditorText("||typed-while-awaiting.example^\n");
    holdRetry = false;
    await act(async () => {
      releaseRetry();
    });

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
    const core = manualCore();
    const v1 = core.st.version;
    let partial = true;
    const { calls } = mockApi([
      ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file") && !(r.method === "PUT" && r.path === "/feeds/manual-block/file")),
      {
        method: "GET",
        path: "/feeds/manual-block/file",
        refuses: true,
        body: () => {
          core.st.fileReads++;
          if (partial) return { version: core.st.version, saved_at: core.st.savedAt, size: core.st.content.length };
          return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
        },
      },
      {
        method: "PUT",
        path: "/feeds/manual-block/file",
        refuses: true,
        body: (c: Call) => {
          if ((c.query.get("base_version") ?? null) !== core.st.version) {
            return reply(409, { error: { code: "conflict", message: `the file changed (version ${core.st.version})` } });
          }
          partial = false;
          const text = typeof c.body === "string" ? c.body : "";
          core.save(text);
          return { version: core.st.version, saved_at: core.st.savedAt, changed: true };
        },
      },
    ]);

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
    const put = mutations(calls).find((c) => c.method === "PUT" && c.path === "/feeds/manual-block/file")!;
    expect(put.query.get("base_version")).toBe(v3);
    expect(editorView().state.doc.toString()).toBe("||fresh-page-replacement.example^\n");
  });

  it("binds Import… to the dirty editor's displayed stale baseOverride after Retry reading or instance replacement while cache holds readable B", async () => {
    const user = userEvent.setup();

    // Case 1: Retry reading preserves dirty draft displaying base A while cache now holds readable B.
    {
      const core = manualCore();
      const baseA = core.st.version;
      let damaged = true;
      let holdRetry = false;
      let releaseRetry!: () => void;
      const retryGate = new Promise<void>((resolve) => {
        releaseRetry = resolve;
      });
      const sentVersions: (string | null)[] = [];
      mockApi([
        ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file")),
        {
          method: "GET",
          path: "/feeds/manual-block/file",
          refuses: true,
          body: async () => {
            core.st.fileReads++;
            if (holdRetry) await retryGate;
            if (damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
            return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
          },
        },
        {
          method: "POST",
          path: "/feeds/manual-block/import",
          refuses: true,
          body: (c: Call) => {
            const base = c.query.get("base_version");
            sentVersions.push(base);
            if (base !== core.st.version) {
              return reply(409, { error: { code: "conflict", message: `the file changed (version ${core.st.version})` } });
            }
            const text = typeof c.body === "string" ? c.body : "";
            core.save(text);
            return { feed: "manual-block", created: false, version: core.st.version, saved_at: core.st.savedAt, changed: true, run_queued: false, entries: null };
          },
        },
      ]);

      const { unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();

      holdRetry = true;
      damaged = false;
      const versionB = core.save("||readable-b.example^\n");
      await user.click(screen.getByRole("button", { name: /Retry reading/ }));
      await waitFor(() => expect(core.st.fileReads).toBe(2), T);
      await setEditorText("||preserved-draft.example^\n");
      holdRetry = false;
      await act(async () => releaseRetry());

      expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();
      expect(editorView().state.doc.toString()).toBe("||preserved-draft.example^\n");

      // Opening Import… must bind to displayed base A (not cached readable B) and get 409.
      await user.click(screen.getByRole("button", { name: /Import…/ }));
      const dialog = await screen.findByRole("dialog");
      await user.upload(within(dialog).getByLabelText("File"), new File(["||import-attempt.example^\n"], "imp.txt"));
      await within(dialog).findByText(/a plain list file/, undefined, T);
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      expect(await within(dialog).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
      expect(sentVersions).toEqual([baseA]);

      // Cancelling preserves the dirty editor and its stale displayed base A across tab switch to Overview.
      await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      await user.click(screen.getByRole("tab", { name: "Overview" }));
      await user.click(screen.getByRole("button", { name: /Import…/ }));
      const dialog2 = await screen.findByRole("dialog");
      await user.upload(within(dialog2).getByLabelText("File"), new File(["||import-attempt.example^\n"], "imp.txt"));
      await within(dialog2).findByText(/a plain list file/, undefined, T);
      await user.click(within(dialog2).getByRole("button", { name: "Import" }));
      expect(await within(dialog2).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
      expect(sentVersions).toEqual([baseA, baseA]);

      // Explicit retry after 409 refreshes to B and succeeds.
      await user.click(within(dialog2).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      expect(sentVersions).toEqual([baseA, baseA, versionB]);
      unmount();
    }

    // Case 2: Instance replacement preserves dirty recovery draft displaying base A while cache holds readable backup B.
    {
      const core = manualCore();
      const baseA = core.st.version;
      let damaged = true;
      const sentVersions: (string | null)[] = [];
      mockApi([
        ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file")),
        {
          method: "GET",
          path: "/feeds/manual-block/file",
          refuses: true,
          body: () => {
            core.st.fileReads++;
            if (damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
            return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
          },
        },
        {
          method: "POST",
          path: "/feeds/manual-block/import",
          refuses: true,
          body: (c: Call) => {
            const base = c.query.get("base_version");
            sentVersions.push(base);
            if (base !== core.st.version) {
              return reply(409, { error: { code: "conflict", message: `the file changed (version ${core.st.version})` } });
            }
            const text = typeof c.body === "string" ? c.body : "";
            core.save(text);
            return { feed: "manual-block", created: false, version: core.st.version, saved_at: core.st.savedAt, changed: true, run_queued: false, entries: null };
          },
        },
      ]);

      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();
      await setEditorText("||unsaved-recovery-draft.example^\n");

      const backupB = core.replace("||readable-backup-b.example^\n", "2026-11-20T08:00:00.000000Z");
      damaged = false;
      act(() => resync(queryClient, true));
      expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();
      expect(editorView().state.doc.toString()).toBe("||unsaved-recovery-draft.example^\n");

      // Opening Import… must bind to stale displayed base A (not cached backup B).
      await user.click(screen.getByRole("button", { name: /Import…/ }));
      const dialog = await screen.findByRole("dialog");
      await user.upload(within(dialog).getByLabelText("File"), new File(["||import-after-replace.example^\n"], "rep.txt"));
      await within(dialog).findByText(/a plain list file/, undefined, T);
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      expect(await within(dialog).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
      expect(sentVersions).toEqual([baseA]);

      // Explicit retry sends backup B and succeeds.
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      expect(sentVersions).toEqual([baseA, backupB]);
      unmount();
    }

    // Case 3: Import opened while BOTH healthy GET /file and GET /status are still pending binds
    // via subscribeDisplayedBase to first displayed editor version A across replacement to B.
    for (const dismiss of [true, false]) {
      const core = manualCore();
      const versionA = core.st.version;
      let holdFirst = true;
      let releaseFirst!: () => void;
      const firstGate = new Promise<void>((resolve) => {
        releaseFirst = resolve;
      });
      let holdStatus = true;
      let releaseStatus!: () => void;
      const statusGate = new Promise<void>((resolve) => {
        releaseStatus = resolve;
      });
      const sentVersions: (string | null)[] = [];
      mockApi([
        ...core.routes.filter(
          (r) =>
            !(r.method === "GET" && r.path === "/feeds/manual-block/file") &&
            !(r.method === "GET" && r.path === "/feeds/manual-block/status"),
        ),
        {
          method: "GET",
          path: "/feeds/manual-block/status",
          body: async () => {
            core.st.statusReads++;
            if (holdStatus) await statusGate;
            return { ...captured["/feeds/manual-block/status"], version: core.st.version, saved_at: core.st.savedAt };
          },
        },
        {
          method: "GET",
          path: "/feeds/manual-block/file",
          body: async () => {
            core.st.fileReads++;
            if (holdFirst) {
              holdFirst = false;
              await firstGate;
            }
            return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
          },
        },
        {
          method: "POST",
          path: "/feeds/manual-block/import",
          refuses: true,
          body: (c: Call) => {
            const base = c.query.get("base_version");
            sentVersions.push(base);
            if (base !== core.st.version) {
              return reply(409, { error: { code: "conflict", message: `the file changed (version ${core.st.version})` } });
            }
            const text = typeof c.body === "string" ? c.body : "";
            core.save(text);
            return { feed: "manual-block", created: false, version: core.st.version, saved_at: core.st.savedAt, changed: true, run_queued: false, entries: null };
          },
        },
      ]);

      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      await waitFor(() => expect(core.st.fileReads).toBe(1), T);
      await user.click(screen.getByRole("button", { name: /Import…/ }));
      const dialog = await screen.findByRole("dialog");
      await user.upload(within(dialog).getByLabelText("File"), new File(["||early-pick.example^\n"], "early.txt"));
      await within(dialog).findByText(/a plain list file/, undefined, T);

      // Submit before either read has supplied the dialog's base.
      const statusReads = core.st.statusReads;
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(core.st.statusReads).toBeGreaterThan(statusReads), T);
      if (dismiss) await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
      await act(async () => releaseFirst());
      await screen.findByTestId("code-editor", undefined, T);

      const backupB = core.replace("||replaced-healthy-b.example^\n", "2026-11-20T08:00:00.000000Z");
      act(() => resync(queryClient, true));
      holdStatus = false;
      await act(async () => releaseStatus());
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
      const core = manualCore();
      const baseA = core.st.version;
      const sentVersions: (string | null)[] = [];
      mockApi([
        ...core.routes,
        {
          method: "POST",
          path: "/feeds/manual-block/import",
          refuses: true,
          body: (c: Call) => {
            const base = c.query.get("base_version");
            sentVersions.push(base);
            if (base !== core.st.version) {
              return reply(409, { error: { code: "conflict", message: `the file changed (version ${core.st.version})` } });
            }
            const text = typeof c.body === "string" ? c.body : "";
            core.save(text);
            return { feed: "manual-block", created: false, version: core.st.version, saved_at: core.st.savedAt, changed: true, run_queued: false, entries: null };
          },
        },
      ]);

      const { unmount } = renderApp("/feeds/manual-block");
      await screen.findByTestId("code-editor", undefined, T);
      await setEditorText("||dirty-healthy-draft.example^\n");

      const versionB = core.append("||elsewhere-b.example^");
      const run = core.finishRun(versionB);
      act(() => socket().emit(feedRunFrame([core.item(run)])));
      expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();

      // Opening Import… must bind to displayed base A (not silently advance to B via /status).
      await user.click(screen.getByRole("button", { name: /Import…/ }));
      const dialog = await screen.findByRole("dialog");
      await user.upload(within(dialog).getByLabelText("File"), new File(["||import-after-run.example^\n"], "run.txt"));
      await within(dialog).findByText(/a plain list file/, undefined, T);
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      expect(await within(dialog).findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
      expect(sentVersions).toEqual([baseA]);

      // Explicit retry sends B and succeeds (creating C).
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      const versionC = core.st.version;
      expect(sentVersions).toEqual([baseA, versionB]);

      // Reloading the editor adopts C and subsequent Import… binds cleanly to C on first try.
      await user.click(screen.getByRole("button", { name: /Reload the file/ }));
      await waitFor(() => expect(editorView().state.doc.toString()).toBe("||import-after-run.example^\n"), T);
      await user.click(screen.getByRole("button", { name: /Import…/ }));
      const dialog2 = await screen.findByRole("dialog");
      await user.upload(within(dialog2).getByLabelText("File"), new File(["||import-after-reload.example^\n"], "rel.txt"));
      await within(dialog2).findByText(/a plain list file/, undefined, T);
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
      const core = manualCore();
      const v1 = core.st.version;
      let holdFile = true;
      let releaseFile!: () => void;
      const fileGate = new Promise<void>((resolve) => {
        releaseFile = resolve;
      });
      let holdStatus = true;
      let releaseStatus!: () => void;
      const statusGate = new Promise<void>((resolve) => {
        releaseStatus = resolve;
      });
      let postCalls = 0;
      mockApi([
        ...core.routes.filter(
          (r) =>
            !(r.method === "GET" && r.path === "/feeds/manual-block/file") &&
            !(r.method === "GET" && r.path === "/feeds/manual-block/status"),
        ),
        {
          method: "GET",
          path: "/feeds/manual-block/file",
          body: async () => {
            core.st.fileReads++;
            if (holdFile) await fileGate;
            return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
          },
        },
        {
          method: "GET",
          path: "/feeds/manual-block/status",
          body: async () => {
            core.st.statusReads++;
            if (holdStatus) await statusGate;
            return { ...captured["/feeds/manual-block/status"], version: core.st.version, saved_at: core.st.savedAt };
          },
        },
        {
          method: "POST",
          path: "/feeds/manual-block/import",
          body: () => {
            postCalls++;
            return { feed: "manual-block", created: false, version: core.st.version, saved_at: core.st.savedAt, changed: true, run_queued: false, entries: null };
          },
        },
      ]);

      const { queryClient, router, unmount } = renderApp("/feeds/manual-block");
      await waitFor(() => expect(core.st.fileReads).toBe(1), T);
      await user.click(screen.getByRole("button", { name: /Import…/ }));
      const dialog = await screen.findByRole("dialog");
      await user.upload(within(dialog).getByLabelText("File"), new File(["||unmounted-before-post.example^\n"], "u.txt"));
      await within(dialog).findByText(/a plain list file/, undefined, T);

      const statusBefore = core.st.statusReads;
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(core.st.statusReads).toBeGreaterThan(statusBefore), T);

      // Navigate away to /feeds while /status is still pending.
      await act(async () => {
        await router.navigate({ to: "/feeds" });
      });
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);

      holdFile = false;
      holdStatus = false;
      await act(async () => {
        releaseFile();
        releaseStatus();
      });
      await waitFor(() => expect(queryClient.isMutating()).toBe(0), T);
      expect(postCalls).toBe(0);
      expect(core.st.version).toBe(v1);
      unmount();
    }

    // Case 2: Cancelling after POST is already dispatched still reconciles recovery/editor state and does not close a re-opened dialog.
    {
      const core = manualCore();
      let damaged = true;
      let postDispatched = false;
      let releasePost!: () => void;
      const postGate = new Promise<void>((resolve) => {
        releasePost = resolve;
      });
      mockApi([
        ...core.routes.filter((r) => !(r.method === "GET" && r.path === "/feeds/manual-block/file")),
        {
          method: "GET",
          path: "/feeds/manual-block/file",
          refuses: true,
          body: () => {
            core.st.fileReads++;
            if (damaged) return unreadableReply(core.st.version, core.st.savedAt, core.st.content.length);
            return { version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: core.st.content.length };
          },
        },
        {
          method: "POST",
          path: "/feeds/manual-block/import",
          body: async (c: Call) => {
            postDispatched = true;
            await postGate;
            damaged = false;
            const text = typeof c.body === "string" ? c.body : "";
            core.save(text);
            return { feed: "manual-block", created: false, version: core.st.version, saved_at: core.st.savedAt, changed: true, run_queued: false, entries: null };
          },
        },
      ]);

      const { queryClient, unmount } = renderApp("/feeds/manual-block");
      expect(await screen.findByTestId("file-recovery-alert", undefined, T)).toBeInTheDocument();

      await user.click(screen.getByRole("button", { name: /Import…/ }));
      const dialog = await screen.findByRole("dialog");
      await user.upload(within(dialog).getByLabelText("File"), new File(["||dispatched-before-cancel.example^\n"], "c.txt"));
      await within(dialog).findByText(/a plain list file/, undefined, T);
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(postDispatched).toBe(true), T);

      // Cancel while POST is already in flight, then re-open the Import dialog before POST returns.
      await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      await user.click(screen.getByRole("button", { name: /Import…/ }));
      expect(await screen.findByRole("dialog")).toBeInTheDocument();

      await act(async () => releasePost());
      await waitFor(() => expect(queryClient.isMutating()).toBe(0), T);
      // Already-dispatched success bookkeeping cleared recovery and loaded the imported file,
      // while the newly re-opened dialog stayed open.
      await waitFor(() => expect(screen.queryByTestId("file-recovery-alert")).toBeNull(), T);
      expect(editorView().state.doc.toString()).toBe("||dispatched-before-cancel.example^\n");
      expect(screen.getByRole("dialog")).toBeInTheDocument();
      unmount();
    }

    // Case 3: Route unmount after POST is already dispatched still invalidates caches so returning shows the imported file.
    {
      const core = manualCore();
      let postDispatched = false;
      let releasePost!: () => void;
      const postGate = new Promise<void>((resolve) => {
        releasePost = resolve;
      });
      mockApi([
        ...core.routes,
        {
          method: "POST",
          path: "/feeds/manual-block/import",
          body: async (c: Call) => {
            postDispatched = true;
            await postGate;
            const text = typeof c.body === "string" ? c.body : "";
            core.save(text);
            return { feed: "manual-block", created: false, version: core.st.version, saved_at: core.st.savedAt, changed: true, run_queued: false, entries: null };
          },
        },
      ]);

      const { queryClient, router, unmount } = renderApp("/feeds/manual-block");
      await screen.findByTestId("code-editor", undefined, T);

      await user.click(screen.getByRole("button", { name: /Import…/ }));
      const dialog = await screen.findByRole("dialog");
      await user.upload(within(dialog).getByLabelText("File"), new File(["||dispatched-before-unmount.example^\n"], "m.txt"));
      await within(dialog).findByText(/a plain list file/, undefined, T);
      await user.click(within(dialog).getByRole("button", { name: "Import" }));
      await waitFor(() => expect(postDispatched).toBe(true), T);

      // Navigate away while POST is already in flight.
      await act(async () => {
        await router.navigate({ to: "/feeds" });
      });
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);

      await act(async () => releasePost());
      await waitFor(() => expect(queryClient.isMutating()).toBe(0), T);
      // Cache invalidation ran despite unmount, so returning to the feed shows the imported content.
      await act(async () => {
        await router.navigate({ to: "/feeds/$feedId", params: { feedId: "manual-block" } });
      });
      await screen.findByTestId("code-editor", undefined, T);
      await waitFor(() => expect(editorView().state.doc.toString()).toBe("||dispatched-before-unmount.example^\n"), T);
      unmount();
    }
  });
});
