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
import { qk } from "@/api/queries";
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
});
