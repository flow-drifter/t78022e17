// Review round 1 of the web UI (UI1–UI15): each test reproduces a reviewer's finding and asserts
// the fixed behaviour. The mocks model core where the finding depends on it (a 409 on a stale
// base_version, the run row written only when a run ends, the import's settings), and every
// request is checked against what core accepts (test/contract.ts).
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient } from "@tanstack/react-query";
import { Text } from "@codemirror/state";
import { EditorView } from "@codemirror/view";
import { mockApi, mutations, reply, type Call } from "@/test/mock-api";
import { manualCore } from "@/test/manual-core";
import { alertFrame, feedRunFrame } from "@/test/events";
import { registerNotBuilt } from "@/test/registry";
import { renderApp } from "@/test/render";
import { applyEvent } from "@/api/events";
import { fetchChart } from "@/api/queries";
import { isNotBuiltSeries } from "@/api/availability";
import { ApiError, isNotAvailable } from "@/api/errors";
import { contractViolations } from "@/test/contract";
import { entryName, importNewQuery } from "@/features/feeds/data";
import { deepEqual, merge3 } from "@/lib/merge";
import { profileIdFromName, slugFromName } from "@/lib/ids";

const T = { timeout: 8000 };

interface FakeSocket {
  open: () => void;
  emit: (d: unknown) => void;
}
const socket = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances.at(-1)!;

function editorView(): EditorView {
  const host = screen.getByTestId("code-editor");
  return EditorView.findFromDOM(host.querySelector(".cm-editor") as HTMLElement)!;
}
async function typeAtEnd(text: string) {
  await screen.findByTestId("code-editor", undefined, T);
  const view = editorView();
  act(() => view.dispatch({ changes: { from: view.state.doc.length, insert: text } }));
}

// ---------------------------------------------------------------------------------------------

describe("UI1: importing an export into a new feed keeps the export's settings (feeds.md §4)", () => {
  const header = [
    "! picket-feed-export: 1",
    "! feed: sec-a",
    "! name: Sec A",
    "! provider: ",
    "! exported_at: 2026-11-23T11:15:56Z",
    "! format: adblock",
    "! format_options: {}",
    '! rule_policy: {"redirects":"keep","client_rules":"keep","browser_changes":"keep"}',
    "! category: security",
    "! safety_check_against: null",
    "! picket-first-seen: 2026-11-23T11:15:54Z",
    "||evil.example^",
    "||bad.example^",
    "! picket-first-seen: none",
    "",
  ].join("\n");

  /** core's `POST feeds/import` for a file export: the query's format and category win over the header (feeds/transfer.rs). */
  const created: Record<string, unknown>[] = [];
  const importRoute = {
    method: "POST",
    path: "/feeds/import",
    status: 201,
    body: (c: Call) => {
      const file = typeof c.body === "string" ? c.body : "";
      const h = Object.fromEntries(
        file
          .split("\n")
          .filter((l) => l.startsWith("! ") && l.includes(": "))
          .map((l) => [l.slice(2, l.indexOf(":")), l.slice(l.indexOf(":") + 2)]),
      );
      const feed = {
        id: c.query.get("id") ?? h.feed,
        format: c.query.get("format") ?? h.format ?? "adblock",
        category: c.query.get("category") ?? h.category ?? "mixed",
      };
      created.push(feed);
      return { feed: feed.id, created: true, version: "x", changed: true, run_queued: false, entries: null };
    },
  };

  it("sends no format or category for a text file export, and shows what it declares", async () => {
    const user = userEvent.setup();
    created.length = 0;
    const { calls } = mockApi([importRoute]);
    renderApp("/new/feed?start=import");
    const dialog = await screen.findByRole("form", { name: "Import a list" }, T);
    await user.upload(within(dialog).getByLabelText("File"), new File([header], "sec-a.txt", { type: "text/plain" }));
    const declared = await within(dialog).findByLabelText("What the file declares", undefined, T);
    expect(within(declared).getByText("Security")).toBeInTheDocument();
    expect(within(declared).getByText("Adblock")).toBeInTheDocument();
    // The file isn't put into the paste box, and no format or category picker is offered.
    expect(within(dialog).queryByLabelText("…or paste")).toBeNull();
    expect(within(dialog).queryByLabelText("Format")).toBeNull();
    const id = within(dialog).getByLabelText("New feed id");
    expect(id).toHaveValue("sec-a");
    await user.clear(id);
    await user.type(id, "sec-b");
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/feeds/import")).toBe(true), T);
    const post = mutations(calls).find((c) => c.path === "/feeds/import")!;
    expect([...post.query.keys()].sort()).toEqual(["id"]);
    expect(post.query.get("id")).toBe("sec-b");
    expect(post.body).toBe(header);
    expect(post.headers.get("content-type")).toBe("application/octet-stream");
    expect(created.at(-1)).toEqual({ id: "sec-b", format: "adblock", category: "security" });
  });

  it("sends the picked format, category and domains_as for a plain list", async () => {
    const user = userEvent.setup();
    created.length = 0;
    const { calls } = mockApi([importRoute]);
    renderApp("/new/feed?start=import");
    const dialog = await screen.findByRole("form", { name: "Import a list" }, T);
    await user.upload(within(dialog).getByLabelText("File"), new File(["ads.example\ntracker.example\n"], "my list.txt", { type: "text/plain" }));
    expect(await within(dialog).findByText(/a plain list file/, undefined, T)).toBeInTheDocument();
    expect(within(dialog).getByLabelText("New feed id")).toHaveValue("my-list");
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/feeds/import")).toBe(true), T);
    const post = mutations(calls).find((c) => c.path === "/feeds/import")!;
    expect(Object.fromEntries(post.query)).toEqual({ id: "my-list", format: "plain", category: "mixed", domains_as: "exact" });
  });

  it("builds the query from the file's kind", () => {
    const v = { id: "x", name: "", format: "hosts", category: "privacy", domainsAs: "exact" };
    expect(importNewQuery("json-export", v)).toEqual({ id: "x", name: undefined });
    expect(importNewQuery("file-export", v)).toEqual({ id: "x", name: undefined });
    expect(importNewQuery("misp-export", v)).toEqual({ id: "x", name: undefined });
    expect(importNewQuery("misp-list", v)).toEqual({ id: "x", name: undefined, category: "privacy" });
    expect(importNewQuery("list", v)).toEqual({ id: "x", name: undefined, format: "hosts", category: "privacy", domains_as: undefined });
  });
});

describe("UI2: the editor's base is the version its save returned (api.md §7 base_version)", () => {
  it("never reads the file after a save, so a later append makes the next save a 409, not a silent overwrite", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const v1 = core.st.version;
    const { calls } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(core.st.version).not.toBe(v1), T);
    const v2 = core.st.version;
    // Another writer appends right after the save.
    core.append("||concurrent.example^");
    await screen.findByText(v2, undefined, T);
    expect(core.st.fileReads).toBe(1);
    await typeAtEnd("||more.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("The file changed since you opened it", undefined, T)).toBeInTheDocument();
    const puts = mutations(calls).filter((c) => c.method === "PUT");
    expect(puts.map((c) => c.query.get("base_version"))).toEqual([v1, v2]);
    expect(core.st.content).toContain("||concurrent.example^");
    // Reload shows the other writer's line.
    await user.click(screen.getByRole("button", { name: /Reload the file/ }));
    await waitFor(() => expect(editorView().state.doc.toString()).toContain("||concurrent.example^"), T);
  });

  it("reloads a clean editor when a run of another version arrives, and warns a dirty one", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await waitFor(() => expect(screen.getByText(core.st.version)).toBeInTheDocument(), T);
    // Let the editor note the newest run before the other writer's.
    await new Promise((r) => setTimeout(r, 50));
    const v = core.append("||elsewhere.example^");
    const r8 = core.finishRun(v);
    act(() => socket().emit({ type: "feed_run", data: core.event(r8) }));
    await waitFor(() => expect(editorView().state.doc.toString()).toContain("||elsewhere.example^"), T);
    expect(screen.getByText(v)).toBeInTheDocument();
    // Now with edits: the text stays and the page says the file changed.
    await typeAtEnd("||draft.example^\n");
    const v3 = core.append("||third.example^");
    const r9 = core.finishRun(v3);
    act(() => socket().emit({ type: "feed_run", data: core.event(r9) }));
    expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();
    expect(editorView().state.doc.toString()).toContain("||draft.example^");
    expect(editorView().state.doc.toString()).not.toContain("||third.example^");
    await user.click(screen.getByRole("button", { name: /Reload the file/ }));
    await waitFor(() => expect(editorView().state.doc.toString()).toContain("||third.example^"), T);
  });
});

describe("UI3: the post-save result is the run of the saved version (core.md §12)", () => {
  it("keeps waiting past 4 s instead of showing the previous run, then shows the matching run", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { calls } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    await new Promise((r) => setTimeout(r, 4500));
    expect(screen.queryByText("Update 7")).toBeNull();
    expect(screen.getByText(/Waiting for the update's result/)).toBeInTheDocument();
    const id = core.finishRun(core.st.version, { status: "rejected", gate: "parse_errors", error: "1 of 3 rule lines can't be read" });
    act(() => socket().emit({ type: "feed_run", data: core.event(id) }));
    expect(await screen.findByText(`Update ${id}`, undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/^Rejected by the update gate/)).toBeInTheDocument();
    expect(calls.filter((c) => c.path.endsWith("/runs")).length).toBeGreaterThan(1);
  }, 15000);

  it("finds the run by polling when no event comes", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    const id = core.finishRun(core.st.version);
    expect(await screen.findByText(`Update ${id}`, undefined, T)).toBeInTheDocument();
  });

  it("says so when a newer save took the run, and when the feed is disabled", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    const other = core.append("||newer.example^");
    const id = core.finishRun(other);
    act(() => socket().emit({ type: "feed_run", data: core.event(id) }));
    expect(await screen.findByText(/changed again before this save's run started/, undefined, T)).toBeInTheDocument();
    expect(screen.getByText(`Update ${id}`)).toBeInTheDocument();
  });

  it("doesn't wait for a run of a disabled feed", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { fixtures } = mockApi([...core.routes, { method: "GET", path: "/feeds/manual-block", body: () => ({ ...(fixtures["/feeds/manual-block"] as object), enabled: false }) }]);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/The feed is off, so the file is not read into entries/, undefined, T)).toBeInTheDocument();
    expect(screen.queryByText(/Waiting for the update's result/)).toBeNull();
  });
});

describe("UI4: an entry's Allow writes the entry's own name (feeds.md §6)", () => {
  it("turns core's reversed key back into the name", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([
      {
        method: "GET",
        path: "/feeds/manual-block/entries",
        body: {
          items: [
            { id: 100, rule_type: "dns", kind: "name", key: "org.example", raw: "||example.org^", first_seen_at: "2026-11-23T00:00:00Z", last_seen_at: "2026-11-23T00:00:00Z", flags: 3, first_run: 7 },
            { id: 101, rule_type: "dns", kind: "pattern", key: "ads*.example^", raw: "||ads*.example^", first_seen_at: "2026-11-23T00:00:00Z", last_seen_at: "2026-11-23T00:00:00Z", flags: 0, first_run: 7 },
          ],
          next_cursor: null,
        },
      },
      { method: "POST", path: "/feeds/manual-allow/file/lines", body: { version: "v2", changed: true } },
    ]);
    renderApp("/feeds/manual-block?tab=entries");
    const allows = await screen.findAllByRole("button", { name: "Allow" }, T);
    expect(allows).toHaveLength(1); // a pattern decides no single name
    await user.click(allows[0]!);
    expect(await screen.findByText("@@||example.org^", undefined, T)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Append" }));
    await waitFor(() => expect(mutations(calls)[0]?.body).toEqual({ lines: ["@@||example.org^"] }), T);
  });

  it("maps each kind of key", () => {
    expect(entryName({ kind: "name", key: "org.example.ads" })).toBe("ads.example.org");
    expect(entryName({ kind: "host_mapping", key: "lan.router" })).toBe("router.lan");
    expect(entryName({ kind: "ip_literal", key: "192.0.2.1" })).toBe("192.0.2.1");
    expect(entryName({ kind: "ip_range", key: "192.0.2.7" })).toBe("192.0.2.7");
    expect(entryName({ kind: "ip_range", key: "10.0.0.0/8" })).toBeNull();
    expect(entryName({ kind: "regex", key: "/ad[0-9]/" })).toBeNull();
    expect(entryName({ kind: "network", key: "||x^$script" })).toBeNull();
  });
});

// UI5: a format or format_options edit warns and offers Export first (feeds.md §3):
// A format change says it replaces the entries and asks: features/feeds/pages.test.tsx.

describe("UI9: large files", () => {
  it("tracks the editor's dirtiness without turning the document into a string per keystroke", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    core.st.content = "||line.example^\n".repeat(20000);
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    const spy = vi.spyOn(Text.prototype, "toString");
    for (let i = 0; i < 30; i++) await typeAtEnd("x");
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
    // Typing the same text back makes it clean again (Text.eq on shared subtrees).
    const view = editorView();
    act(() => view.dispatch({ changes: { from: view.state.doc.length - 30, to: view.state.doc.length } }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeDisabled());
    expect(spy).not.toHaveBeenCalled();
    await typeAtEnd("||new.example^\n");
    const v1 = core.st.version;
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(core.st.version).not.toBe(v1), T);
    expect(spy).toHaveBeenCalledTimes(1);
    spy.mockRestore();
  });

  it("imports into a manual feed with the editor's version, without reading the file again", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const v1 = core.st.version;
    let readsBefore = -1;
    let statusBefore = -1;
    const { calls } = mockApi([
      ...core.routes,
      {
        method: "POST",
        path: "/feeds/manual-block/import",
        body: () => {
          readsBefore = core.st.fileReads;
          statusBefore = core.st.statusReads;
          return { feed: "manual-block", created: false, version: core.append("ads.example"), saved_at: core.st.savedAt, changed: true, run_queued: false, entries: null };
        },
      },
    ]);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await user.click(screen.getByRole("button", { name: /Import…/ }));
    const dialog = await screen.findByRole("dialog");
    await user.upload(within(dialog).getByLabelText("File"), new File(["ads.example\n"], "l.txt"));
    await within(dialog).findByText(/a plain list file/, undefined, T);
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/feeds/manual-block/import")).toBe(true), T);
    const post = mutations(calls).find((c) => c.path === "/feeds/manual-block/import")!;
    // A plain list is read in the feed's format: the dialog pins the one it showed (F1).
    expect(Object.fromEntries(post.query)).toEqual({ mode: "replace", base_version: v1, format: "adblock", strict_hostnames: "false" });
    expect(post.body).toBe("ads.example\n");
    expect(post.headers.get("content-type")).toBe("application/octet-stream");
    expect(readsBefore).toBe(1);
    expect(statusBefore).toBe(0);
    // The import changed the file: the clean editor reads it again and waits for its run.
    await waitFor(() => expect(editorView().state.doc.toString()).toContain("ads.example"), T);
    expect(await screen.findByText(/Waiting for the update's result/, undefined, T)).toBeInTheDocument();
  });

});

describe("UI6a: an edit form follows saved data and never reverts it", () => {
  it("merges three ways", () => {
    const base = { a: 1, b: { c: 1, d: [1] }, e: "x" };
    const mine = { a: 2, b: { c: 1, d: [1] }, e: "x" };
    const theirs = { a: 1, b: { c: 5, d: [2] }, e: "y" };
    expect(merge3(base, mine, theirs)).toEqual({ a: 2, b: { c: 5, d: [2] }, e: "y" });
    expect(merge3(base, { ...base, e: "mine" }, { ...base, e: "theirs" })).toEqual({ ...base, e: "mine" });
    expect(deepEqual({ a: null }, {})).toBe(true);
    expect(deepEqual({ a: [1, 2] }, { a: [2, 1] })).toBe(false);
  });
});

// UI6c: Add to bundle… reads the bundle fresh and adds one at a time:
// Several feeds are added to a bundle with one save of it: features/feed-providers/pages.test.tsx.

describe("UI7: warnings are paged (api.md §7 cursors)", () => {
  const w = (id: number, value: string) => ({ id, kind: "warninglist", value, first_seen: "2026-11-23T00:00:00Z", last_seen: "2026-11-23T00:00:00Z", status: "open" });
  const route = (bundle: string) => ({
    method: "GET",
    path: `/bundles/${bundle}/safety-findings`,
    body: (c: Call) =>
      c.query.get("cursor") === "MORE"
        ? { alerts: [], findings: { items: [w(2, "second.example")], next_cursor: null } }
        : { alerts: [], findings: { items: [w(1, "first.example")], next_cursor: "MORE" } },
  });

  it("loads the next page on a bundle's Safety findings tab", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([route("block-common")]);
    renderApp("/bundles/block-common?tab=warnings");
    await screen.findByText("first.example", undefined, T);
    await user.click(screen.getByRole("button", { name: "Load more findings" }));
    expect(await screen.findByText("second.example", undefined, T)).toBeInTheDocument();
    expect(screen.getByText("first.example")).toBeInTheDocument();
    expect(calls.filter((c) => c.path.endsWith("/safety-findings") && c.query.get("cursor") === "MORE")).toHaveLength(1);
    expect(screen.queryByRole("button", { name: "Load more findings" })).toBeNull();
  });

  it("loads the next page on the Safety checks page", async () => {
    const user = userEvent.setup();
    mockApi([route("warn-common")]);
    renderApp("/safety-checks");
    await screen.findByText("first.example", undefined, T);
    await user.click(screen.getByRole("button", { name: "Load more findings" }));
    expect(await screen.findByText("second.example", undefined, T)).toBeInTheDocument();
  });
});

describe("UI8: create dialogs derive the id from the name and show it", () => {
  it("rules", () => {
    expect(slugFromName("HaGeZi  Pro++ list!")).toBe("hagezi-pro-list");
    expect(slugFromName("x".repeat(80))).toHaveLength(64);
    expect(slugFromName("Ünïcode")).toBe("n-code");
    expect(profileIdFromName("Kids all")).toBe("kids");
    expect(profileIdFromName("Kids' tablet")).toBe("kids-tablet");
  });

  it("creates a manual feed from a name alone", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "POST", path: "/feeds", status: 201, body: (c: Call) => ({ id: (c.body as { id: string }).id, warnings: [] }) }]);
    renderApp("/new/feed");
    const dialog = await screen.findByRole("form", { name: "New manual list" }, T);
    await user.type(within(dialog).getByLabelText("Name"), "My Allow List");
    expect(within(dialog).getByLabelText("Id")).toHaveValue("my-allow-list");
    await user.click(within(dialog).getByRole("button", { name: "Create manual list" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/feeds")).toBe(true), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ id: "my-allow-list", name: "My Allow List" });
  });

  // A new feed provider's id: features/feed-providers/new-provider.test.tsx.

  // A lookup provider from a name alone: features/lookup-providers/pages.test.tsx.

  it("gives a new profile a DNS-label id from its name", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([
      { method: "POST", path: "/profiles", status: 201, body: (c: Call) => ({ id: (c.body as { id: string }).id, entity: c.body, warnings: [] }) },
      { method: "GET", path: "/profiles/kids-tablet", body: { id: "kids-tablet", name: "Kids' Tablet", allow: [], block: [], upstream_group: "cloudflare" } },
    ]);
    renderApp("/new/profile");
    await user.type(await screen.findByLabelText("Name", undefined, T), "Kids' Tablet");
    expect(screen.getByLabelText("Id")).toHaveValue("kids-tablet");
    await user.click(screen.getByRole("button", { name: "Create profile" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/profiles")).toBe(true), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ id: "kids-tablet", name: "Kids' Tablet" });
  });
});

describe("UI10: Firefox install steps (browser-extension.md §1, security.md §5)", () => {
  it("describes the unsigned build, the editions and the pref, and the accepted risk", async () => {
    mockApi();
    renderApp("/browser-extension");
    expect(await screen.findByText(/ESR 128 or later, Developer Edition or Nightly/, undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/Create a Firefox profile just for browsing with Picket .*only two add-ons in it: this extension and the content blocker that reads Picket.s browser lists/)).toBeInTheDocument();
    expect(screen.getByText(/In that profile only, .*xpinstall\.signatures\.required to false/)).toBeInTheDocument();
    expect(screen.getByText(/an unsigned \.xpi/)).toBeInTheDocument();
    expect(screen.getByText(/Install Add-on From File/)).toBeInTheDocument();
    expect(screen.getByText(/Accepted risk: .*every add-on in that Firefox profile.*this extension and the content blocker for Picket.s browser lists, nothing else/)).toBeInTheDocument();
    expect(screen.queryByText(/a signed \.xpi/)).toBeNull();
  });
});

describe("UI11: a provider with feeds can't be deleted (providers.md §2)", () => {
  it("offers no Delete while a feed uses it, and says why", async () => {
    const { fixtures } = mockApi();
    const feeds = structuredClone(fixtures["/feeds"]) as { items: Record<string, unknown>[] };
    feeds.items.push({ ...feeds.items[0], id: "hagezi-tif", provider: "hagezi", file: "adblock/tif.txt", system: false });
    mockApi([{ method: "GET", path: "/feeds", body: feeds }]);
    renderApp("/feed-providers/hagezi?tab=settings");
    expect(await screen.findByText(/cannot be deleted while it has feeds \(hagezi-tif\)/, undefined, T)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Delete/ })).toBeNull();
  });
});


describe("UI14: live updates refresh the feed and provider lists (api.md §7)", () => {
  it("invalidates the lists on feed_run and alert, and has no config event", () => {
    const qc = new QueryClient();
    const spy = vi.spyOn(qc, "invalidateQueries");
    const keys = () => spy.mock.calls.map((c) => JSON.stringify((c[0] as { queryKey?: unknown } | undefined)?.queryKey ?? null));
    for (const frame of [feedRunFrame([{ feed: "f", run: 1 }]), alertFrame([{ id: 1, kind: "feed_added" }])]) {
      spy.mockClear();
      applyEvent(qc, frame);
      expect(keys()).toEqual(expect.arrayContaining(['["config","feeds"]', '["config","feed-providers"]']));
    }
    spy.mockClear();
    applyEvent(qc, { type: "config", data: {} });
    expect(spy).not.toHaveBeenCalled();
  });

  it("shows a feed a provider check discovered on an open Feeds page", async () => {
    const { fixtures } = mockApi();
    const feeds = structuredClone(fixtures["/feeds"]) as { items: Record<string, unknown>[] };
    let discovered = false;
    mockApi([{ method: "GET", path: "/feeds", body: () => (discovered ? { ...feeds, items: [...feeds.items, { ...feeds.items[0], id: "hagezi-new", name: "new.txt", provider: "hagezi", system: false }] } : feeds) }]);
    renderApp("/feeds");
    await screen.findByRole("link", { name: (fixtures["/feeds"] as { items: { name: string }[] }).items[3]!.name }, T);
    discovered = true;
    act(() => socket().emit(alertFrame([{ id: 1, kind: "feed_added" }])));
    expect(await screen.findByText("new.txt", undefined, T)).toBeInTheDocument();
  });
});

describe("UI15: 'not available yet' only for what core hasn't built (api/availability.ts)", () => {
  const notFound = (path: string) => new ApiError(404, "not_found", "no such UI API endpoint", [], null, path);
  it("tells a missing endpoint from a typo", () => {
    registerNotBuilt({ endpoints: ["/future", "/future-providers/{id}/flush"], series: ["future_series"] });
    expect(isNotAvailable(notFound("/future"))).toBe(true);
    expect(isNotAvailable(notFound("/future-providers/q9/flush"))).toBe(true);
    expect(isNotAvailable(notFound("/futures"))).toBe(false);
    expect(isNotAvailable(notFound(undefined as unknown as string))).toBe(false);
    expect(isNotAvailable(new ApiError(501, "not_implemented", "not implemented yet"))).toBe(true);
    expect(isNotAvailable(new ApiError(422, "invalid", 'unknown series "future_series"'))).toBe(true);
    expect(isNotAvailable(new ApiError(422, "invalid", 'unknown series "future_serie"'))).toBe(false);
  });

  it("lists nothing core 826b4d6 serves or records", () => {
    // Wave 5 built every endpoint and series the screens use: a 404 or unknown series is an error.
    for (const p of ["/top", "/logs", "/logs/x", "/devices", "/query-summary", "/trial-results", "/temp-allows", "/lookup-modules", "/lookup-modules/dns/presets/quad9", "/lookup-providers/q9/flush", "/lookup-providers/q9/test", "/lookup-providers/q9/status", "/alerts/1/evidence", "/dnssec/queue", "/dnssec/results", "/browser-extension", "/config/export"]) {
      expect(isNotAvailable(notFound(p)), p).toBe(false);
    }
    for (const s of ["feed_hits", "trial_would_block", "rechecks", "recheck_blocks", "core_rss", "core_cpu_ms", "core_disk_used", "core_disk_free", "db_bytes", "queue_depth", "job_ms.p50", "evidence_bytes", "dnssec_results", "dnssec_fallback", "dnssec_answers", "dnssec_coverage", "crosscheck", "retro_hits", "wire_mismatch"]) {
      expect(isNotAvailable(new ApiError(422, "invalid", `unknown series ${JSON.stringify(s)}`)), s).toBe(false);
    }
  });

  it("charts the series core has when one isn't recorded yet, and errors on an unknown one", async () => {
    registerNotBuilt({ series: ["future_series"] });
    mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: (c: Call) => {
          const asked = (c.query.get("series") ?? "").split(",");
          const unknown = asked.find((s) => !["log_records", "spool.bytes"].includes(s));
          if (unknown) return reply(422, { error: { code: "invalid", message: `unknown series ${JSON.stringify(unknown)}` } });
          return { step_s: 300, series: asked.map((name) => ({ name, labels: {}, edge: null, points: [[1_800_000_000, 1]] })) };
        },
      },
    ]);
    const chart = await fetchChart(["log_records", "future_series", "spool.bytes"], "24h", "all");
    expect(chart.unavailable).toEqual(["future_series"]);
    expect(chart.series.map((l) => l.name)).toEqual(["log_records", "spool.bytes"]);
    await expect(fetchChart(["log_records", "log_record"], "24h", "all")).rejects.toThrow(/unknown series "log_record"/);
    await expect(fetchChart(["future_series"], "24h", "all")).rejects.toSatisfy(isNotAvailable);
    // A series core records is an error when core doesn't know it (a wrong name in the UI).
    await expect(fetchChart(["wire_mismatch"], "24h", "all")).rejects.toThrow(/unknown series "wire_mismatch"/);
  });

  it("names the series a chart leaves out under it", async () => {
    // feed_hits is recorded since wave 5; registered here to test the mechanism.
    registerNotBuilt({ series: ["feed_hits"] });
    mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: (c: Call) => {
          const asked = (c.query.get("series") ?? "").split(",");
          const unknown = asked.find((s) => isNotBuiltSeries(s));
          if (unknown) return reply(422, { error: { code: "invalid", message: `unknown series ${JSON.stringify(unknown)}` } });
          return { step_s: 300, series: [] };
        },
      },
    ]);
    renderApp("/feeds/manual-block?tab=metrics");
    // "Hits" asks only for feed_hits (registered as not recorded): not available; the others chart.
    expect(await screen.findByText("Queries its entries matched: not available yet", undefined, T)).toBeInTheDocument();
    expect(screen.queryAllByText(/Core refused|went wrong/)).toHaveLength(0);
  });
});

describe("test mocks check what core accepts (test/contract.ts)", () => {
  it("flags bodies and queries core would refuse", () => {
    const q = (s = "") => new URLSearchParams(s);
    expect(contractViolations("POST", "/feeds", q(), { name: "x", provider: null, file: null })).toEqual([expect.stringMatching(/needs an id/)]);
    expect(contractViolations("POST", "/profiles", q(), { id: "kids-all", name: "x" })).toEqual([expect.stringMatching(/isn't a valid id/)]);
    expect(contractViolations("POST", "/feeds/import", q("id=x&format=text"), "a", undefined, "text/plain")).toEqual([expect.stringMatching(/format=text/)]);
    expect(contractViolations("POST", "/feeds/import", q("id=x"), { text: "a" }).length).toBeGreaterThan(0);
    // #144: the file as it is, not JSON around it; a feed export as JSON, not as a file.
    expect(contractViolations("PUT", "/feeds/x/file", q(), { content: "a" }, undefined, "application/json")).toEqual([expect.stringMatching(/415/)]);
    expect(contractViolations("PUT", "/feeds/x/file", q("base_version=v"), "a", undefined, "text/plain;charset=utf-8")).toEqual([]);
    expect(contractViolations("POST", "/feeds/import", q("id=x"), { file: "a" }, undefined, "application/json")).toEqual([expect.stringMatching(/422 a JSON import body is a feed export/)]);
    expect(contractViolations("POST", "/feeds/import", q("id=x"), '{"picket_feed_export": 1}', undefined, "application/octet-stream")).toEqual([expect.stringMatching(/422 a feed export sent as a file/)]);
    expect(contractViolations("POST", "/feeds/import", q("id=x"), "a", undefined, "multipart/form-data")).toEqual([expect.stringMatching(/415/)]);
    expect(contractViolations("POST", "/feeds/x/file/lines", q(), { lines: ["a\nb"] })).toEqual([expect.stringMatching(/line break/)]);
    expect(contractViolations("POST", "/feeds/x/import", q("mode=merge&base=1"), "a", undefined, "text/plain")).toEqual([expect.stringMatching(/ignores the query parameter base/)]);
    expect(contractViolations("GET", "/feedz", q(), undefined)).toEqual([expect.stringMatching(/no such endpoint/)]);
    expect(contractViolations("GET", "/top", q("kind=blocked"), undefined)).toEqual([]);
    expect(contractViolations("POST", "/feeds", q(), { id: "ok-id", name: "x", provider: null, file: null })).toEqual([]);
  });
});
