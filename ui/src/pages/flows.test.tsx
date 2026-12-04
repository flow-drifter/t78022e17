import { describe, expect, it } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { EditorView } from "@codemirror/view";
import { mockApi, mutations } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { alertFrame, feedRunFrame } from "@/test/events";

const T = { timeout: 8000 };

interface FakeSocket {
  url: string;
  open: () => void;
  emit: (d: unknown) => void;
}
const sockets = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances;


describe("manual feed editor", () => {
  async function typeInEditor(text: string) {
    const host = await screen.findByTestId("code-editor", undefined, T);
    const dom = host.querySelector(".cm-editor") as HTMLElement;
    const view = EditorView.findFromDOM(dom)!;
    act(() => view.dispatch({ changes: { from: view.state.doc.length, insert: text } }));
  }

  it("saves with the base version, then shows the run's result from the feed_run event", async () => {
    const user = userEvent.setup();
    let finished = false;
    // core returns the save's time with its version; the run that reads the file carries it as
    // updated_at, and its feed_run event as saved_at (feeds.md §1).
    const later = "2026-11-23T10:41:24.176301Z";
    const { calls, fixtures } = mockApi([
      { method: "PUT", path: "/feeds/manual-block/file", body: { version: "newversion", saved_at: later, changed: true } },
      // The status after the save: its file, and busy until its run is stored.
      { method: "GET", path: "/feeds/manual-block/status", body: () => ({ ...(fixtures["/feeds/manual-block/status"] as object), busy: !finished, version: "newversion", saved_at: later }) },
      {
        method: "GET",
        path: "/feeds/manual-block/runs",
        body: () => {
          const old = (fixtures["/feeds/manual-block/runs"] as { items: Record<string, unknown>[] }).items;
          // core stores the run row when the run ends; until then only the earlier runs exist.
          return { items: finished ? [{ ...old[0], id: 8, version: "newversion", status: "accepted", updated_at: later }, ...old] : old, next_cursor: null };
        },
      },
    ]);
    const base = (fixtures["/feeds/manual-block/file"] as { version: string }).version;
    renderApp("/feeds/manual-block");
    await typeInEditor("||new.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/feeds/manual-block/file")).toBe(true), T);
    const put = mutations(calls).find((c) => c.path === "/feeds/manual-block/file")!;
    expect(put.body).toBe("||ads.example^\n||tracker.example^\n||new.example^\n");
    expect(put.query.get("base_version")).toBe(base);
    expect(put.headers.get("content-type")).toMatch(/^text\/plain/);
    expect(put.headers.get("x-picket-ui")).toBe("1");
    expect(await screen.findByText(/Waiting for the update's result/, undefined, T)).toBeInTheDocument();
    finished = true;
    const ws = sockets().at(-1)!;
    act(() => {
      ws.open();
      ws.emit(feedRunFrame([{ feed: "manual-block", run: 8, kind: "save", status: "accepted", version: "newversion", saved_at: later }]));
    });
    expect(await screen.findByText("Update 8", undefined, T)).toBeInTheDocument();
  });

  it("explains a stale save (409) and offers a reload", async () => {
    const user = userEvent.setup();
    mockApi([{ method: "PUT", path: "/feeds/manual-block/file", status: 409, body: { error: { code: "conflict", message: "the file changed since it was read" } } }]);
    renderApp("/feeds/manual-block");
    await typeInEditor("||other.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("The file changed since you opened it", undefined, T)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Reload the file/ })).toBeInTheDocument();
  });
});

// rule policy switches (core.md §12):
// Rule handling as settings with their defaults: features/feeds/pages.test.tsx.


describe("feed providers", () => {
  it("checks a provider now", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "POST", path: "/feed-providers/hagezi/check", status: 202, body: { result: "started" } }]);
    renderApp("/feed-providers/hagezi");
    await user.click(await screen.findByRole("button", { name: /Check now/ }, T));
    expect(await screen.findByText(/Check started/, undefined, T)).toBeInTheDocument();
    expect(mutations(calls).find((c) => c.path === "/feed-providers/hagezi/check")!.headers.get("x-picket-ui")).toBe("1");
  });

  // New feeds to review, and adding them to a bundle: features/feed-providers/pages.test.tsx.
});

describe("the query log", () => {
  it("searches core's log (captured records)", async () => {
    mockApi();
    renderApp("/query-log");
    expect(await screen.findByText("malware.example", undefined, T)).toBeInTheDocument();
    expect(screen.queryAllByTestId("not-available")).toHaveLength(0);
  });

  it("renders a hand-written record", async () => {
    mockApi([
      {
        method: "GET",
        path: "/logs",
        body: { items: [{ id: "r1", ts: "2026-11-23T10:00:00Z", qname: "ads.example.", qtype: "A", decision: "block", profile: "default", edge: "e-cacc845b" }], next_cursor: null },
      },
    ]);
    renderApp("/query-log");
    expect(await screen.findByText("ads.example.", undefined, T)).toBeInTheDocument();
  });
});

describe("live updates", () => {
  it("connects to the page's own origin and refetches alerts on an alert event", async () => {
    const { calls } = mockApi();
    renderApp("/alerts");
    await screen.findByRole("heading", { name: "Alerts" }, T);
    const ws = sockets().at(-1)!;
    expect(ws.url).toBe(`ws://${window.location.host}/api/ui/v1/events`);
    act(() => ws.open());
    await waitFor(() => expect(calls.filter((c) => c.path === "/alerts").length).toBeGreaterThan(0), T);
    const before = calls.filter((c) => c.path === "/alerts").length;
    act(() => ws.emit(alertFrame([{ id: 1 }])));
    await waitFor(() => expect(calls.filter((c) => c.path === "/alerts").length).toBeGreaterThan(before), T);
  });
});
