// Build now follows a build whose events come before its request's answer.
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { jobFrame } from "@/test/events";
import { socket, openSocket, sleep } from "@/test/sockets";
import { buildCore } from "@/test/build-core";
// The pages these tests open (routes load them lazily), loaded with the file: vitest transforms a
// page's module on its first use, which took most of a first test's 8 s step (T, J1's "Build now")
// on a loaded machine. T then bounds the page's own rendering and reads, not that.
import "@/features/bundles/bundle-page";
import "@/features/feeds/feed-page";
import "@/features/feed-providers/provider-page";
import "@/features/feeds/feeds-page";
import "@/features/feeds/new-feed";

const T = { timeout: 8000 };


/** The bundle's page against core's build (test/build-core.ts), its Build now button shown. */
async function buildPage(opts?: { endsAtOnce?: boolean }) {
  const user = userEvent.setup();
  const { fixtures } = mockApi();
  const b = buildCore(fixtures, opts);
  const { calls } = mockApi(b.routes);
  renderApp("/bundles/block-common");
  const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
  return { user, b, calls, buildNow };
}

/** A job event as core sends it (test/events.ts `jobFrame`: JobEvent with its `run` and `dropped`). */
const job = jobFrame;

describe("Build now follows a build whose events come before its request's answer", () => {
  it("takes a start and end that arrive while the answer is delayed", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const b = buildCore(fixtures);
    const { fetchMock } = mockApi(b.routes);
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    vi.stubGlobal("fetch", async (req: Request) => {
      const answer = await fetchMock(req);
      if (req.method === "POST") await gate;
      return answer;
    });
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    act(() => socket().emit(job("bundle_build", "block-common", "start")));
    b.finish();
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 1500 })));
    await act(async () => release());
    expect(await within(await screen.findByLabelText("Build progress", undefined, T)).findByText("Finished in 2 s", undefined, T)).toBeInTheDocument();
    vi.stubGlobal("fetch", fetchMock);
  }, 20000);

  it("takes a status read after the answer that shows the build done as its end (no events)", async () => {
    const { user, buildNow } = await buildPage({ endsAtOnce: true });
    openSocket();
    await user.click(buildNow);
    expect(await within(await screen.findByLabelText("Build progress", undefined, T)).findByText("Finished in 2 s", undefined, T)).toBeInTheDocument();
  }, 20000);

  it("takes a build that failed again as before (a status equal to the one read before the click) as failed", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const failed = { building: false, status: "failed", error: "out of memory" };
    let attempt = 1;
    mockApi([
      {
        method: "POST",
        path: "/bundles/block-common/build",
        status: 202,
        body: () => {
          // It fails at once, as the last build did: the status reads as before but its attempt.
          const asked = attempt;
          attempt += 1;
          return { bundle: "block-common", queued: true, attempt: asked };
        },
      },
      { method: "GET", path: "/bundles/block-common/status", body: () => ({ ...(fixtures["/bundles/block-common/status"] as object), ...failed, attempt }) },
    ]);
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    await screen.findAllByText("Build failed", undefined, T);
    openSocket();
    await user.click(buildNow);
    const progress = await screen.findByLabelText("Build progress", undefined, T);
    expect(await within(progress).findByText(/^Failed/, undefined, T)).toBeInTheDocument();
    expect(progress).toHaveTextContent(/Failed\. The reason is under Delivery to edges/);
  }, 20000);

  it("doesn't take an end report as the build's end while the bundle still reads as building", async () => {
    const { user, b, buildNow } = await buildPage();
    openSocket();
    await user.click(buildNow);
    // A build that ran before the request ends; the one asked for still waits.
    act(() => socket().emit(job("bundle_build", "block-common", "start")));
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 1500 })));
    await sleep(500);
    expect(within(screen.getByLabelText("Build progress")).getByText("Waiting for its turn")).toBeInTheDocument();
    b.finish();
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 1500 })));
    expect(await within(screen.getByLabelText("Build progress")).findByText("Finished in 2 s", undefined, T)).toBeInTheDocument();
  }, 20000);

  it("keeps how the build asked for ended when a later build of the bundle starts or fails", async () => {
    const { user, b, buildNow } = await buildPage();
    openSocket();
    await user.click(buildNow);
    b.finish();
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 1500 })));
    const progress = await screen.findByLabelText("Build progress", undefined, T);
    expect(await within(progress).findByText("Finished in 2 s", undefined, T)).toBeInTheDocument();
    // A later build, not asked for here, starts and fails.
    b.st.building = true;
    act(() => socket().emit(job("bundle_build", "block-common", "start")));
    await sleep(300);
    b.st.building = false;
    b.st.status = "failed";
    b.st.attempt += 1;
    act(() => socket().emit(job("bundle_build", "block-common", "end", { ms: 1500 })));
    await sleep(500);
    expect(within(screen.getByLabelText("Build progress")).getByText("Finished in 2 s")).toBeInTheDocument();
  }, 20000);

  it("stops polling once a status read showed the build's end", async () => {
    const { user, b, calls, buildNow } = await buildPage();
    // The event socket isn't open: the page polls the status until it shows the build's end.
    await user.click(buildNow);
    b.finish();
    expect(await within(await screen.findByLabelText("Build progress", undefined, T)).findByText("Finished in 2 s", undefined, { timeout: 6000 })).toBeInTheDocument();
    const reads = () => calls.filter((c) => c.method === "GET" && c.path === "/bundles/block-common/status").length;
    await sleep(500);
    const before = reads();
    await sleep(3500);
    expect(reads()).toBe(before);
  }, 20000);

  it("doesn't poll while the event socket is open", async () => {
    const { user, calls, buildNow } = await buildPage();
    openSocket();
    await user.click(buildNow);
    act(() => socket().emit(job("bundle_build", "block-common", "start")));
    expect(await within(await screen.findByLabelText("Build progress", undefined, T)).findByText("Building now", undefined, T)).toBeInTheDocument();
    const reads = () => calls.filter((c) => c.method === "GET" && c.path === "/bundles/block-common/status").length;
    await sleep(500);
    const before = reads();
    await sleep(3500);
    expect(reads()).toBe(before);
  }, 20000);

  it("doesn't take a status read made while the request is unanswered as the build's end", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const b = buildCore(fixtures);
    const { fetchMock } = mockApi(b.routes);
    // The request is held before core takes it: a read meanwhile shows no build (none was asked for yet).
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let held = false;
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "POST" && !held) {
        held = true;
        await gate;
      }
      return fetchMock(req);
    });
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    await waitFor(() => expect(held).toBe(true), T);
    const progress = await screen.findByLabelText("Build progress", undefined, T);
    act(() => socket().emit(job("feed_ingest", "other", "end", { dropped: 1 })));
    await sleep(300);
    expect(within(progress).getByText("Waiting for its turn")).toBeInTheDocument();
    await act(async () => release());
    await sleep(300);
    expect(within(screen.getByLabelText("Build progress")).getByText("Waiting for its turn")).toBeInTheDocument();
    vi.stubGlobal("fetch", fetchMock);
  }, 20000);

  it("shows no progress for a request core refused", async () => {
    const user = userEvent.setup();
    mockApi([{ method: "POST", path: "/bundles/block-common/build", status: 503, body: { error: { code: "busy", message: "the heavy lane is full" } } }]);
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    expect(await screen.findByText(/the heavy lane is full/, undefined, T)).toBeInTheDocument();
    act(() => socket().emit(job("bundle_build", "block-common", "start")));
    await sleep(200);
    expect(screen.queryByLabelText("Build progress")).toBeNull();
  }, 20000);
});
