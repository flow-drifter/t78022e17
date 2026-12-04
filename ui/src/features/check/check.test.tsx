// Check a name (features/check): what a profile's lists say about a name today, as one statement
// about the lists and then step by step. Until core previews a request (API-NEEDS A-16, #183) the
// page asks each bundle's Explain and composes the answers (preview.test.ts has the case table).
import { describe, expect, it } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { focusManager } from "@tanstack/react-query";
import fixtures from "@/test/fixtures/core.json";
import { mockApi, type Call, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;
const explains = (calls: Call[]) => calls.filter((c) => c.method === "GET" && /^\/bundles\/[^/]+\/explain$/.test(c.path));

/** Explain routes for the captured core's Default profile: allow-common, then block-common. */
function explainRoutes(answers: Record<string, Rec | number>): Route[] {
  return Object.entries(answers).map(([bundle, a]) =>
    typeof a === "number"
      ? { method: "GET", path: `/bundles/${bundle}/explain`, status: a, body: { error: { code: "internal", message: "matcher failed" } } }
      : { method: "GET", path: `/bundles/${bundle}/explain`, body: { bundle, name: "ads.example", step: null, matches: [], feed_runs: {}, ...a } },
  );
}
const stock = (fixtures as unknown as Record<string, { items: Rec[] }>)["/profiles"]!.items[0];
const page = (items: Rec[]) => ({ items, next_cursor: null });
const stepsOf = () => within(screen.getByRole("list", { name: "Steps" })).getAllByRole("listitem").filter((li) => li.hasAttribute("data-step"));
const blocked = {
  "allow-common": { outcome: "none", feed_runs: { "manual-allow": 4 } },
  "block-common": { outcome: "block", feed_runs: { canaries: 1, "manual-block": 7 }, matches: [{ feed: "manual-block", rule: "||ads.example^", line: 3, role: "decisive" }] },
};

describe("Check a name", () => {
  it("is in the sidebar under Investigate, and asks for a name and a profile first", async () => {
    const { calls } = mockApi();
    renderApp("/check");
    expect(await screen.findByRole("heading", { name: "Check a name" }, T)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Check a name" })).toHaveAttribute("href", "/check");
    expect(screen.getByText("Enter a name and choose a profile.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Check" })).toBeDisabled();
    expect(explains(calls)).toHaveLength(0);
  });

  it("says in one statement what the profile's lists do with the name, then each step in the edge's order", async () => {
    const { calls } = mockApi(explainRoutes(blocked));
    renderApp("/check?name=ads.example&profile=default");
    const head = await screen.findByRole("region", { name: "What the lists say" }, T);
    // A statement about the lists, never a decision badge: no device got this reply.
    expect(within(head).getByText("With today's list content, the lists of profile Default block ads.example: block-common matches first (feed manual-block, rule ||ads.example^, line 3).")).toBeInTheDocument();
    expect(within(head).getByText(/Not a reply any device got/)).toBeInTheDocument();
    expect(head).toHaveAttribute("data-decision", "block");
    expect(within(head).queryByText("Blocked")).toBeNull();
    // One bundle at a time, allow bundles first.
    expect(explains(calls).map((c) => c.path)).toEqual(["/bundles/allow-common/explain", "/bundles/block-common/explain"]);
    expect(Object.fromEntries(explains(calls)[0]!.query)).toEqual({ name: "ads.example", qtype: "A" });
    const steps = within(screen.getByRole("list", { name: "Steps" })).getAllByRole("listitem").filter((li) => li.hasAttribute("data-step"));
    expect(steps.map((s) => `${s.getAttribute("data-step")}=${s.getAttribute("data-result")}`)).toEqual(["allow_bundle=passes", "block_bundle=decides"]);
    expect(within(steps[0]!).getByText("No rule matches")).toBeInTheDocument();
    expect(within(steps[1]!).getByText("A block rule matches")).toBeInTheDocument();
    expect(within(steps[1]!).getByRole("link", { name: "manual-block" })).toHaveAttribute("href", "/feeds/manual-block");
    // Explain read the feed runs the bundle was built from.
    expect(within(steps[1]!).getByText("The built version holds this content.")).toBeInTheDocument();
    // What a device's reply can differ by is said, with where a real request's decision is.
    const differ = screen.getByRole("heading", { name: "What a device's reply can differ by" }).closest("section") as HTMLElement;
    expect(within(differ).getByText(/Edges match the bundle versions they have applied/)).toBeInTheDocument();
    expect(within(differ).getByRole("link", { name: "Queries for this name" })).toHaveAttribute("href", expect.stringContaining("name=ads.example"));
  });

  it("says 'no rule', not 'allowed', when nothing matches, with the limit of what Explain reads", async () => {
    mockApi(explainRoutes({ "allow-common": blocked["allow-common"], "block-common": { outcome: "none", feed_runs: { canaries: 1, "manual-block": 8 } } }));
    renderApp("/check?name=ads.example&profile=default");
    const head = await screen.findByRole("region", { name: "What the lists say" }, T);
    expect(within(head).getByText("With today's list content, the lists of profile Default have no rule for ads.example.")).toBeInTheDocument();
    expect(head).toHaveAttribute("data-decision", "none");
    expect(screen.getByText(/Explain reads at most 200,000 pattern rules of a bundle: for a larger bundle “no rule” is not guaranteed\./)).toBeInTheDocument();
    // manual-block ran again since block-common was built.
    expect(screen.getByText("Its feeds changed since the bundle was built: the built version does not hold this content yet.")).toBeInTheDocument();
    expect(screen.getByText(/The built version of block-common does not hold this list content yet/)).toBeInTheDocument();
  });

  it("an allow bundle's match is said as the lists allowing the name, and the block bundle is not consulted", async () => {
    mockApi(explainRoutes({ "allow-common": { outcome: "allow", matches: [{ feed: "manual-allow", rule: "ads.example", line: 1, role: "decisive" }] }, "block-common": { outcome: "block" } }));
    renderApp("/check?name=ads.example&profile=default");
    const head = await screen.findByRole("region", { name: "What the lists say" }, T);
    expect(within(head).getByText(/the lists of profile Default allow ads\.example: allow-common matches \(feed manual-allow, rule ads\.example, line 1\), and allow bundles are checked before block bundles\./)).toBeInTheDocument();
    const steps = within(screen.getByRole("list", { name: "Steps" })).getAllByRole("listitem").filter((li) => li.hasAttribute("data-step"));
    expect(within(steps[1]!).getByText("Not consulted")).toBeInTheDocument();
    expect(within(steps[1]!).getByText("Allow bundles are checked before block bundles.")).toBeInTheDocument();
  });

  it("does not guess past a bundle that could not be checked, and offers to check again", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi(explainRoutes({ "allow-common": 500, "block-common": { outcome: "block" } }));
    renderApp("/check?name=ads.example&profile=default");
    const head = await screen.findByRole("region", { name: "What the lists say" }, T);
    expect(within(head).getByText(/is not known: allow-common could not be checked/)).toBeInTheDocument();
    expect(head).toHaveAttribute("data-decision", "unknown");
    expect(screen.getByText("Could not be checked")).toBeInTheDocument();
    expect(screen.getByText(/matcher failed/)).toBeInTheDocument();
    const before = explains(calls).length;
    await user.click(screen.getByRole("button", { name: "Check again" }));
    await waitFor(() => expect(explains(calls).length).toBe(before + 2), T);
  });

  it("passes the client entry's name and tags, for rules that ask for them", async () => {
    const { calls } = mockApi(explainRoutes(blocked));
    renderApp("/check?name=ads.example&profile=default&client=phone");
    const head = await screen.findByRole("region", { name: "What the lists say" }, T);
    expect(within(head).getByText("phone")).toBeInTheDocument();
    expect(Object.fromEntries(explains(calls)[0]!.query)).toEqual({ name: "ads.example", qtype: "A", client: "phone", tags: "kids" });
  });

  it("refuses an address: lists are checked by the name a device asks for", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi(explainRoutes(blocked));
    renderApp("/check?profile=default");
    const name = await screen.findByRole("textbox", { name: "Name" }, T);
    await user.type(name, "192.0.2.1");
    expect(screen.getByRole("alert")).toHaveTextContent("This is an address. Lists are checked here by the name a device asks for; an address is matched only inside an answer.");
    expect(screen.getByRole("button", { name: "Check" })).toBeDisabled();
    // An address in the URL is not asked about either.
    renderApp("/check?name=192.0.2.1&profile=default");
    await waitFor(() => expect(screen.getAllByText("Enter a name and choose a profile.").length).toBeGreaterThan(0), T);
    expect(explains(calls)).toHaveLength(0);
  });

  it("checks a typed name in the form it has in a request, and keeps it in the URL", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi(explainRoutes(blocked));
    const { router } = renderApp("/check?profile=default");
    await user.type(await screen.findByRole("textbox", { name: "Name" }, T), "Bücher.Example.");
    expect(screen.getByText("xn--bcher-kva.example")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Check" }));
    await screen.findByRole("region", { name: "What the lists say" }, T);
    expect(router.state.location.search).toMatchObject({ name: "xn--bcher-kva.example", profile: "default" });
    expect(explains(calls)[0]!.query.get("name")).toBe("xn--bcher-kva.example");
  });

  it("sends the source address when one is given, and says what does not match without one", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi(explainRoutes(blocked));
    const { router } = renderApp("/check?name=ads.example&profile=default");
    await screen.findByRole("region", { name: "What the lists say" }, T);
    expect(explains(calls)[0]!.query.get("source_addr")).toBeNull();
    expect(screen.getByText("No source address is given: a rule limited to a client's address or address range does not match in this check.")).toBeInTheDocument();
    // What is no address is refused before anything is asked.
    const source = screen.getByRole("textbox", { name: "From the address (optional)" });
    await user.type(source, "192.168.1.500");
    expect(screen.getByRole("alert")).toHaveTextContent("This is not an address.");
    expect(source).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByRole("button", { name: "Check" })).toBeDisabled();
    await user.clear(source);
    await user.type(source, "192.168.1.50");
    const before = explains(calls).length;
    await user.click(screen.getByRole("button", { name: "Check" }));
    await waitFor(() => expect(explains(calls).length).toBe(before + 2), T);
    expect(router.state.location.search).toMatchObject({ name: "ads.example", profile: "default", address: "192.168.1.50" });
    expect(Object.fromEntries(explains(calls)[before]!.query)).toEqual({ name: "ads.example", qtype: "A", source_addr: "192.168.1.50" });
    const head = await screen.findByRole("region", { name: "What the lists say" }, T);
    await waitFor(() => expect(within(head).getByText("192.168.1.50")).toBeInTheDocument(), T);
    await waitFor(() => expect(screen.queryByText(/No source address is given/)).toBeNull(), T);
  });

  it("does not send what is no address from a link", async () => {
    const { calls } = mockApi(explainRoutes(blocked));
    const { router } = renderApp("/check?name=ads.example&profile=default&address=not-an-address");
    await screen.findByRole("region", { name: "What the lists say" }, T);
    expect(explains(calls)[0]!.query.get("source_addr")).toBeNull();
    expect(router.state.location.search.address).toBeUndefined();
  });

  it("asks once per check: coming back to the window does not ask every bundle again", async () => {
    const { calls } = mockApi(explainRoutes(blocked));
    renderApp("/check?name=ads.example&profile=default");
    await screen.findByRole("region", { name: "What the lists say" }, T);
    expect(explains(calls)).toHaveLength(2);
    // The app's query client reads a stale query again on focus; the Explain answers are never stale.
    await act(async () => {
      focusManager.setFocused(false);
      focusManager.setFocused(true);
      await new Promise((r) => setTimeout(r, 100));
    });
    focusManager.setFocused(undefined);
    expect(explains(calls)).toHaveLength(2);
  });

  it("announces the statement when it arrives", async () => {
    mockApi(explainRoutes(blocked));
    renderApp("/check?name=ads.example&profile=default");
    await screen.findByRole("region", { name: "What the lists say" }, T);
    const said = "With today's list content, the lists of profile Default block ads.example: block-common matches first (feed manual-block, rule ||ads.example^, line 3).";
    expect(screen.getAllByRole("status").filter((n) => n.textContent === said)).toHaveLength(1);
  });

  it("a bundle the profile names that no longer exists is skipped, as an edge skips it, and the rest still decides", async () => {
    mockApi([
      { method: "GET", path: "/bundles/allow-common/explain", status: 404, body: { error: { code: "not_found", message: "no such bundle" } } },
      ...explainRoutes({ "block-common": blocked["block-common"] }),
    ]);
    renderApp("/check?name=ads.example&profile=default");
    const head = await screen.findByRole("region", { name: "What the lists say" }, T);
    expect(head).toHaveAttribute("data-decision", "block");
    const steps = stepsOf();
    expect(steps.map((s) => `${s.getAttribute("data-step")}=${s.getAttribute("data-result")}`)).toEqual(["allow_bundle=skipped", "block_bundle=decides"]);
    expect(within(steps[0]!).getByText("This bundle does not exist: an edge skips a bundle it does not hold.")).toBeInTheDocument();
    expect(screen.queryByText("Could not be checked")).toBeNull();
  });

  it("a lookup provider is asked only for the query types of its scope, and one that does not exist is not asked", async () => {
    const profile = {
      ...stock,
      lookup_providers: [
        { provider: "q9", timing: "before_answer", include_bundles: [], exclude_bundles: [] },
        { provider: "removed", timing: "before_answer", include_bundles: [], exclude_bundles: [] },
      ],
    };
    const routes: Route[] = [
      { method: "GET", path: "/profiles", body: page([profile]) },
      { method: "GET", path: "/lookup-providers", body: page([{ id: "q9", name: "Q9", scope: { include_bundles: [], exclude_bundles: [], qtypes: ["A", "AAAA"] } }]) },
      ...explainRoutes({ "allow-common": { outcome: "none" }, "block-common": { outcome: "none" } }),
    ];
    mockApi(routes);
    renderApp("/check?name=ads.example&qtype=TXT&profile=default");
    await screen.findByRole("region", { name: "What the lists say" }, T);
    const lookups = stepsOf().filter((s) => s.getAttribute("data-step") === "lookup");
    expect(lookups.map((s) => s.getAttribute("data-result"))).toEqual(["skipped", "skipped"]);
    expect(within(lookups[0]!).getByText("Not asked for TXT queries: its scope covers A, AAAA. A verdict it already gave for this name can still apply.")).toBeInTheDocument();
    expect(within(lookups[1]!).getByText("This lookup provider does not exist: an edge skips it.")).toBeInTheDocument();
    expect(screen.queryByText(/is asked about this name and can block it/)).toBeNull();
  });

  it("puts a name from a link in the form it has in a request", async () => {
    const { calls } = mockApi(explainRoutes(blocked));
    const { router } = renderApp("/check?name=ADS.Example.&profile=default");
    await screen.findByRole("region", { name: "What the lists say" }, T);
    expect(explains(calls)[0]!.query.get("name")).toBe("ads.example");
    expect(router.state.location.search).toMatchObject({ name: "ads.example" });
    expect(screen.getByRole("textbox", { name: "Name" })).toHaveValue("ads.example");
  });

  it("says when the profile in the link does not exist", async () => {
    mockApi();
    renderApp("/check?name=ads.example&profile=gone");
    expect(await screen.findByText("There is no profile gone.", undefined, T)).toBeInTheDocument();
  });
});
