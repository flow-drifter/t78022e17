// A query record against today's configuration (features/queries/context.tsx; DESIGN §6.11):
// what is known to have changed since. Core doesn't serve it (API-NEEDS A-17), so the panels say
// what they compare with and never that the decision would differ.
import { describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { recordDetail, recordId } from "@/test/core-w5";
import fixtures from "@/test/fixtures/core.json";
import type { ConfigChange, LookupProviderDef, ProfileDef } from "@/api/types";
import { bundlesOfProfile, profileChangesSince, versionAgainstHead } from "./context";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;
const page = (items: unknown[]) => ({ items, next_cursor: null });
const record = recordDetail(2) as { ts: string; source_addr: string; device: string; profile: string; versions: { bundles: Record<string, string> } };
// The record's profile exists and admits everyone: the edge passes over a profile that does not exist.
const stock = (fixtures as unknown as Record<string, { items: Rec[] }>)["/profiles"]!.items[0]!;
const panel = async (title: string) => (await screen.findByRole("heading", { name: title }, T)).closest("section") as HTMLElement;

describe("a recorded bundle version against core's built head (unit)", () => {
  const head = "53ebb2eb25f7504f" + "0".repeat(48);

  it("the record holds the first 16 digits of the head the edge had", () => {
    expect(versionAgainstHead("53ebb2eb25f7504f", { head })).toBe("same");
    expect(versionAgainstHead("53EBB2EB25F7504F", { head })).toBe("same");
  });

  it("a different head is 'built again since' only when core built it after the request; built before, the edge was behind", () => {
    const asked = "2026-11-25T02:00:00Z";
    expect(versionAgainstHead("0000000000000000", { head, built_at: "2026-11-25T03:00:00Z" }, asked)).toBe("built_again");
    // A staged rollout or an offline edge: core had this head before the request, the edge did not yet.
    expect(versionAgainstHead("0000000000000000", { head, built_at: "2026-11-25T01:00:00Z" }, asked)).toBe("edge_behind");
    // Without a build time it is only known that they differ.
    expect(versionAgainstHead("0000000000000000", { head }, asked)).toBe("differs");
    expect(versionAgainstHead("0000000000000000", { head, built_at: "2026-11-25T03:00:00Z" })).toBe("differs");
  });

  it("a profile's bundles are its allow, block and trial bundles and those its lookups' scopes name", () => {
    const profile = { id: "kids", allow: ["allow-common"], block: ["block-common", "block-kids"], trial_bundles: ["trial"], lookup_providers: [{ provider: "q9", timing: "before_answer", exclude_bundles: ["never-ask"] }] } as unknown as ProfileDef;
    const providers = [{ id: "q9", scope: { include_bundles: ["ask-about"], exclude_bundles: ["bank"] } }] as unknown as LookupProviderDef[];
    expect([...bundlesOfProfile(profile, providers)].sort()).toEqual(["allow-common", "ask-about", "bank", "block-common", "block-kids", "never-ask", "trial"]);
    expect([...bundlesOfProfile({ id: "bare" }, [])]).toEqual([]);
  });

  it("is not known without a built head or a recorded version, and says a switch of versions as that", () => {
    expect(versionAgainstHead("53ebb2eb25f7504f", { head: null })).toBe("unknown");
    expect(versionAgainstHead("53ebb2eb25f7504f", undefined)).toBe("unknown");
    expect(versionAgainstHead("", { head })).toBe("unknown");
    expect(versionAgainstHead(null, { head })).toBe("unknown");
    expect(versionAgainstHead({ base: "a", delta: "b" }, { head })).toBe("mid_activation");
  });
});

describe("a profile's changes since a record (unit)", () => {
  const change = (id: number, at: string, entity = "profile", entity_id = "kids") => ({ id, at, entity, entity_id }) as unknown as ConfigChange;
  // Newest first, as core lists them.
  const rows = [change(4, "2026-11-25T04:00:00Z"), change(3, "2026-11-25T03:00:00Z", "feed", "ads"), change(2, "2026-11-25T02:00:00Z", "profile", "other"), change(1, "2026-11-25T01:00:00Z")];

  it("takes the profile's own rows newer than the record", () => {
    expect(profileChangesSince(rows, "kids", "2026-11-25T01:30:00Z").rows.map((c) => c.id)).toEqual([4]);
    expect(profileChangesSince(rows, "kids", "2026-11-25T00:30:00Z").rows.map((c) => c.id)).toEqual([4, 1]);
    expect(profileChangesSince(rows, "kids", "2026-11-25T05:00:00Z").rows).toEqual([]);
  });

  it("says 'not changed since' only when the rows read go back past the record", () => {
    expect(profileChangesSince(rows, "nobody", "2026-11-25T01:30:00Z")).toMatchObject({ rows: [], covers: true, reachesBack: "2026-11-25T01:00:00Z" });
    expect(profileChangesSince(rows, "nobody", "2026-11-25T00:30:00Z")).toMatchObject({ rows: [], covers: false, reachesBack: "2026-11-25T01:00:00Z" });
    expect(profileChangesSince([], "kids", "2026-11-25T00:30:00Z")).toEqual({ rows: [], covers: false, reachesBack: null });
  });
});

describe("the record's page", () => {
  it("explains the recorded UniFi assignment without reselecting from current client rules", async () => {
    const body = { ...recordDetail(2), assignment: "original-revision", ctags: [], network: "lab", selected: "group_profile", mac: "02:00:00:00:00:01" };
    mockApi([{ path: `/logs/${recordId(2)}`, body }]);
    renderApp(`/queries/${recordId(2)}`);
    const why = await panel("DNS assignment at query time");
    expect(why).toHaveTextContent("original-revision");
    expect(why).toHaveTextContent("Client group");
    expect(why).toHaveTextContent("lab");
    expect(why).toHaveTextContent(body.mac);
  });

  it("keeps a missing policy revision explicit on refusal", async () => {
    const body = { ...recordDetail(2), assignment: null, ctags: [], refusal: "assignment_missing", decision: "refused", mac: null, network: null };
    mockApi([{ path: `/logs/${recordId(2)}`, body }]);
    renderApp(`/queries/${recordId(2)}`);
    const why = await panel("DNS assignment at query time");
    expect(why).toHaveTextContent("No verified assignment");
    expect(why).toHaveTextContent("Unavailable");
    expect(why).not.toHaveTextContent(record.profile);
  });

  it("says what is known to have changed since: core's built versions and the profile's journal, and what it does not cover", async () => {
    const [bundle, version] = Object.entries(record.versions.bundles)[0]!;
    let builtAt = new Date(Date.parse(record.ts) - 60_000).toISOString();
    const status = (head: string) => [{ bundle, head, built_at: builtAt, feed_runs: {}, building: false }];
    const after = new Date(Date.parse(record.ts) + 3_600_000).toISOString();
    const before = new Date(Date.parse(record.ts) - 3_600_000).toISOString();
    const change = (id: number, at: string, entity_id: string): Rec => ({ id, at, entity: "profile", entity_id, diff: { op: "update" }, source_ip: "127.0.0.1" });
    let head = version + "0".repeat(48);
    let changes = [change(2, after, record.profile), change(1, before, "other")];
    // The edge held one more bundle than the record's profile uses.
    const detail = { ...(recordDetail(2) as Rec), versions: { ...(recordDetail(2) as { versions: Rec }).versions, bundles: { ...record.versions.bundles, "someone-elses": "1111111111111111" } } };
    const routes = [
      { method: "GET", path: `/logs/${recordId(2)}`, body: detail },
      { method: "GET", path: "/profiles", body: page([stock, { ...stock, id: record.profile, name: "Kids", allow: [], block: [bundle], trial_bundles: [], lookup_providers: [] }]) },
      { method: "GET", path: "/bundle-status", body: () => status(head) },
      { method: "GET", path: "/config-changes", body: () => page(changes) },
    ];
    mockApi(routes);
    const app = renderApp(`/queries/${recordId(2)}`);
    let since = await panel("Since then");
    const versions = await within(since).findByRole("list", { name: "Bundle versions since" }, T);
    expect(await within(versions).findByText("Core's built version is still the one this edge used.", undefined, T)).toBeInTheDocument();
    // Only the profile's bundles are compared: the edge holds every bundle of its configuration.
    await within(since).findByText("The bundles this profile uses now, of the 2 the edge held.", undefined, T);
    expect(within(versions).getAllByRole("listitem")).toHaveLength(1);
    expect(within(versions).queryByText("someone-elses")).toBeNull();
    expect(await within(since).findByText(/was changed once since/, undefined, T)).toBeInTheDocument();
    expect(within(since).getByRole("link", { name: "Its history" })).toHaveAttribute("href", expect.stringContaining(`/profiles/${record.profile}`));
    // It never says the decision would differ, and names what it cannot see.
    expect(within(since).getByText(/it does not say whether the decision would differ/)).toBeInTheDocument();
    expect(within(since).getByText(/Not covered: UniFi assignments, which feeds a bundle holds, forward zones and lookup providers\./)).toBeInTheDocument();
    app.unmount();

    // Another head that core had built before the request: the edge was behind, nothing was built since.
    head = "f".repeat(64);
    const behind = renderApp(`/queries/${recordId(2)}`);
    since = await panel("Since then");
    expect(await within(since).findByText("The edge was using an older version than core had built then.", undefined, T)).toBeInTheDocument();
    expect(within(since).queryByText("Core has built it again since.")).toBeNull();
    behind.unmount();

    // Built again since; and the journal rows read do not reach back to the record.
    builtAt = after;
    changes = [change(3, after, "other")];
    renderApp(`/queries/${recordId(2)}`);
    since = await panel("Since then");
    expect(await within(since).findByText("Core has built it again since.", undefined, T)).toBeInTheDocument();
    expect(await within(since).findByText(/is among the changes read \(they reach back to .*, after this request\): older ones are in/, undefined, T)).toBeInTheDocument();
    expect(within(since).getByRole("link", { name: "History" })).toHaveAttribute("href", "/history");
  });
});
