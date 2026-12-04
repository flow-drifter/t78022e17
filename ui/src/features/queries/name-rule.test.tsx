// "Allow permanently" and "Block this name" from a query record (journey 1; DESIGN §6.9): the
// rule, the list it goes to, and the profiles it reaches, named before it is added.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, mutations } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { recordDetail, recordId } from "@/test/core-w5";
import { qk } from "@/api/queries";
import type { BundleDef, ProfileDef } from "@/api/types";
import { ruleReach } from "./name-rule";

const T = { timeout: 8000 };
const bundle = (id: string, purpose: string, feeds: string[]) => ({ id, purpose, feeds: feeds.map((feed) => ({ feed })) }) as unknown as BundleDef;
const profile = (id: string, allow: string[], block: string[]) => ({ id, name: id, allow, block }) as unknown as ProfileDef;

describe("whom a rule added to a manual list reaches (unit)", () => {
  const bundles = [bundle("allow-common", "allow", ["manual-allow"]), bundle("block-common", "block", ["manual-block", "manual-allow"]), bundle("scope", "lookup_scope", ["manual-allow"]), bundle("allow-kids", "allow", ["manual-allow", "other"])];
  const profiles = [profile("default", ["allow-common"], ["block-common"]), profile("kids", ["allow-kids", "allow-common"], []), profile("guests", [], ["block-common"])];

  it("an allow rule reaches the profiles that use a bundle holding the list as an allow list, each named once", () => {
    const r = ruleReach("allow", "manual-allow", bundles, profiles);
    expect(r.bundles.map((b) => b.id)).toEqual(["allow-common", "allow-kids"]);
    // Each profile once, through the first of its allow bundles that holds the list.
    expect(r.profiles.map((p) => `${p.profile.id} via ${p.bundle}`)).toEqual(["default via allow-common", "kids via allow-kids"]);
  });

  it("says what the same line does in a bundle of another kind: an exception for that block bundle only", () => {
    const r = ruleReach("allow", "manual-allow", bundles, profiles);
    expect(r.elsewhere.map((e) => e.bundle.id)).toEqual(["block-common", "scope"]);
    expect(r.elsewhere[0]!.what).toBe("the line is an exception there: it passes the name over this block bundle only");
    expect(r.elsewhere[0]!.profiles.map((p) => p.id)).toEqual(["default", "guests"]);
    expect(r.elsewhere[1]!.what).toMatch(/a lookup's scope, or its findings/);
    expect(r.elsewhere[1]!.profiles).toEqual([]);
  });

  it("a block rule reaches the profiles that block with a bundle holding the list; an allow bundle ignores it", () => {
    const r = ruleReach("block", "manual-block", [...bundles, bundle("allow-odd", "allow", ["manual-block"])], profiles);
    expect(r.profiles.map((p) => p.profile.id)).toEqual(["default", "guests"]);
    expect(r.elsewhere.map((e) => e.what)).toEqual(["a block line does nothing in an allow bundle"]);
  });

  it("a list in no bundle of the rule's kind reaches nobody", () => {
    expect(ruleReach("block", "manual-allow", [bundle("allow-common", "allow", ["manual-allow"])], profiles).profiles).toEqual([]);
    expect(ruleReach("allow", "unused", bundles, profiles)).toEqual({ bundles: [], profiles: [], elsewhere: [] });
  });
});

describe("a rule from a query record", () => {
  it("a blocked record offers Allow permanently, names the profiles it changes, and says what was added", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "POST", path: "/feeds/manual-allow/file/lines", body: { version: "x", changed: true } }]);
    const { queryClient } = renderApp(`/queries/${recordId(2)}`);
    const actions = await screen.findByRole("group", { name: "Actions for this name" }, T);
    // What fits the decision: a blocked name can be allowed, not blocked again.
    expect(within(actions).queryByRole("button", { name: "Block this name" })).toBeNull();
    queryClient.setQueryData(qk.manualFile("manual-allow"), { version: "a", content: "", saved_at: "2026-11-23T10:00:00Z", size: 0 });
    await user.click(within(actions).getByRole("button", { name: "Allow permanently" }));
    const dialog = await screen.findByRole("dialog", { name: "Allow ads.example permanently?" }, T);
    expect(within(dialog).getByText("@@||ads.example^")).toBeInTheDocument();
    // The captured core: manual-allow is in the allow bundle allow-common, which the profile Default uses.
    const who = await within(dialog).findByRole("list", { name: "Affected profiles" }, T);
    expect(within(who).getAllByRole("listitem")).toHaveLength(1);
    expect(within(who).getByRole("link", { name: "Default" })).toHaveAttribute("href", "/profiles/default");
    expect(within(who).getByText("allow-common")).toBeInTheDocument();
    expect(within(dialog).getByText(/It takes effect when the bundle has been built and each edge has applied the new version/)).toBeInTheDocument();
    // Nothing is sent before the reader confirms.
    expect(mutations(calls)).toHaveLength(0);
    await user.click(within(dialog).getByRole("button", { name: "Add the allow rule" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "POST", path: "/feeds/manual-allow/file/lines", body: { lines: ["@@||ads.example^"] } });
    // The page says what was done, and that it is not in force yet.
    expect(await screen.findByText("Added @@||ads.example^ to the list manual-allow. It reaches the profile Default once the bundle is built and each edge has applied it.", undefined, T)).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(queryClient.getQueryState(qk.manualFile("manual-allow"))?.isInvalidated).toBe(true);
  });

  it("an answered record offers Block this name, not an allow; the dialog says when no profile is reached", async () => {
    const user = userEvent.setup();
    const none = { items: [], next_cursor: null };
    mockApi([{ method: "GET", path: "/profiles", body: none }]);
    expect(recordDetail(3).decision).toBe("allow");
    renderApp(`/queries/${recordId(3)}`);
    const actions = await screen.findByRole("group", { name: "Actions for this name" }, T);
    expect(within(actions).queryByRole("button", { name: "Allow permanently" })).toBeNull();
    await user.click(within(actions).getByRole("button", { name: "Block this name" }));
    const dialog = await screen.findByRole("dialog", undefined, T);
    expect(await within(dialog).findByText(/No profile uses .* as a block list: the rule changes nothing for any device yet\./, undefined, T)).toBeInTheDocument();
  });

  it("says it is not known who a rule changes when the profiles cannot be read", async () => {
    const user = userEvent.setup();
    mockApi([{ method: "GET", path: "/bundles", status: 500, body: { error: { code: "internal", message: "no" } } }]);
    renderApp(`/queries/${recordId(2)}`);
    await user.click(await screen.findByRole("button", { name: "Allow permanently" }, T));
    const dialog = await screen.findByRole("dialog", undefined, T);
    expect(await within(dialog).findByText("The profiles and bundles could not be read, so it is not known who this changes.", undefined, T)).toBeInTheDocument();
  });

  it("links a record to Check a name with its name and profile", async () => {
    mockApi();
    renderApp(`/queries/${recordId(2)}`);
    const link = await screen.findByRole("link", { name: "Check against today's lists" }, T);
    expect(link.getAttribute("href")).toMatch(/^\/check\?/);
    expect(link.getAttribute("href")).toContain("name=ads.example");
    expect(link.getAttribute("href")).toContain("profile=p1");
  });
});
