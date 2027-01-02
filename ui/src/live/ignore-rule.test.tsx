// Ignoring a provider's rule from a blocked query and from a feed's records.
import { onlineManager, type QueryClient } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { BundleDef, EntryView, FeedDef, IgnorePreview } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import { LiveIgnoreRule } from "./ignore-rule";
import { LiveProvider } from "./provider";
import type { Go } from "@/shared/routes";

const feeds: FeedDef[] = [
  { id: "ads", name: "Ad list", format: "adblock", enabled: true, provider: "http" },
  { id: "hosts", name: "Hosts list", format: "hosts", enabled: true, provider: "http" },
  { id: "manual-ignore", name: "Manual ignore", format: "adblock", enabled: true },
];
const bundles: BundleDef[] = [
  { id: "block-common", name: "Common blocks", purpose: "block", feeds: [{ feed: "ads" }] },
  { id: "block-kids", name: "Kids blocks", purpose: "block", feeds: [{ feed: "ads" }] },
  { id: "ignore-common", name: "Common ignores", purpose: "ignore", feeds: [{ feed: "manual-ignore" }] },
];
const profiles = [{ id: "home", name: "Home" }, { id: "kids", name: "Kids" }];
const list = (items: unknown[]) => ({ items, next_cursor: null });
const preview = (over: Partial<IgnorePreview> = {}): IgnorePreview => ({
  target: "github.com", entry: "github.com", subdomains: true, save_to: "manual-ignore", exists: false, reason: null,
  bundles: ["block-common", "block-kids"], profiles: ["home", "kids"], rules: 2, feeds: 2, more: false, blocked_by: null, ...over,
});

const go: Go = Object.assign(() => {}, { link: (page: string, id?: string, _search?: string, tab?: string) => ({ href: `/${page}/${id}/${tab}`, onClick: () => {} }), list: () => {} });

function show(body: unknown) {
  const api = mockApi([
    { path: "/feeds", body: list(feeds) },
    { path: "/bundles", body: list(bundles) },
    { path: "/profiles", body: list(profiles) },
    { path: "/ignore-preview", body },
    { method: "POST", path: "/feeds/manual-ignore/file/lines", body: { changed: true, version: "v2", warnings: [] } },
  ]);
  render(
    <LiveProvider queryClient={makeQueryClient({ retry: false })}>
      <LiveIgnoreRule feed="ads" rule="||github.com^" bundle="block-common" name="api.github.com" go={go} />
    </LiveProvider>,
  );
  return api;
}

async function openCard(body: unknown) {
  const api = show(body);
  const button = () => screen.getByRole("button", { name: "Ignore this rule" });
  await waitFor(() => expect(button()).toHaveAttribute("aria-haspopup", "dialog"));
  fireEvent.click(button());
  expect(await screen.findByRole("dialog", { name: "Ignore this rule" })).toBeInTheDocument();
  return api;
}
const fact = (label: string) => screen.getByText(label).closest("div");

describe("the card that ignores a rule", () => {
  it("says what it skips and where it is saved, and saves the entry with its comment", async () => {
    const api = await openCard(preview());
    const asked = api.calls.find((c) => c.path === "/ignore-preview");
    expect(Object.fromEntries(asked?.query ?? [])).toEqual({
      feed: "ads", rule: "||github.com^", bundle: "block-common", name: "api.github.com",
    });
    expect(screen.getByText("Also stops blocking its subdomains, unless they have a rule of their own · Permanent")).toBeInTheDocument();
    expect(fact("Save to")).toHaveTextContent("Manual ignore");
    expect(fact("Skips")).toHaveTextContent("2 rules in 2 feeds");
    expect(fact("Applies to")).toHaveTextContent("Common blocks, Kids blocks");
    expect(fact("Profiles")).toHaveTextContent("Home, Kids");
    expect(screen.queryByText("It stays blocked")).toBeNull();
    fireEvent.change(screen.getByLabelText("Comment (optional)"), { target: { value: "Breaks git" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Ignore rule" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Ignore rule" }));
    await waitFor(() => expect(api.calls.find((c) => c.method === "POST")?.body).toEqual({ lines: ["github.com  # Breaks git"] }));
    const done = await screen.findByText(/It takes effect with the next build\./);
    expect(done).toHaveTextContent("github.com is in Manual ignore.");
    expect(screen.getByRole("link", { name: "Manual ignore" })).toHaveAttribute("href", "/feeds/manual-ignore/Records");
  });

  it("says only Permanent for a rule without the names below, and counts one of each", async () => {
    await openCard(preview({ target: "203.0.113.0/24", entry: "203.0.113.0/24", subdomains: false, rules: 1, feeds: 1, bundles: ["block-common"], profiles: [], more: true }));
    expect(screen.getByText("Permanent")).toBeInTheDocument();
    expect(fact("Skips")).toHaveTextContent("At least 1 rule in 1 feed");
    expect(fact("Applies to")).toHaveTextContent("Common blocks");
    expect(fact("Profiles")).toHaveTextContent("None");
  });

  it("names the first of many", async () => {
    await openCard(preview({ bundles: Array.from({ length: 1205 }, (_, i) => `b${i}`) }));
    expect(fact("Applies to")).toHaveTextContent("b0, b1, b2, b3, b4 and 1,200 more");
  });

  it("warns when another rule still blocks the name", async () => {
    await openCard(preview({ blocked_by: { feed: "hosts", rule: "0.0.0.0 api.github.com", line: 7, bundle: "block-common", rewrites: false } }));
    expect(screen.getByText("It stays blocked").closest(".note")).toHaveTextContent("0.0.0.0 api.github.com in Hosts list also blocks this name.");
    await waitFor(() => expect(screen.getByRole("button", { name: "Ignore rule" })).toBeEnabled());
  });

  it("tells a rewrite from a block", async () => {
    await openCard(preview({ blocked_by: { feed: "hosts", rule: "||github.com^$dnsrewrite=192.0.2.9", line: 7, bundle: "block-common", rewrites: true } }));
    expect(screen.getByText("It stays rewritten").closest(".note")).toHaveTextContent("in Hosts list also rewrites this name.");
  });

  it("doesn't save what is there already", async () => {
    await openCard(preview({ exists: true }));
    expect(screen.getByText("Already ignored").closest(".note")).toHaveTextContent("github.com is already present in Manual ignore.");
    expect(screen.getByRole("button", { name: "Ignore rule" })).toBeDisabled();
  });
});

describe("the preview behind the card", () => {
  const save = () => screen.getByRole("button", { name: "Ignore rule" });
  /** The card, opened over a preview of before, while the one it asks for is still on its way. */
  async function openOver(before: IgnorePreview) {
    let answer: (body: unknown) => void = () => {};
    const next = new Promise((resolve) => (answer = resolve));
    let first = true;
    const api = await openCard(() => {
      const body = first ? before : next;
      first = false;
      return body;
    });
    expect(screen.getByText("Also stops blocking its subdomains, unless they have a rule of their own · Permanent")).toBeInTheDocument();
    expect(save()).toBeDisabled();
    return { api, answer: (body: unknown) => answer(body) };
  }

  it("is asked for again, and nothing is saved by the one of before", async () => {
    const { answer } = await openOver(preview());
    answer(preview({ rules: 7 }));
    await waitFor(() => expect(fact("Skips")).toHaveTextContent("7 rules"));
    expect(save()).toBeEnabled();
  });

  it("is waited for while the browser is offline", async () => {
    show(preview());
    const button = () => screen.getByRole("button", { name: "Ignore this rule" });
    await waitFor(() => expect(button()).toHaveAttribute("aria-haspopup", "dialog"));
    onlineManager.setOnline(false);
    try {
      fireEvent.click(button());
      await screen.findByText("Also stops blocking its subdomains, unless they have a rule of their own · Permanent");
      expect(save()).toBeDisabled();
    } finally {
      onlineManager.setOnline(true);
    }
    await waitFor(() => expect(save()).toBeEnabled());
  });

  it("stops the save and says why when it fails", async () => {
    const { api, answer } = await openOver(preview());
    answer(reply(500, { error: { code: "internal", message: "no database" } }));
    const note = (await screen.findByText("This rule can't be ignored now")).closest(".note");
    expect(note).toHaveTextContent("Could not check this rule: no database");
    expect(save()).toBeDisabled();
    fireEvent.click(save());
    expect(api.calls.some((c) => c.method === "POST")).toBe(false);
  });
});

describe("a rule that can't be ignored", () => {
  it.each([
    ["manual_rule", /in Ad list, a manual feed\. Edit or remove it there/],
    ["pattern", /wildcard or regular expression/],
    ["not_a_block", /doesn't block/],
    ["gone", /No block bundle has this rule now/],
    ["no_ignore_bundle", /Common blocks has no ignore bundle/],
    ["no_manual_feed", /no manual feed to save this in/],
  ] as const)("says why: %s", async (reason, text) => {
    show(preview({ target: null, entry: null, save_to: null, reason }));
    await waitFor(() => expectHint(text));
  });

  it("says that it could not be checked", async () => {
    show(() => reply(500, { error: { code: "internal", message: "no database" } }));
    await waitFor(() => expectHint(/Could not check this rule: no database/));
  });
});

function expectHint(text: RegExp) {
  const button = screen.getByRole("button", { name: "Ignore this rule" });
  expect(button).toHaveAttribute("aria-disabled", "true");
  act(() => {
    button.blur();
    button.focus();
  });
  expect(screen.getByRole("tooltip")).toHaveTextContent(text);
}

describe("a feed's records", () => {
  const entry = (over: Partial<EntryView>): EntryView => ({
    id: 1, rule_type: "dns", key: "com.github", kind: "suffix", flags: 0, raw: "||github.com^", first_run: 1, effect: "block", disabled: false,
    source: "provider", permanent_allow_eligible: false, first_seen_at: "2026-12-30T10:00:00Z", last_seen_at: "2026-12-30T10:00:00Z", ...over,
  });
  function open(feed: string, items: EntryView[]) {
    const api = mockApi([
      { path: "/feeds", body: list(feeds) },
      { path: "/bundles", body: list(bundles) },
      { path: `/feeds/${feed}/entries`, body: list(items) },
      { path: "/ignore-preview", body: preview() },
    ]);
    window.history.replaceState(null, "", `/feeds/${feed}/records`);
    render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
    return api;
  }

  it("offer it on a provider's block rule alone", async () => {
    const api = open("ads", [entry({}), entry({ id: 2, key: "com.good", raw: "@@||good.com^", effect: "allow" })]);
    fireEvent.click(await screen.findByRole("button", { name: /good\.com/ }));
    expect(screen.queryByRole("button", { name: "Ignore this rule…" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /github\.com/ }));
    expect(screen.getByRole("button", { name: "Ignore this rule…" })).toBeInTheDocument();
    await waitFor(() => expect(asked(api.calls)).toEqual([{ feed: "ads", rule: "||github.com^" }]));
  });

  it("show what an ignore bundle's feed holds as ignored, not blocked, and what has no effect", async () => {
    open("manual-ignore", [
      entry({ raw: "github.com  # Breaks git", rule: "github.com", source: "manual", ignores: true }),
      entry({ id: 2, key: "com.example", raw: "||example.com^$dnstype=A", source: "manual", ignores: false }),
    ]);
    expect(await screen.findByRole("button", { name: "||example.com^$dnstype=A" })).toBeInTheDocument();
    expect(screen.getByRole("cell", { name: "no effect" })).toBeInTheDocument();
    expect(screen.getByRole("cell", { name: "ignore" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^github\.com/ }));
    expect(screen.getByText("Breaks git")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Ignore this rule…" })).toBeNull();
  });
});

describe("an alert about a blocked name", () => {
  const RECORD = "2026-12-30T10:00:00.000000Z~e1~b1~7";
  const details = { profile: "home", record: RECORD, name: "www.shop.example", domain: "shop.example" };
  const answer = { stage: "cname", value: "cdn.ads.example" };

  /** Opens the alert over the query that it recorded, which `record` gives, or not. */
  let client: QueryClient;
  function open(kind: string, more: object, record: object | ((call: Call) => unknown) | undefined, latest: () => object = () => ({ ...details, ...more })) {
    const alert = {
      id: 7, kind, dedupe_key: "k", title: "A name was blocked", type: kind === "category_blocked" ? "security" : "operational",
      area: kind === "category_blocked" ? "traffic" : "lists", severity: "warning", state: "open", edge: "e1", bundle: null, feed: null, feed_provider: null,
      first_seen: "2026-12-30T10:00:00Z", last_seen: "2026-12-30T10:00:00Z", count: 1, resolved_by_hand: false, details: { ...details, ...more },
    };
    const api = mockApi([
      { path: "/alerts", body: list([alert]) },
      { path: "/alerts/7", body: () => ({ alert: { ...alert, details: latest() }, history: [], history_dropped: 0 }) },
      { path: "/feeds", body: list(feeds) },
      { path: "/bundles", body: list(bundles) },
      { path: "/profiles", body: list([{ id: "home", name: "Home", block: ["block-common"], allow: [] }]) },
      { path: "/ignore-preview", body: preview() },
      { method: "POST", path: "/feeds/manual-ignore/file/lines", body: { changed: true, version: "v2", warnings: [] } },
      { path: /^\/logs\/[^/]+$/, refuses: true, body: (call: Call) => (typeof record === "function" ? (record as (call: Call) => unknown)(call) : record) ?? reply(404, { error: { code: "not_found", message: "no such record" } }) },
    ]);
    window.history.replaceState(null, "", "/alerts/7");
    client = makeQueryClient({ retry: false });
    render(<LiveApp queryClient={client} />);
    return api;
  }
  const query = (stage: string, value: string | null, over: object = {}) => ({
    id: RECORD, ts: "2026-12-30T10:00:00Z", edge: "e1", profile: "home", qname: "www.shop.example", qtype: "HTTPS", decision: "block", source_addr: "192.0.2.20",
    reason: { kind: "subs", step: 5, bundle: "block-common", stage, value },
    attribution: { matches: [
      { bundle: "block-common", feed: "hosts", text: "0.0.0.0 cdn.ads.example", role: "also_matched", rule_type: "dns", stage, value, line: 1, format: "hosts" },
      { bundle: "block-common", feed: "ads", text: "||ads.example^", role: "decisive", rule_type: "dns", stage, value, line: 4, format: "adblock" },
    ] },
    ...over,
  });
  const from = { feed: "ads", rule: "||ads.example^", bundle: "block-common", profile: "home", source_addr: "192.0.2.20" };
  const feedsOf = { feeds: [{ feed: "hosts", category: "security" }, { feed: "ads", category: "security" }] };

  it.each([
    ["category_blocked", { ...feedsOf, ...answer }, "cname", "cdn.ads.example", "CNAME"],
    ["category_blocked", feedsOf, "answer_ip", "192.0.2.9", "A"],
    // An IPv4-mapped address of an AAAA record is logged as IPv4.
    ["category_blocked", feedsOf, "answer_ip", "192.0.2.9", "AAAA", "AAAA"],
    ["category_blocked", feedsOf, "answer_ip", "2001:db8::9", "AAAA"],
    ["category_blocked", feedsOf, "svcb", "svc.ads.example", "HTTPS"],
    // Its own text of the rule is cut, and the first queries were other ones.
    ["possible_overblock", { cause: "answer_policy", hop: answer, block: { text: "||ads.exam", line: 4 }, examples: [{ record: "other", name: "first.example" }] }, "cname", "cdn.ads.example", "CNAME"],
  ])("%s ignores the rule that decided its query (%#)", async (kind, more, stage, value, qtype, askedFor = "HTTPS") => {
    const api = open(kind, more, query(stage, value, { qtype: askedFor }));
    await waitFor(() => expect(asked(api.calls)).toEqual([{ ...from, name: value, qtype, answer: "true", value_type: stage === "answer_ip" ? "address" : "name" }]));
    expect(api.calls.filter((c) => c.path.startsWith("/logs/")).map((c) => decodeURIComponent(c.path))).toContain(`/logs/${RECORD}`);
    await waitFor(() => expect(screen.getByRole("button", { name: "Ignore this rule" })).toHaveAttribute("aria-haspopup", "dialog"));
    expect(screen.getByRole("button", { name: "Allow permanently" })).toBeInTheDocument();
  });

  it("asks for the name itself when that was blocked", async () => {
    const api = open("category_blocked", feedsOf, query("query", null));
    await waitFor(() => expect(asked(api.calls)).toEqual([{ ...from, name: "www.shop.example", qtype: "HTTPS" }]));
  });

  it.each([
    ["was not read back", query("query", null, { attribution: null })],
    ["was replayed otherwise", query("query", null, { attribution: { self_check: "mismatch", matches: [{ bundle: "block-common", feed: "ads", text: "||ads.example^", role: "decisive" }] } })],
    ["was decided by another bundle", query("query", null, { attribution: { self_check: "unverified", matches: [{ bundle: "block-kids", feed: "ads", text: "||ads.example^", role: "decisive" }] } })],
    ["is gone", undefined],
  ])("says so when the rule isn't known, as its query %s", async (_why, record) => {
    const api = open("category_blocked", feedsOf, record);
    await waitFor(() => expectHint(/The rule that decided this query isn't known/));
    expect(asked(api.calls)).toEqual([]);
  });

  it("follows a new hit, but not under an open dialog or over what was saved", async () => {
    const hits = { details: { ...details, ...feedsOf } };
    const api = open("category_blocked", hits.details, ({ path }: Call) => query("cname", `${decodeURIComponent(path).slice(6, 8)}.ads.example`, { id: decodeURIComponent(path).slice(6) }), () => hits.details);
    const button = () => screen.getByRole("button", { name: "Ignore this rule" });
    const lastAsked = () => asked(api.calls).at(-1)?.name;
    const hit = async (record: string) => {
      hits.details = { ...hits.details, record };
      const reads = () => api.calls.filter((c) => c.path === "/alerts/7").length;
      const before = reads();
      await act(() => client.invalidateQueries({ queryKey: ["alerts"] }));
      await waitFor(() => expect(reads()).toBeGreaterThan(before));
    };
    await waitFor(() => expect(lastAsked()).toBe("20.ads.example"));
    await hit("a1");
    await waitFor(() => expect(lastAsked()).toBe("a1.ads.example"));
    await waitFor(() => expect(button()).toHaveAttribute("aria-haspopup", "dialog"));

    fireEvent.click(button());
    fireEvent.change(await screen.findByLabelText("Comment (optional)"), { target: { value: "Breaks the shop" } });
    await hit("b2");
    expect(screen.getByLabelText("Comment (optional)")).toHaveValue("Breaks the shop");
    await waitFor(() => expect(screen.getByRole("button", { name: "Ignore rule" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Ignore rule" }));
    expect(await screen.findByText(/takes effect with the next build/)).toBeInTheDocument();
    await hit("c3");
    expect(screen.getByText(/takes effect with the next build/)).toBeInTheDocument();
    expect(asked(api.calls).map((q) => q.name)).not.toContain("b2.ads.example");
  });

  it("says when the query can't be read", async () => {
    open("category_blocked", feedsOf, reply(503, { error: { code: "unavailable", message: "busy" } }) as object);
    await waitFor(() => expectHint(/Could not check this rule: busy/));
  });

  describe("that doesn't name its latest query", () => {
    const first = [{ record: "r1", at: "2026-12-30T09:00:00Z", value: "cdn.ads.example" }, { record: "r2", at: "2026-12-30T10:00:00Z", value: "cdn.ads.example" }];
    const old = { record: undefined, hop: answer, examples: first };

    it("takes the first query that is its last hit", async () => {
      const api = open("possible_overblock", { ...old, last_hit_at: first[1]?.at }, query("cname", "cdn.ads.example"));
      await waitFor(() => expect(asked(api.calls)).toHaveLength(1));
      expect(api.calls.filter((c) => c.path.startsWith("/logs/")).map((c) => c.path)).toEqual(["/logs/r2"]);
    });

    it("says so when none of them is", async () => {
      const api = open("possible_overblock", { ...old, last_hit_at: "2026-12-30T11:00:00Z" }, query("cname", "cdn.ads.example"));
      await waitFor(() => expectHint(/The rule that decided this query isn't known/));
      expect(asked(api.calls)).toEqual([]);
    });
  });

  it("offers nothing for a block by a lookup provider", async () => {
    open("category_blocked", { providers: [{ provider: "risk", category: "security" }] }, query("query", null, { reason: { kind: "lookup", step: 4 } }));
    expect(await screen.findByRole("button", { name: "Allow permanently" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Ignore this rule" })).toBeNull();
  });
});

const asked = (calls: Call[]) => calls.filter((c) => c.path === "/ignore-preview").map((c) => Object.fromEntries(c.query));
