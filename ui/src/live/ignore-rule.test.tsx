// Ignoring a provider's rule from a blocked query and from a feed's records.
import { onlineManager } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { BundleDef, EntryView, FeedDef, IgnorePreview } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import { LiveIgnoreRule } from "./ignore-rule";
import { LiveProvider } from "./provider";

const feeds: FeedDef[] = [
  { id: "ads", name: "Ad list", format: "adblock", enabled: true, provider: "http" },
  { id: "hosts", name: "Hosts list", format: "hosts", enabled: true, provider: "http" },
  { id: "manual-ignore", name: "Manual ignore", format: "adblock", enabled: true },
];
const bundles: BundleDef[] = [
  { id: "block-common", name: "Common blocks", purpose: "block", feeds: [{ feed: "ads" }] },
  { id: "ignore-common", name: "Common ignores", purpose: "ignore", feeds: [{ feed: "manual-ignore" }] },
];
const list = (items: unknown[]) => ({ items, next_cursor: null });
const preview = (over: Partial<IgnorePreview> = {}): IgnorePreview => ({
  target: "github.com", entry: "github.com", subdomains: true, save_to: "manual-ignore", exists: false, reason: null,
  bundles: 3, rules: 2, feeds: 2, more: false, blocked_by: null, ...over,
});

function show(body: unknown) {
  const api = mockApi([
    { path: "/feeds", body: list(feeds) },
    { path: "/bundles", body: list(bundles) },
    { path: "/ignore-preview", body },
    { method: "POST", path: "/feeds/manual-ignore/file/lines", body: { changed: true, version: "v2", warnings: [] } },
  ]);
  render(
    <LiveProvider queryClient={makeQueryClient({ retry: false })}>
      <LiveIgnoreRule feed="ads" rule="||github.com^" bundle="block-common" name="api.github.com" />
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
    expect(screen.getByText("Subdomains keep their own rules · Permanent")).toBeInTheDocument();
    expect(fact("Save to")).toHaveTextContent("Manual ignore");
    expect(fact("Skips")).toHaveTextContent("2 rules in 2 feeds");
    expect(fact("Applies to")).toHaveTextContent("3 block bundles");
    expect(screen.queryByText("It stays blocked")).toBeNull();
    fireEvent.change(screen.getByLabelText("Comment (optional)"), { target: { value: "Breaks git" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Ignore rule" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Ignore rule" }));
    await waitFor(() => expect(api.calls.find((c) => c.method === "POST")?.body).toEqual({ lines: ["github.com  # Breaks git"] }));
  });

  it("says only Permanent for a rule without the names below, and counts one of each", async () => {
    await openCard(preview({ target: "203.0.113.0/24", entry: "203.0.113.0/24", subdomains: false, rules: 1, feeds: 1, bundles: 1, more: true }));
    expect(screen.getByText("Permanent")).toBeInTheDocument();
    expect(fact("Skips")).toHaveTextContent("At least 1 rule in 1 feed");
    expect(fact("Applies to")).toHaveTextContent("1 block bundle");
  });

  it("warns when another rule still blocks the name", async () => {
    await openCard(preview({ blocked_by: { feed: "hosts", rule: "0.0.0.0 api.github.com", line: 7, bundle: "block-common" } }));
    expect(screen.getByText("It stays blocked").closest(".note")).toHaveTextContent("0.0.0.0 api.github.com in Hosts list also blocks this name.");
    await waitFor(() => expect(screen.getByRole("button", { name: "Ignore rule" })).toBeEnabled());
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
    expect(screen.getByText("Subdomains keep their own rules · Permanent")).toBeInTheDocument();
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
      await screen.findByText("Subdomains keep their own rules · Permanent");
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
      entry({ raw: "github.com  # Breaks git", source: "manual", ignores: true }),
      entry({ id: 2, key: "com.example", raw: "||example.com^$dnstype=A", source: "manual", ignores: false }),
    ]);
    expect(await screen.findByRole("button", { name: /^\|\|example\.com\^\$dnstype=A\s*no effect/ })).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: /^github\.comignore/ }));
    expect(screen.getByText("Type · Effect").closest("div")).toHaveTextContent("dns · ignore");
    expect(screen.getByText("Breaks git")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Ignore this rule…" })).toBeNull();
  });
});

const asked = (calls: Call[]) => calls.filter((c) => c.path === "/ignore-preview").map((c) => Object.fromEntries(c.query));
