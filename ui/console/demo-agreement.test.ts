import { EDGE_HOME, KIDS_VIDEO, fullFeed } from "../demo/ids";
// What the demo's figures, checks, alerts and queries say about each other.
import { afterEach, describe, expect, it, vi } from "vitest";
import { nextRuns } from "../src/lib/cron";
import { BUILD_MS } from "../demo/seed";
import { parseList } from "./feed-files";
import { sampleTime, session, type Session } from "./model";
import { CRON_NEVER_RUNS, scheduleProblem } from "./schedule";

afterEach(() => {
  vi.useRealTimers();
});

function start(full = false) {
  vi.useFakeTimers();
  vi.setSystemTime(sampleTime);
  return session(full ? "full" : "basic");
}
const outcome = (demo: Session, bundle: string, qname: string) => demo.explain(bundle, { qname, qtype: "A" }).outcome;
const bundleOf = (demo: Session, id: string) => demo.read().bundles.find((b) => b.id === id)!;

describe("lists and builds", () => {
  it("matches a plain name alone until its feed includes subdomains", () => {
    const demo = start();
    demo.createFeed({ id: "plain", name: "Office plain", format: "plain", enabled: true });
    demo.importRules("plain", parseList("notices.example.org", "plain"), true);
    demo.createBundle({ id: "notices", name: "Notices", purpose: "block", feeds: [{ feed: "plain" }] });
    expect(outcome(demo, "notices", "notices.example.org")).toBe("block");
    expect(outcome(demo, "notices", "news.notices.example.org")).toBe("none");
    demo.editFeed("plain", { format_options: { domains_as: "subdomains" } });
    expect(outcome(demo, "notices", "news.notices.example.org")).toBe("block");
  });

  it.each([false, true])("gives the last build the figures of a build now (full: %s)", (full) => {
    const demo = start(full);
    const before = bundleOf(demo, "allow-common").keys;
    expect(before).toBeGreaterThan(0);
    demo.rebuild("allow-common");
    vi.setSystemTime(sampleTime + BUILD_MS);
    expect(bundleOf(demo, "allow-common").keys).toBe(before);
  });

  it("counts no DNS rules for a source that gives only IP rules", () => {
    const demo = start();
    demo.createBundle({ id: "only-ip", name: "Only IP rules", purpose: "block", feeds: [{ feed: KIDS_VIDEO, rule_types: ["ip"] }] });
    vi.setSystemTime(sampleTime + BUILD_MS);
    expect(bundleOf(demo, "only-ip").keys).toBe(0);
  });

  it("replaces a list's counted records along with its rules, and keeps them when rows are edited", () => {
    const demo = start(true);
    const total = (id: string) => demo.read().feeds.find((f) => f.id === id)!.status.totals.dns;
    const rules = parseList("||new-only.example.org^", "adblock");
    demo.importRules(fullFeed(86), rules, true);
    expect(total(fullFeed(86))).toBe(1);
    const counted = total(fullFeed(87))!;
    demo.importRules(fullFeed(87), rules, true, undefined, true);
    expect(total(fullFeed(87))).toBe(counted + 1);
  });
});

describe("alerts and queries", () => {
  it("records resolving and reopening a Full alert", () => {
    const demo = start(true);
    const key = `blocked_name_reached:${EDGE_HOME}:02:00:00:01:00:01:tracker-001.example.net`;
    const find = () => demo.read().alerts.find((a) => a.dedupe_key === key)!;
    const { id } = find();
    demo.updateAlert(id, "resolve");
    demo.updateAlert(id, "reopen");
    expect(find().history.slice(-2).map((h) => h.change)).toEqual(["resolved", "reopened_by_hand"]);
  });

  it("keeps no evidence from after an alert was resolved, and one query for each feed match", () => {
    const demo = start();
    const { alerts } = demo.read();
    const resolved = alerts.find((a) => a.kind === "category_blocked" && a.state === "resolved")!;
    const { items } = demo.evidence(resolved.id);
    expect(items).toHaveLength(1);
    expect(items.every((q) => Date.parse(q.ts) <= Date.parse(resolved.last_seen))).toBe(true);
    const matched = alerts.find((a) => a.title.startsWith("Kids console got an answer"))!;
    expect(new Set(matched.history.map((h) => (h.detail as { record: string }).record)).size).toBe(2);
  });

  it("answers AAAA queries with IPv6 addresses", () => {
    const answers = start().read().queries.filter((q) => q.qtype === "AAAA").flatMap((q) => q.answers);
    expect(answers.length).toBeGreaterThan(0);
    expect(answers.filter((a) => !a.includes(":"))).toEqual([]);
  });
});

it("refuses a schedule that never runs, as the preview does", () => {
  expect(nextRuns("0 4 31 2 *", 1)).toEqual([]);
  expect(scheduleProblem("0 4 31 2 *")).toBe(CRON_NEVER_RUNS);
  expect(scheduleProblem("0 4 * *")).toMatch(/five-field/);
  expect(scheduleProblem("0 7 29 2 *")).toBeUndefined();
});
