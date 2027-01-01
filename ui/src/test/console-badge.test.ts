/**
 * The status popover that `picket-unifi-guard` adds to the UniFi console. Its script is no part of this app,
 * but here is where a browser's tests run.
 */
import { readFileSync } from "node:fs";
import path from "node:path";
import { runInThisContext } from "node:vm";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

const SCRIPT = readFileSync(
  path.join(import.meta.dirname, "../../../apps/picket-unifi-guard/nginx/console-badge.js"),
  "utf8",
).replace("{{HIDE_REMOTE_ACCESS_NOTICE}}", "false");
const NOW = 1_700_000_000;

const PUBLIC = {
  version: 1,
  status: "ok",
  mode: "enforce",
  checked_at_unix: NOW - 60,
  max_age_secs: 1800,
  healthy: true,
  guard_ok: true,
  guard_state: "Enforcing",
  edge: { installed: true, active: true },
};
const STATUS = {
  ...PUBLIC,
  name: "picket-unifi-guard",
  summary: "egress guard check passed",
  failures: [],
};
const aps = (ok: number, notOk: { name: string; reason: string }[], targets = ok + notOk.length) => ({
  written_at_unix: NOW - 120,
  max_age_secs: 1800,
  targets,
  ok,
  not_ok: notOk,
});

beforeEach(() => {
  vi.useFakeTimers({ now: NOW * 1000 });
  vi.spyOn(Element.prototype, "getBoundingClientRect").mockReturnValue(new DOMRect(0, 0, 1000, 50));
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  document.body.replaceChildren();
  Reflect.deleteProperty(window, "__picketGuardUiLoaded");
});

function serve(status: object | null, nowSecs: number) {
  vi.stubGlobal("fetch", async (file: string) => {
    const body = file === "/picket-guard/status.json" ? status : PUBLIC;
    return body
      ? Response.json(body, {
          headers: { date: new Date(nowSecs * 1000).toUTCString() },
        })
      : new Response(null, { status: 401 });
  });
}

/** The console's page at `url` with the badge on it, its popover open if there is one. */
async function open(status: object | null, url = "/network") {
  window.history.replaceState(null, "", url);
  const portal = document.createElement("div");
  portal.id = "portal-root";
  portal.append(document.createElement("header"), document.createElement("main"));
  document.body.replaceChildren(portal);
  serve(status, NOW);
  runInThisContext(SCRIPT);
  await vi.advanceTimersByTimeAsync(100);
  const root = document.getElementById("picket-guard-ui-host")?.shadowRoot;
  if (!root) throw new Error("the badge isn't there");
  const button = root.querySelector<HTMLButtonElement>(".hdr-btn");
  button?.click();
  await vi.advanceTimersByTimeAsync(100);
  const sections = [...root.querySelectorAll(".pop-sec")];
  const section = (title: string) =>
    sections.find((sec) => sec.querySelector(".pop-sec-head span")?.textContent === title);
  return {
    root,
    head: root.querySelector(".pop-head .status-dot-wrap")?.textContent,
    title: button?.title,
    guard: section("Picket Guard")?.textContent,
    aps: section("Access points"),
    state: section("Access points")?.querySelector(".status-text"),
    lines: [...(section("Access points")?.querySelectorAll(".pop-ap") ?? [])].map((row) =>
      [...row.children].map((cell) => cell.textContent),
    ),
  };
}

test("without access points the popover is as it was", async () => {
  const page = await open(STATUS);
  expect(page.head).toBe("Healthy");
  expect(page.guard).toContain("Enforcing");
  expect(page.aps).toBeUndefined();
});

test("all access points are OK", async () => {
  const page = await open({ ...STATUS, access_points: aps(2, []) });
  expect(page.head).toBe("Healthy");
  expect(page.state?.textContent).toBe("2 of 2 OK");
  expect(page.state?.className).toBe("status-text ok");
  expect(page.lines).toEqual([]);
  expect(page.aps?.textContent).toContain("2m ago");
});

test("a failed access point is named in the header, and the gateway's Guard stays as it is", async () => {
  const healthy = await open(STATUS);
  document.body.replaceChildren();
  Reflect.deleteProperty(window, "__picketGuardUiLoaded");
  const page = await open({
    ...STATUS,
    access_points: aps(1, [{ name: "Lobby", reason: "self_test_failed" }]),
  });
  expect(page.head).toBe("Needs attention");
  expect(page.title).toBe("Picket needs attention — Picket Guard isn't OK on Lobby.");
  expect(page.state?.textContent).toBe("1 of 2 OK");
  expect(page.state?.className).toBe("status-text warn");
  expect(page.lines).toEqual([["Lobby", "self-test failed"]]);
  expect(page.guard).toBe(healthy.guard);
});

test("every reason has a text, and a newer one counts as not OK", async () => {
  const reasons = [
    "deployment_failed",
    "self_test_failed",
    "report_too_old",
    "report_invalid",
    "other",
    "waiting",
    "update_pending",
  ];
  const page = await open({
    ...STATUS,
    access_points: aps(
      0,
      reasons.map((reason) => ({ name: reason, reason })),
    ),
  });
  expect(page.lines.map(([, text]) => text)).toEqual([
    "deployment failed",
    "self-test failed",
    "last report too old",
    "last report not usable",
    "not OK",
    "waiting for a report",
    "update pending",
  ]);
  expect(page.title).toContain("isn't OK on deployment_failed, self_test_failed, report_too_old and others.");
});

test.each(["waiting", "update_pending"])(
  "an access point that is only %s is no reason for attention",
  async (reason) => {
    const page = await open({
      ...STATUS,
      access_points: aps(1, [{ name: "Lobby", reason }]),
    });
    expect(page.head).toBe("Healthy");
    expect(page.state?.textContent).toBe("1 of 2 OK");
    expect(page.state?.className).toBe("status-text muted");
  },
);

test("the rest of many is a number, and a name is shown as text", async () => {
  const name = "<img src=x onerror=alert(1)>";
  const page = await open({
    ...STATUS,
    access_points: aps(10, [{ name, reason: "deployment_failed" }], 24),
  });
  expect(page.lines).toEqual([[name, "deployment failed"]]);
  expect(page.aps?.textContent).toContain("+13 more");
  expect(page.root.querySelector("img")).toBeNull();
});

test.each([
  ["out of date", { written_at_unix: NOW - 1801 }],
  ["from the future", { written_at_unix: NOW + 1 }],
  ["not usable", { written_at_unix: 0, max_age_secs: 0, targets: 0, ok: 0, not_ok: [] }],
  ["without a time", { written_at_unix: undefined }],
])("data that is %s is unknown, neither OK nor a failure", async (_, change) => {
  const access_points = {
    ...aps(1, [{ name: "Lobby", reason: "self_test_failed" }]),
    ...change,
  };
  const page = await open({ ...STATUS, access_points });
  expect(page.head).toBe("Healthy");
  expect(page.state?.textContent).toBe("Unknown");
  expect(page.state?.className).toBe("status-text muted");
  expect(page.lines).toEqual([]);
  expect(page.aps?.textContent).toContain("No current data from Picket Edge.");
});

test("while Edge is stopped the state is unknown", async () => {
  const edge = { installed: true, active: false };
  const reason = "Picket Edge isn't running.";
  const page = await open({
    ...STATUS,
    healthy: false,
    reason,
    edge,
    access_points: aps(2, []),
  });
  expect(page.title).toBe(`Picket needs attention — ${reason}`);
  expect(page.state?.textContent).toBe("Unknown");
  expect(page.aps?.textContent).toContain(reason);
});

test("data that runs out while the page is open becomes unknown", async () => {
  const page = await open({ ...STATUS, access_points: aps(2, []) });
  expect(page.state?.textContent).toBe("2 of 2 OK");
  serve({ ...STATUS, access_points: aps(2, []) }, NOW + 1800);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(page.root.querySelector(".pop-sec:last-child .status-text")?.textContent).toBe("Unknown");
});

test("after signing out no access point is named, not even before the next answer", async () => {
  const page = await open({ ...STATUS, access_points: aps(1, [{ name: "Lobby", reason: "self_test_failed" }]) });
  expect(page.title).toContain("Lobby");
  vi.stubGlobal("fetch", () => new Promise(() => {}));
  window.history.replaceState(null, "", "/login");
  window.dispatchEvent(new Event("resize"));
  await vi.advanceTimersByTimeAsync(100);
  const login = page.root.querySelector(".login-slot");
  expect(login?.textContent).toContain("Protected by Picket");
  expect(login?.textContent).not.toContain("Lobby");
});

test.each([
  ["just in time", 1800, true, "Healthy", "Picket: Healthy"],
  ["too old", 1801, true, "Needs attention", "Picket needs attention — Picket Guard check is stale."],
  [
    "too old, and Edge is stopped",
    1801,
    false,
    "Needs attention",
    "Picket needs attention — Picket Edge and Picket Guard need attention.",
  ],
])("a good report that is %s", async (_, age, active, head, title) => {
  const page = await open({ ...STATUS, checked_at_unix: NOW - age, edge: { installed: true, active } });
  expect(page.head).toBe(head);
  expect(page.title).toBe(title);
  expect(page.guard).toContain(head === "Healthy" ? "Enforcing" : "Stale");
});

test.each([
  ["answers with an error", async () => new Response(null, { status: 502 })],
  ["can't be reached", () => Promise.reject(new TypeError("no connection"))],
])("once the console %s, the last report doesn't stay", async (_, answer) => {
  const page = await open(STATUS);
  expect(page.head).toBe("Healthy");
  vi.stubGlobal("fetch", answer);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(page.root.querySelector(".pop-head .status-dot-wrap")?.textContent).toBe("Needs attention");
  expect(page.root.querySelector(".popover")?.textContent).toContain("Pending");
});

/** How a browser shows what is selected in a shadow root. jsdom has none of these. */
type Browser = "current" | "Safari 17" | "Chrome before 137" | "older";

/** Selects the text of the first `selector`, as with the mouse. */
function select(root: ShadowRoot, selector: string, browser: Browser = "current") {
  const range = document.createRange();
  range.selectNodeContents(root.querySelector(selector)!.firstChild!);
  let ranges = [range];
  const inside = {
    get rangeCount() {
      return ranges.length;
    },
    getRangeAt: (index: number) => ranges[index],
  };
  const composed = (arg: unknown) => {
    const roots = browser === "current" ? (arg as { shadowRoots: ShadowRoot[] }).shadowRoots : [arg];
    if (roots[0] !== root) throw new TypeError("not a ShadowRoot");
    return ranges;
  };
  const withComposed = browser === "current" || browser === "Safari 17";
  const outside = withComposed ? { rangeCount: 0, getComposedRanges: composed } : inside;
  if (browser === "Chrome before 137") Object.assign(root, { getSelection: () => inside });
  vi.spyOn(document, "getSelection").mockReturnValue(outside as unknown as Selection);
  return () => {
    ranges = [];
    document.dispatchEvent(new Event("selectionchange"));
  };
}

const FAILED = {
  ...STATUS,
  status: "failed",
  healthy: false,
  guard_ok: false,
  guard_state: "Failed",
  reason: "Picket Guard check failed.",
  failures: ["rules are missing"],
};

test("only the ages change while the values are the same", async () => {
  const { root } = await open({ ...STATUS, access_points: aps(2, []) });
  const popover = root.querySelector(".popover")!;
  const before = [...popover.querySelectorAll("*")];
  const text = popover.textContent;
  expect(text).toContain("1m ago (");
  // A change of the page, and then the same report again.
  window.dispatchEvent(new Event("resize"));
  await vi.advanceTimersByTimeAsync(100);
  serve({ ...STATUS, access_points: aps(2, []) }, NOW + 60);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(popover.textContent).toBe(text.replace("1m ago (", "2m ago (").replace(/2m ago$/, "3m ago"));
  const after = [...popover.querySelectorAll("*")];
  expect(after).toHaveLength(before.length);
  expect(after.every((element, index) => element === before[index])).toBe(true);
});

test.each<Browser>([
  "current",
  "Safari 17",
  "Chrome before 137",
  "older",
])("a selection keeps what it is in, but not the state at the top: %s", async (browser) => {
  const { root } = await open(STATUS);
  const popover = root.querySelector(".popover")!;
  const unselect = select(root, ".pop-note", browser);
  const note = root.querySelector(".pop-note");
  serve(FAILED, NOW + 60);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(root.querySelector(".pop-head .status-dot-wrap.warn")?.textContent).toBe("Needs attention");
  expect(root.querySelector(".pop-note")).toBe(note);
  expect(popover.textContent).toContain("Enforcing");
  expect(popover.textContent).toContain("1m ago");

  unselect();
  await vi.advanceTimersByTimeAsync(100);
  expect(root.querySelector(".pop-note")?.textContent).toBe("rules are missing");
  expect(popover.textContent).toContain("Failed");
  expect(popover.textContent).toContain("2m ago");
});

test("once the session has ended, a selection keeps nothing", async () => {
  const { root } = await open({ ...FAILED, access_points: aps(1, [{ name: "Lobby", reason: "self_test_failed" }]) });
  const popover = root.querySelector(".popover")!;
  select(root, ".pop-note");
  // The console can't be reached for a moment.
  vi.stubGlobal("fetch", () => Promise.reject(new TypeError("no connection")));
  await vi.advanceTimersByTimeAsync(60_000);
  expect(popover.textContent).toContain("Lobby");
  serve(null, NOW + 120);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(popover.textContent).not.toContain("Lobby");
  expect(popover.textContent).not.toContain("rules are missing");
});

test("an age that is selected stays, and the others go on", async () => {
  const { root } = await open({ ...STATUS, access_points: aps(2, []) });
  const ages = () => [...root.querySelectorAll(".pop-v > span")].map((age) => age.textContent);
  expect(ages()).toEqual(["1m ago", "2m ago"]);
  const unselect = select(root, ".pop-v > span");
  await vi.advanceTimersByTimeAsync(60_000);
  expect(ages()).toEqual(["1m ago", "2m ago"]);
  serve({ ...STATUS, access_points: aps(2, []) }, NOW + 120);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(ages()).toEqual(["1m ago", "4m ago"]);
  unselect();
  window.dispatchEvent(new Event("resize"));
  await vi.advanceTimersByTimeAsync(100);
  expect(ages()).toEqual(["3m ago", "4m ago"]);
});

test("once closed, the popover opens with what is new, whatever was selected", async () => {
  const { root } = await open(STATUS);
  select(root, ".pop-note");
  serve(FAILED, NOW + 60);
  await vi.advanceTimersByTimeAsync(60_000);
  const button = root.querySelector<HTMLButtonElement>(".hdr-btn")!;
  button.click();
  await vi.advanceTimersByTimeAsync(100);
  expect(root.querySelector(".popover")?.childNodes).toHaveLength(0);
  button.click();
  await vi.advanceTimersByTimeAsync(100);
  expect(root.querySelector(".pop-note")?.textContent).toBe("rules are missing");
});

test("without an Internet connection the Guard is healthy, with a note", async () => {
  const summary =
    "No Internet connection, so the self-test had no result. It runs again once the connection is back.";
  const page = await open({ ...STATUS, summary });
  expect(page.head).toBe("Healthy");
  expect(page.guard).toContain("Enforcing");
  expect(page.root.querySelector(".pop-note")?.textContent).toBe(summary);
  expect(page.root.querySelector(".pop-note")?.className).toBe("pop-note");
});

test("what is wrong with the gateway's Guard is listed as text", async () => {
  const page = await open({
    ...STATUS,
    status: "failed",
    healthy: false,
    guard_ok: false,
    guard_state: "Failed",
    reason: "Picket Guard check failed.",
    failures: ["rules are missing", " ", "<b>a leak</b>"],
  });
  expect(page.title).toBe("Picket needs attention — Picket Guard check failed.");
  expect(page.guard).toContain("Failed");
  const lines = [...page.root.querySelectorAll(".pop-note")].flatMap((note) =>
    [...note.childNodes].filter((node) => node.nodeType === Node.TEXT_NODE).map((node) => node.textContent),
  );
  expect(lines).toEqual(["rules are missing", "<b>a leak</b>"]);
});

test.each([
  ["https://picket.lan:8443/ui", "https://picket.lan:8443/ui"],
  [" http://192.0.2.10 ", "http://192.0.2.10"],
  ["javascript:alert(1)", null],
  ["javascript:alert(1)//https://picket.lan", null],
  ["//picket.lan", null],
  ["https://picket.lan two", null],
  [5, null],
])("Open Picket leads only to a web address: %s", async (picket_ui_url, href) => {
  const page = await open({ ...STATUS, picket_ui_url });
  expect(page.root.querySelector(".pop-link")?.getAttribute("href") ?? null).toBe(href);
});

test("signed out, nothing of the access points shows", async () => {
  const page = await open(null);
  expect(page.head).toBe("Healthy");
  expect(page.aps).toBeUndefined();
});
