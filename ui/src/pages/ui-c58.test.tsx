// The UI on core c58ba80's API (dev/briefs/ui-adapt-c58.md), against answers captured from a real
// core at c58ba80 (test/core-w5.ts, scripts/capture-w5.mjs): P3 evidence newest stored first (old
// cursors 400, older copies to load, newer ones since the first page); P4 Test now's 409 while
// core reloads the provider; P5 devices' `mac`/`macs`, an alert of several edges (`edge` null), a
// lookup provider's `category_blocked`, a restore's warnings; P6 the contract the mocks check
// (`lanca.rotate_from` among it). The LAN CA's (P2) are with the feature, in features/lan-ca/.
import { describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import { mockApi, reply, takeViolations } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5, captured, capturedSettings } from "@/test/core-w5";
import { contractViolations, isEvidenceCursor, refusalViolations } from "@/test/contract";
import { ApiError } from "@/api/errors";
import { isReloading } from "@/features/lookup-providers/data";
import { SEEN_AT_ADDRESS_TEXT, newClientOf } from "@/features/devices/mac";
import type { Alert, SeenDevice, SettingsView } from "@/api/types";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;
const q = (s = "") => new URLSearchParams(s);

const FRESH = capturedSettings("/settings (fresh)");
const ROTATING = capturedSettings("/settings (rotating)");
const ROTATED = capturedSettings("/settings (rotated)");
const UNSYNCED = capturedSettings("/settings (clock not synchronised)");
const bodyOf = (key: string) => captured(key).body;

describe("P3: evidence newest stored first (core c58ba80)", () => {
  const detail = W5["/alerts/{paged}"] as { alert: Alert };
  const id = detail.alert.id;

  it("models core's cursors: its next_cursor passes, a cursor of core 720be97's form is 400 as captured (unit)", () => {
    const old = W5["/alerts/{paged}/evidence (old cursor)"] as { status: number; body: { error: { code: string } }; cursor: string };
    expect(old.status).toBe(400);
    expect(old.body.error.code).toBe("bad_request");
    expect(isEvidenceCursor(old.cursor)).toBe(false);
    expect(contractViolations("GET", `/alerts/${id}/evidence`, q(`limit=2&cursor=${old.cursor}`), undefined)).toEqual([expect.stringMatching(/400 bad cursor/)]);
    const next = (W5["evidence cursors"] as { first: string }).first;
    expect(isEvidenceCursor(next)).toBe(true);
    expect(contractViolations("GET", `/alerts/${id}/evidence`, q(`limit=2&cursor=${next}`), undefined)).toEqual([]);
    const cursor = (t: string) => Buffer.from(t).toString("base64url");
    expect(isEvidenceCursor(cursor("-7"))).toBe(true);
    expect(isEvidenceCursor(cursor("9223372036854775807"))).toBe(true);
    expect(isEvidenceCursor(cursor("9223372036854775808"))).toBe(false);
    expect(isEvidenceCursor(cursor("12 "))).toBe(false);
    expect(isEvidenceCursor(cursor(""))).toBe(false);
    // A refusal core doesn't give there is flagged.
    expect(refusalViolations("GET", `/alerts/${id}/evidence`, 400, old.body)).toEqual([]);
    expect(refusalViolations("GET", `/alerts/${id}/evidence`, 422, { error: { code: "invalid" } })).toEqual([expect.stringMatching(/never answers 422/)]);
  });
});

describe("P4: Test now while core reloads the provider (409)", () => {
  // The page's side (the callout and Retry): features/lookup-providers/pages.test.tsx.

  it("models Test now's refusals: 409 conflict, 422 invalid, 503 busy; nothing else (unit)", () => {
    expect(isReloading(new ApiError(409, "conflict", "provider is being reloaded"))).toBe(true);
    expect(isReloading(new ApiError(422, "invalid", "no self-test"))).toBe(false);
    expect(isReloading(new Error("x"))).toBe(false);
    const v = (status: number, code: string) => refusalViolations("POST", "/lookup-providers/q9/test", status, { error: { code, message: "" } });
    expect(v(409, "conflict")).toEqual([]);
    expect(v(422, "invalid")).toEqual([]);
    expect(v(503, "busy")).toEqual([]);
    expect(v(404, "not_found")).toEqual([]);
    expect(v(409, "busy")).toEqual([expect.stringMatching(/409 has code conflict, not "busy"/)]);
    expect(v(503, "unavailable")).toEqual([expect.stringMatching(/503 has code busy/)]);
    // A reverse proxy's plain-text 503 can come anywhere.
    expect(refusalViolations("POST", "/lookup-providers/q9/test", 503, "Service Unavailable")).toEqual([]);
  });
});

describe("P5: devices' MACs, alerts of several edges, lookup blocks, a restore's warnings", () => {
  const devices = (W5["/devices"] as { items: SeenDevice[] }).items;
  const byAddress = devices.find((d) => d.key === "192.0.2.11")!;

  it("shows an address-keyed device's MAC as seen at its address, without speaking for the device", async () => {
    // Core c58ba80: `mac` null, `macs` the MAC logged at its address (maybe another device's).
    expect(byAddress.mac).toBeNull();
    expect(byAddress.macs).toEqual(["02:aa:bb:cc:dd:02"]);
    mockApi();
    renderApp("/clients");
    const table = await screen.findByRole("table", { name: "Seen devices" }, T);
    const row = within(table).getByRole("link", { name: "192.0.2.11" }).closest("tr")!;
    expect(within(row).getByText("02:aa:bb:cc:dd:02")).toBeInTheDocument();
    expect(within(row).getByText("seen at its address")).toBeInTheDocument();
    // A locally administered MAC, but not this device's own: no private-MAC mark here.
    expect(within(row).queryByText("private MAC")).toBeNull();
    const own = within(table).getByRole("link", { name: "02:aa:bb:cc:dd:02" }).closest("tr")!;
    expect(within(own).getByText("private MAC")).toBeInTheDocument();
    expect(within(own).queryByText("seen at its address")).toBeNull();
  });

  it("adds a device as a client by its own MAC, else by its addresses, never by a MAC seen at its address (unit)", () => {
    expect(SEEN_AT_ADDRESS_TEXT).toMatch(/another device's/);
    expect(newClientOf(byAddress)).toEqual({ name: "", macs: [], source_ips: ["192.0.2.11"] });
    const mac = devices.find((d) => d.key === "02:aa:bb:cc:dd:02")!;
    expect(newClientOf(mac)).toEqual({ name: "", macs: ["02:aa:bb:cc:dd:02"], source_ips: [] });
    // A device keyed by a name no client entry has now (core 07acc1c: no MAC, nothing inferred):
    // offered under that name, by its addresses.
    const laptop = devices.find((d) => d.key === "laptop")!;
    expect([laptop.mac, laptop.macs, laptop.client]).toEqual([null, [], null]);
    expect(newClientOf(laptop)).toEqual({ name: "laptop", macs: [], source_ips: ["192.0.2.12"] });
    // A MAC key as the edge logged it (upper case): core's `mac` is its lower-case form.
    expect(newClientOf({ ...mac, key: "02:AA:BB:CC:DD:02" })).toEqual({ name: "", macs: ["02:aa:bb:cc:dd:02"], source_ips: [] });
  });

});

describe("P6: the contract models rotate_from (unit)", () => {
  const listeners = { items: [{ id: "lan-dot", tls: { managed: "dns.home.arpa" } }] };
  const at = (s: SettingsView) => (p: string) => (p === "/settings" ? s : p === "/listeners" ? listeners : undefined);
  const put = (body: Rec, s: SettingsView) => contractViolations("PUT", "/settings", q(), body, at(s));
  const zones = (z: unknown, from?: unknown) => ({ lanca: from === undefined ? { zones: z } : { zones: z, rotate_from: from } });

  it("checks each captured answer's request as core did, in core's order", () => {
    const fp = FRESH.lanca.fingerprint;
    expect(captured("PUT /settings lanca.zones (rotation)").status).toBe(200);
    expect(put(zones(["home.arpa", "lan.example"], fp), FRESH)).toEqual([]);
    expect(captured("PUT /settings lanca.zones (no rotate_from)").status).toBe(422);
    expect(put(zones(["home.arpa", "lan.example"]), FRESH)).toEqual([expect.stringMatching(/422 lanca\.zones would replace the LAN CA root: send lanca\.rotate_from/)]);
    // Core takes a null rotate_from as none (core 07acc1c: the document types it string or null).
    expect(captured("PUT /settings lanca.zones (null rotate_from)").status).toBe(422);
    expect(put(zones(["home.arpa", "lan.example"], null), FRESH)).toEqual([expect.stringMatching(/422 .*send lanca\.rotate_from/)]);
    expect(put(zones(["home.arpa", "lan.example"], 7), FRESH)).toEqual([expect.stringMatching(/422 lanca\.rotate_from is the current LAN CA root's fingerprint/), expect.stringMatching(/rotate_from: is integer, not string/)]);
    expect(captured("PUT /settings lanca.zones (stale rotate_from)").status).toBe(409);
    expect(put(zones(["home.arpa", "lan.example"], "SHA256:" + "0".repeat(64)), FRESH)).toEqual([expect.stringMatching(/409 lanca_root_changed: lanca\.rotate_from names SHA256:0+, but the LAN CA root is/)]);
    expect(captured("PUT /settings lanca.zones (replaced root)").status).toBe(409);
    expect(put(zones(["home.arpa", "lan.example", "other.example"], fp), ROTATING)).toEqual([expect.stringMatching(/409 lanca_root_changed: lanca\.rotate_from names/)]);
    // A listener still on the root before holds nothing up (#160: core keeps no previous root).
    expect(put(zones(["home.arpa"], ROTATING.lanca.fingerprint), ROTATING)).toEqual([]);
    expect(captured("PUT /settings lanca.zones (clock not synchronised)").status).toBe(503);
    expect(put(zones(["home.arpa", "lan.example"], UNSYNCED.lanca.fingerprint), UNSYNCED)).toEqual([expect.stringMatching(/503 the wall clock isn't synchronised/)]);
    // The clock is checked whatever the listeners serve (lanca::rotation).
    const both = { ...ROTATING, lanca: { ...ROTATING.lanca, clock_synced: false } };
    expect(put(zones(["home.arpa"], ROTATING.lanca.fingerprint), both)).toEqual([expect.stringMatching(/^PUT \/settings: 503/)]);
    expect(captured("PUT /settings lanca.zones (orphans)").status).toBe(422);
    expect(put(zones(["lan.example"], fp), FRESH)).toEqual([expect.stringMatching(/422 lanca\.zones lan\.example would orphan names in use: dns\.home\.arpa \(listener lan-dot\)/)]);
    expect(put({ ...zones(["home.arpa", "lan.example"], fp), web: { names: ["core.other.example"] } }, FRESH)).toEqual([expect.stringMatching(/core\.other\.example \(web\.names\)/)]);
    expect(captured("PUT /settings lanca.zones (public suffix)").status).toBe(422);
    expect(put(zones(["com"], fp), FRESH)).toEqual([expect.stringMatching(/422 lanca zone "com" is a public suffix/)]);
    // Zones are checked before rotate_from: no rotate_from and a public suffix is the suffix's 422.
    expect(put(zones(["com"]), FRESH)).toEqual([expect.stringMatching(/public suffix/)]);
    expect(put(zones([], fp), FRESH)).toEqual([expect.stringMatching(/422 lanca\.zones needs at least one zone/)]);
    expect(put(zones(["not a name"], fp), FRESH)).toEqual([expect.stringMatching(/422 lanca zone "not a name" is not a DNS name/)]);
  });

  it("passes the same zones (as sets) without rotate_from, and the dotted form; the body is core's SettingsPatch", () => {
    expect(put(zones(["LAN.example.", "home.arpa"]), ROTATED)).toEqual([]);
    expect(put(zones(["home.arpa"], "SHA256:" + "0".repeat(64)), FRESH)).toEqual([]);
    expect(put({ "lanca.zones": ["home.arpa", "lan.example"], "lanca.rotate_from": FRESH.lanca.fingerprint }, FRESH)).toEqual([]);
    expect(put({ "lanca.zones": ["home.arpa", "lan.example"] }, FRESH)).toEqual([expect.stringMatching(/send lanca\.rotate_from/)]);
    expect(put({ "lanca.zones": ["home.arpa", "lan.example"], "lanca.rotate_from": "SHA256:x" }, FRESH)).toEqual([expect.stringMatching(/409/)]);
    // rotate_from alone changes nothing (core ignores it).
    expect(put({ lanca: { rotate_from: FRESH.lanca.fingerprint } }, FRESH)).toEqual([]);
  });

  it("the mock core flags an error core can't give, and reads a pure route's state for the rules", async () => {
    let state: SettingsView = ROTATING;
    mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => state },
      { method: "PUT", path: "/settings", body: () => bodyOf("PUT /settings lanca.zones (rotation)") },
      { method: "POST", path: "/lookup-providers/q9/test", refuses: true, body: () => reply(409, { error: { code: "busy", message: "x" } }) },
    ]);
    const send = (method: string, path: string, body: unknown) =>
      fetch(`/api/ui/v1${path}`, { method, headers: { "content-type": "application/json", "x-picket-ui": "1" }, body: JSON.stringify(body) });
    expect((await send("POST", "/lookup-providers/q9/test", {})).status).toBe(409);
    expect(takeViolations()).toEqual([expect.stringMatching(/POST \/lookup-providers\/\{id\}\/test: core's 409 has code conflict, not "busy"/)]);
    // The settings core has now come from the pure route: a rotation from another root is a 409.
    expect((await send("PUT", "/settings", zones(["home.arpa", "x.example"], FRESH.lanca.fingerprint))).status).toBe(422);
    expect(takeViolations()).toEqual([expect.stringMatching(/409 lanca_root_changed: lanca\.rotate_from names/)]);
    state = FRESH;
    expect((await send("PUT", "/settings", zones(["home.arpa", "lan.example"], FRESH.lanca.fingerprint))).status).toBe(200);
    expect(takeViolations()).toEqual([]);
  });

  it("models PUT settings' refusal codes: 409 lanca_root_changed or settings_changed, 422 invalid or validation, 503 unavailable", () => {
    const v = (status: number, code: string) => refusalViolations("PUT", "/settings", status, { error: { code, message: "" } });
    expect(v(409, "settings_changed")).toEqual([]);
    expect(v(409, "lanca_root_changed")).toEqual([]);
    // #160: a rotation is never refused for a previous root, so core has no 409 conflict here.
    expect(v(409, "conflict")).toEqual([expect.stringMatching(/409 has code lanca_root_changed or settings_changed/)]);
    expect(v(422, "invalid")).toEqual([]);
    expect(v(422, "validation")).toEqual([]);
    expect(v(503, "unavailable")).toEqual([]);
    expect(v(503, "busy")).toEqual([expect.stringMatching(/503 has code unavailable/)]);
    expect(v(409, "invalid")).toEqual([expect.stringMatching(/409 has code lanca_root_changed or settings_changed/)]);
    expect(v(404, "not_found")).toEqual([expect.stringMatching(/never answers 404/)]);
    for (const k of ["(no rotate_from)", "(null rotate_from)", "(stale rotate_from)", "(replaced root)", "(clock not synchronised)", "(orphans)", "(public suffix)"]) {
      const c = captured(`PUT /settings lanca.zones ${k}`);
      expect(refusalViolations("PUT", "/settings", c.status, c.body), k).toEqual([]);
    }
  });
});
