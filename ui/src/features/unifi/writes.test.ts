import { describe, expect, it } from "vitest";
import type { UnifiEdgeStatus, WriteView } from "@/api/types";
import {
  classifyUnifiWrite,
  describeWriteOp,
  filterEdgeDeviceWrites,
  findSupersedingWrite,
  hasPendingUnifiWrites,
  isUnifiWritePending,
  isWriteConfirmedByCompleteRead,
  isWritePendingCompleteRead,
  MAX_UNIFI_NAME_BYTES,
  validateUnifiName,
  WRITE_POLL_MAX_AGE_MS,
  writeMatchesMember,
  writeOpsEqual,
} from "./writes";

const T0 = "2026-12-19T10:00:00Z";
const T1 = "2026-12-19T10:01:00Z";
const T2 = "2026-12-19T10:02:00Z";

function makeWrite(overrides: Partial<WriteView> & Pick<WriteView, "id" | "op">): WriteView {
  return {
    generation: "g1",
    edge: "e1",
    requested_at: T0,
    state: "requested",
    error: null,
    created: null,
    reported_at: null,
    verified_read: null,
    verified_at: null,
    activation: [{ edge: "e1", active: false }],
    ...overrides,
  };
}

function makeEdgeStatus(overrides: Partial<UnifiEdgeStatus> = {}): UnifiEdgeStatus {
  return {
    edge: "e1",
    name: "Home",
    controller: {
      edge: "e1",
      generation: "g1",
      updated_at: T0,
      url: "https://192.168.1.1",
      api_key_secret: "unifi-key",
      api_key_set: true,
      refresh_s: 300,
      max_age_s: 86400,
    },
    ready: true,
    site: { freshness: "fresh", clients_left_out: 0, observed_at: T0 },
    state: "active",
    ...overrides,
  };
}

describe("UniFi write classification and validation", () => {
  it("distinguishes queued, accepted, controller confirmation, edge activation, expiry, rejection and supersession", () => {
    const mac = "aa:bb:cc:dd:ee:01";
    const op = { set_profiles: { kind: "client_group" as const, mac, profile: "kids", allowed: [] } };
    const pendingEdge = makeEdgeStatus({ state: "pending" });
    const activeEdge = makeEdgeStatus({ state: "active" });

    const queued = makeWrite({ id: "w1", op, state: "requested" });
    expect(classifyUnifiWrite(queued, [queued], { edgeUnifi: activeEdge })).toMatchObject({
      kind: "queued",
      inFlight: true,
    });
    const unsaved = makeWrite({ id: "w1", op, waits_for: "state_not_saved" });
    const waiting = classifyUnifiWrite(unsaved, [unsaved], { edgeUnifi: activeEdge });
    expect(waiting.kind).toBe("queued");
    expect(waiting.detail).toContain("can't store its state");

    const accepted = makeWrite({ id: "w1", op, state: "accepted" });
    expect(classifyUnifiWrite(accepted, [accepted], { edgeUnifi: activeEdge })).toMatchObject({
      kind: "accepted",
      inFlight: true,
    });

    const readback = makeWrite({
      id: "w1",
      op,
      state: "verified",
      reported_at: T1,
      verified_read: null,
      verified_at: null,
      activation: [{ edge: "e1", active: false }],
    });
    expect(classifyUnifiWrite(readback, [readback], { edgeUnifi: activeEdge })).toMatchObject({
      kind: "readback",
      label: "Read back on controller",
      tone: "amber",
      inFlight: true,
      confirmedOnController: false,
    });
    expect(isWritePendingCompleteRead(readback)).toBe(true);
    expect(isWriteConfirmedByCompleteRead(readback)).toBe(false);
    expect(isUnifiWritePending(readback, [readback], { edgeUnifi: activeEdge })).toBe(true);

    const confirmedPending = makeWrite({
      id: "w1",
      op,
      state: "verified",
      verified_read: "r2",
      verified_at: T1,
      activation: [{ edge: "e1", active: false }],
    });
    expect(classifyUnifiWrite(confirmedPending, [confirmedPending], { edgeUnifi: pendingEdge })).toMatchObject({
      kind: "awaiting_activation",
      inFlight: false,
      confirmedOnController: true,
    });

    const active = makeWrite({
      id: "w1",
      op,
      state: "verified",
      verified_read: "r2",
      verified_at: T1,
      activation: [{ edge: "e1", active: true }],
    });
    expect(classifyUnifiWrite(active, [active], { edgeUnifi: activeEdge })).toMatchObject({
      kind: "active",
      inFlight: false,
      confirmedOnController: true,
    });

    const expired = makeWrite({ id: "w2", op, state: "expired" });
    expect(classifyUnifiWrite(expired, [expired], { edgeUnifi: activeEdge })).toMatchObject({
      kind: "expired",
      inFlight: false,
    });

    const rejected = makeWrite({
      id: "w3",
      op,
      state: "failed",
      error: { code: "forbidden", detail: "Read-only UniFi key." },
    });
    const rejectedInfo = classifyUnifiWrite(rejected, [rejected], { edgeUnifi: activeEdge });
    expect(rejectedInfo).toMatchObject({ kind: "rejected", inFlight: false });
    expect(rejectedInfo.detail).toContain("Read-only UniFi key.");
    expect(rejectedInfo.detail).toContain("Replace the API key");

    // Later reversal confirmed by a complete read supersedes the earlier verified write.
    const reversal = makeWrite({
      id: "w4",
      op: { set_profiles: { kind: "client_group", mac, profile: null, allowed: [] } },
      requested_at: T2,
      state: "verified",
      verified_read: "r3",
      verified_at: T2,
      activation: [{ edge: "e1", active: true }],
    });
    expect(classifyUnifiWrite(confirmedPending, [reversal, confirmedPending], { edgeUnifi: activeEdge })).toMatchObject({
      kind: "superseded",
      inFlight: false,
      confirmedOnController: true,
    });

    // Controller generation change supersedes writes from earlier generations.
    const nextGen = makeEdgeStatus({
      controller: { ...activeEdge.controller, generation: "g2" },
    });
    expect(classifyUnifiWrite(active, [active], { edgeUnifi: nextGen })).toMatchObject({
      kind: "superseded",
    });
  });

  it("keeps readback pending without falsely superseding active writes, and bounds fast polling", () => {
    const mac = "02:00:00:00:00:11";
    const firstOp = { set_profiles: { kind: "client_group" as const, mac, profile: "home", allowed: [] } };
    const secondOp = { set_profiles: { kind: "client_group" as const, mac, profile: "kids", allowed: [] } };
    const activeEdge = makeEdgeStatus({
      state: "active",
      last_complete_read: {
        edge: "e1",
        read_id: "r1",
        complete: true,
        started_at: T0,
        observed_at: T0,
        received_at: T0,
        capabilities: { groups: true, tags: true, port_history: true, nat: true },
      },
    });

    const activeWrite = makeWrite({
      id: "w1",
      op: firstOp,
      requested_at: T0,
      state: "verified",
      verified_read: "r1",
      verified_at: T0,
      activation: [{ edge: "e1", active: true }],
    });
    const newerReadback = makeWrite({
      id: "w2",
      op: secondOp,
      requested_at: T1,
      reported_at: T1,
      state: "verified",
      verified_read: null,
      verified_at: null,
      activation: [{ edge: "e1", active: false }],
    });

    // An intermediate readback write must not prematurely mark the active write superseded.
    expect(findSupersedingWrite(activeWrite, [newerReadback, activeWrite])).toBeUndefined();
    expect(classifyUnifiWrite(activeWrite, [newerReadback, activeWrite], { edgeUnifi: activeEdge })).toMatchObject({
      kind: "active",
      inFlight: false,
      confirmedOnController: true,
    });
    expect(classifyUnifiWrite(newerReadback, [newerReadback, activeWrite], { edgeUnifi: activeEdge })).toMatchObject({
      kind: "readback",
      inFlight: true,
      confirmedOnController: false,
    });
    expect(hasPendingUnifiWrites([newerReadback, activeWrite], [activeEdge])).toBe(true);

    // A newer complete-read-confirmed write supersedes the older readback write and stops fast polling.
    const newerConfirmed = makeWrite({
      id: "w3",
      op: firstOp,
      requested_at: T2,
      state: "verified",
      verified_read: "r3",
      verified_at: T2,
      activation: [{ edge: "e1", active: true }],
    });
    expect(classifyUnifiWrite(newerReadback, [newerConfirmed, newerReadback], { edgeUnifi: activeEdge })).toMatchObject({
      kind: "superseded",
      inFlight: false,
      confirmedOnController: false,
    });
    expect(hasPendingUnifiWrites([newerConfirmed, newerReadback], [activeEdge])).toBe(false);

    // A controller generation change supersedes an intermediate readback write and stops fast polling.
    const nextGenEdge = makeEdgeStatus({
      controller: { ...activeEdge.controller, generation: "g2" },
    });
    expect(classifyUnifiWrite(newerReadback, [newerReadback], { edgeUnifi: nextGenEdge })).toMatchObject({
      kind: "superseded",
      inFlight: false,
      confirmedOnController: false,
    });
    expect(hasPendingUnifiWrites([newerReadback], [nextGenEdge])).toBe(false);

    // An aged-out intermediate readback write is archived without claiming complete-read confirmation.
    const agedReadback = classifyUnifiWrite(newerReadback, [], { edgeUnifi: activeEdge, agedOut: true });
    expect(agedReadback).toMatchObject({
      kind: "archived",
      inFlight: false,
      confirmedOnController: false,
    });
    expect(agedReadback.detail).not.toMatch(/Confirmed on the controller earlier/i);

    // A long-unconfirmed readback write older than the server-clock poll bound stops fast polling.
    const muchLaterEdge = makeEdgeStatus({
      last_complete_read: {
        edge: "e1",
        read_id: "r9",
        complete: true,
        started_at: "2026-12-19T11:00:00Z",
        observed_at: "2026-12-19T11:00:00Z",
        received_at: "2026-12-19T11:00:00Z",
        capabilities: { groups: true, tags: true, port_history: true, nat: true },
      },
    });
    expect(hasPendingUnifiWrites([newerReadback], [muchLaterEdge])).toBe(false);

    // Offline gateways stop 3 s fast polling immediately, and stalled reads stop once the client observation cap elapses even if no newer server timestamp arrives.
    expect(hasPendingUnifiWrites([newerReadback], [activeEdge], { offlineEdges: new Set(["e1"]) })).toBe(false);
    const seenAt = Date.parse(T1);
    expect(
      hasPendingUnifiWrites([newerReadback], [activeEdge], {
        observedSince: new Map([["w2", seenAt]]),
        nowMs: seenAt + 14 * 60_000,
      }),
    ).toBe(true);
    expect(
      hasPendingUnifiWrites([newerReadback], [activeEdge], {
        observedSince: new Map([["w2", seenAt]]),
        nowMs: seenAt + 15 * 60_000,
      }),
    ).toBe(false);
  });

  it("derives not-active state from current Core status without in-memory history (#738 112) and handles aged-out 200+ writes (#738 110)", () => {
    const mac = "aa:bb:cc:dd:ee:02";
    const op = { set_profiles: { kind: "client_group" as const, mac, profile: "kids", allowed: [] } };
    const inactive = makeWrite({
      id: "w1",
      op,
      state: "verified",
      verified_read: "r1",
      verified_at: T1,
      activation: [{ edge: "e1", active: false }],
    });

    // Edge is active on current assignment, yet Core marks this write inactive (e.g. external reversal or stopped).
    expect(classifyUnifiWrite(inactive, [inactive], { edgeUnifi: makeEdgeStatus({ state: "active" }) })).toMatchObject({
      kind: "not_active",
      label: "Not active on gateway",
    });

    // Edge lease expired.
    expect(classifyUnifiWrite(inactive, [inactive], { edgeUnifi: makeEdgeStatus({ state: "expired" }) })).toMatchObject({
      kind: "not_active",
    });

    // Edge offline without status loaded.
    expect(classifyUnifiWrite(inactive, [inactive], { edgeOnline: false })).toMatchObject({
      kind: "not_active",
    });

    // Aged out past 200 writes: never reverts to queued and never stays active.
    const verifiedActive = makeWrite({
      id: "w1",
      op,
      state: "verified",
      verified_read: "r1",
      verified_at: T1,
      activation: [{ edge: "e1", active: true }],
    });
    expect(classifyUnifiWrite(verifiedActive, [], { agedOut: true })).toMatchObject({
      kind: "archived",
      label: "Outside recent history",
      inFlight: false,
    });
  });

  it("keeps write filtering and supersession scoped to one gateway and aspect", () => {
    const mac = "aa:bb:cc:dd:ee:03";
    const e1Profile = makeWrite({
      id: "w1",
      edge: "e1",
      op: { set_profiles: { kind: "client_group", mac, profile: "kids", allowed: [] } },
      state: "verified",
      verified_read: "r1",
      verified_at: T1,
      activation: [{ edge: "e1", active: false }],
    });
    const e1Rename = makeWrite({
      id: "w2",
      edge: "e1",
      op: { rename_client: { mac, name: "Desk laptop" } },
      requested_at: T2,
      state: "verified",
      verified_read: "r2",
      verified_at: T2,
      activation: [{ edge: "e1", active: true }],
    });
    const e2Profile = makeWrite({
      id: "w3",
      edge: "e2",
      op: { set_profiles: { kind: "client_group", mac, profile: "home", allowed: [] } },
      requested_at: T2,
      state: "verified",
      verified_read: "r2",
      verified_at: T2,
      activation: [{ edge: "e2", active: true }],
    });

    expect(filterEdgeDeviceWrites([e1Profile, e1Rename, e2Profile], "e1", mac).map((w) => w.id)).toEqual(["w1", "w2"]);
    // Neither a rename on e1 nor a profile write on e2 supersedes e1's profile write.
    expect(
      classifyUnifiWrite(e1Profile, [e2Profile, e1Rename, e1Profile], {
        edgeUnifi: makeEdgeStatus({ state: "pending" }),
      }).kind,
    ).toBe("awaiting_activation");
  });

  it("tells the same change from another one", () => {
    const [mac, other] = ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"];
    const profiles = (over: object = {}) => ({ set_profiles: { kind: "client_group" as const, mac, profile: "kids", allowed: ["home", "work"], ...over } });
    const renameClient = (m: string, name: string) => ({ rename_client: { mac: m, name } });
    const renameDevice = (m: string, name: string) => ({ rename_device: { mac: m, name } });
    const remove = (m: string, group: string) => ({ remove_member: { mac: m, group } });
    for (const [a, b] of [
      [profiles(), profiles({ mac: mac.toUpperCase(), allowed: ["work", "home", "kids", "none", "home"] })],
      [profiles({ profile: null, allowed: [] }), profiles({ profile: undefined, allowed: undefined })],
      [renameClient(mac, "Tablet"), renameClient(mac.toUpperCase(), "Tablet")],
      [renameDevice(mac, "Hall"), renameDevice(mac.toUpperCase(), "Hall")],
      [remove(mac, "g1"), remove(mac.toUpperCase(), "g1")],
    ] as const) {
      expect(writeOpsEqual(a, b), JSON.stringify(b)).toBe(true);
    }
    for (const [a, b] of [
      [profiles(), profiles({ mac: other })],
      [profiles(), profiles({ profile: "guests" })],
      [profiles(), profiles({ allowed: ["home"] })],
      [profiles(), profiles({ allowed: ["home", "guests"] })],
      [renameClient(mac, "Tablet"), renameClient(other, "Tablet")],
      [renameClient(mac, "Tablet"), renameClient(mac, "Phone")],
      [renameDevice(mac, "Hall"), renameDevice(other, "Hall")],
      [renameDevice(mac, "Hall"), renameDevice(mac, "Attic")],
      [remove(mac, "g1"), remove(other, "g1")],
      [remove(mac, "g1"), remove(mac, "g2")],
      [renameClient(mac, "Tablet"), renameDevice(mac, "Tablet")],
    ] as const) {
      expect(writeOpsEqual(a, b), JSON.stringify([a, b])).toBe(false);
    }
    const w = makeWrite({ id: "w1", op: remove(mac, "g1") });
    expect(writeMatchesMember(w, "e1", mac.toUpperCase(), "g1")).toBe(true);
    expect(writeMatchesMember(w, "e2", mac, "g1")).toBe(false);
    expect(writeMatchesMember(w, "e1", other, "g1")).toBe(false);
    expect(writeMatchesMember(w, "e1", mac, "g2")).toBe(false);
    expect(writeMatchesMember(makeWrite({ id: "w2", op: renameClient(mac, "g1") }), "e1", mac, "g1")).toBe(false);
  });

  it("asks often for an unconfirmed change only until the gateway's own times pass the bound", () => {
    const at = (ms: number) => new Date(Date.parse(T0) + ms).toISOString();
    const write = makeWrite({ id: "w1", op: { rename_client: { mac: "aa:bb:cc:dd:ee:01", name: "Tablet" } }, state: "accepted", reported_at: T0 });
    const later = (edge: string, ms: number) =>
      makeWrite({ id: "w2", edge, op: { rename_client: { mac: "aa:bb:cc:dd:ee:02", name: "Phone" } }, state: "failed", requested_at: at(ms) });
    const bound = WRITE_POLL_MAX_AGE_MS;
    expect(hasPendingUnifiWrites([write, later("e1", bound - 1)])).toBe(true);
    expect(hasPendingUnifiWrites([write, later("e1", bound)])).toBe(false);
    expect(hasPendingUnifiWrites([write, later("e2", bound)])).toBe(true);
    // A controller read rarely gives its changes two reads' time.
    const slow = makeEdgeStatus();
    slow.controller.refresh_s = 3600;
    expect(hasPendingUnifiWrites([write, later("e1", 7_200_000 - 1)], [slow])).toBe(true);
    expect(hasPendingUnifiWrites([write, later("e1", 7_200_000)], [slow])).toBe(false);
  });

  it("validates UniFi names against control characters and 128-byte UTF-8 cap, and describes operations", () => {
    expect(validateUnifiName("")).toBeNull();
    expect(validateUnifiName("a".repeat(MAX_UNIFI_NAME_BYTES))).toBeNull();
    expect(validateUnifiName("a".repeat(MAX_UNIFI_NAME_BYTES + 1))).toMatch(/128 bytes/);
    expect(validateUnifiName("é".repeat(65))).toMatch(/128 bytes/);
    expect(validateUnifiName("bad\nname")).toMatch(/control characters/);
    expect(describeWriteOp({ rename_client: { mac: "aa:bb:cc:dd:ee:01", name: "" } })).toBe("Clear client alias");
    expect(describeWriteOp({ rename_device: { mac: "aa:bb:cc:dd:ee:01", name: "Hallway AP" } })).toBe(
      'Rename device to "Hallway AP"',
    );
    expect(describeWriteOp({ remove_member: { mac: "aa:bb:cc:dd:ee:01", group: "g-1" } })).toBe(
      "Remove aa:bb:cc:dd:ee:01 from group g-1",
    );
  });
});
