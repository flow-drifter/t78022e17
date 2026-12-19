import { describe, expect, it } from "vitest";
import type { UnifiEdgeStatus, WriteView } from "@/api/types";
import {
  classifyUnifiWrite,
  describeWriteOp,
  filterEdgeDeviceWrites,
  MAX_UNIFI_NAME_BYTES,
  validateUnifiName,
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
    site: { freshness: "fresh", observed_at: T0 },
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

    const accepted = makeWrite({ id: "w1", op, state: "accepted" });
    expect(classifyUnifiWrite(accepted, [accepted], { edgeUnifi: activeEdge })).toMatchObject({
      kind: "accepted",
      inFlight: true,
    });

    const confirmedPending = makeWrite({
      id: "w1",
      op,
      state: "verified",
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

    // Later reversal supersedes the earlier verified write.
    const reversal = makeWrite({
      id: "w4",
      op: { set_profiles: { kind: "client_group", mac, profile: null, allowed: [] } },
      requested_at: T2,
      state: "verified",
      verified_at: T2,
      activation: [{ edge: "e1", active: true }],
    });
    expect(classifyUnifiWrite(confirmedPending, [reversal, confirmedPending], { edgeUnifi: activeEdge })).toMatchObject({
      kind: "superseded",
    });

    // Controller generation change supersedes writes from earlier generations.
    const nextGen = makeEdgeStatus({
      controller: { ...activeEdge.controller, generation: "g2" },
    });
    expect(classifyUnifiWrite(active, [active], { edgeUnifi: nextGen })).toMatchObject({
      kind: "superseded",
    });
  });

  it("derives not-active state from current Core status without in-memory history (#738 112) and handles aged-out 200+ writes (#738 110)", () => {
    const mac = "aa:bb:cc:dd:ee:02";
    const op = { set_profiles: { kind: "client_group" as const, mac, profile: "kids", allowed: [] } };
    const inactive = makeWrite({
      id: "w1",
      op,
      state: "verified",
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
      verified_at: T1,
      activation: [{ edge: "e1", active: false }],
    });
    const e1Rename = makeWrite({
      id: "w2",
      edge: "e1",
      op: { rename_client: { mac, name: "Desk laptop" } },
      requested_at: T2,
      state: "verified",
      verified_at: T2,
      activation: [{ edge: "e1", active: true }],
    });
    const e2Profile = makeWrite({
      id: "w3",
      edge: "e2",
      op: { set_profiles: { kind: "client_group", mac, profile: "home", allowed: [] } },
      requested_at: T2,
      state: "verified",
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
