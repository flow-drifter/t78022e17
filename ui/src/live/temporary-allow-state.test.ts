// What a temporary allow's state is called, whether it can be revoked, and what a profile lets one ask for.
import { describe, expect, it } from "vitest";
import type { AllowGrant } from "@/api/types";
import {
  describeGrantState,
  durationOptionsForMax,
  longestAllowOptions,
  formatAllowDurationCompact,
  formatAllowDurationLabel,
  parseProfileTemporaryAllowPolicy,
} from "./temporary-allow";

const NOW = Date.parse("2026-12-27T10:00:00Z");
const PAST = "2026-12-27T10:00:00Z";
const LATER = "2026-12-27T10:00:01Z";

describe("a temporary allow", () => {
  it("can be revoked until it has ended, is being revoked or was refused", () => {
    const state = (over: object) => {
      const s = describeGrantState({ state: "made", allow_state: "active", expires_at: LATER, ...over } as unknown as AllowGrant, false, NOW);
      return [s.kind, s.canRevoke];
    };
    for (const [over, kind, canRevoke] of [
      [{}, "acknowledged", true],
      [{ allow_state: "revoke_pending" }, "revoke_pending", false],
      [{ allow_state: "revoked" }, "revoked", false],
      [{ allow_state: "ended" }, "ended", false],
      [{ allow_state: "expired" }, "expired", false],
      [{ expires_at: PAST }, "expired", false],
      // The gateway's own end counts, not the one asked for.
      [{ expires_at: PAST, allow_expires_at: LATER }, "acknowledged", true],
      [{ allow_expires_at: PAST }, "expired", false],
      [{ allow_state: "revoke_pending", expires_at: PAST }, "revoke_pending", false],
      // Core names the allow's own state only once the gateway made it.
      [{ state: "requested", allow_state: undefined }, "pending", true],
      [{ state: "requested", allow_state: undefined, expires_at: PAST }, "expired", false],
      [{ state: "refused", allow_state: undefined }, "refused", false],
      [{ state: "revoked", allow_state: undefined }, "revoked", false],
      // Core's clock can be ahead of the browser's.
      [{ state: "expired", allow_state: undefined }, "expired", false],
    ] as const) {
      expect(state(over), JSON.stringify(over)).toEqual([kind, canRevoke]);
    }
  });

  it("says that it waits for a device that is away", () => {
    const grant = { state: "requested", expires_at: LATER } as unknown as AllowGrant;
    expect(describeGrantState(grant, false, NOW).detail).toContain("If the device is away, the gateway will check the request again when it returns");
    expect(describeGrantState(grant, true, NOW).detail).toContain("while this gateway is offline");
  });

  it("lasts as long as the profile lets it", () => {
    const policy = (over: object) => parseProfileTemporaryAllowPolicy({ self_service: true, ips: true, ...over });
    for (const [max, seconds, enabled] of [
      ["72h", 72 * 3600, true],
      ["90m", 90 * 60, true],
      ["1m", 60, true],
      ["0s", 0, false],
      ["1d", 24 * 3600, true],
    ] as const) {
      const p = policy({ max_duration: max });
      expect([p.maxDurationS, p.enabled, p.zeroDenied], max).toEqual([seconds, enabled, !enabled]);
    }
    const namesOnly = policy({ ips: false, max_duration: "72h" });
    expect([namesOnly.enabled, namesOnly.ips]).toEqual([true, false]);
    for (const max_duration of ["0s", "1d", "72h"]) {
      const off = policy({ self_service: false, max_duration });
      expect([off.enabled, off.zeroDenied], max_duration).toEqual([false, false]);
    }

    // A profile's longest allow offers no very short ones, but always what it has now.
    const longest = (now: number) => longestAllowOptions(now).map((o) => Number(o.value));
    expect(longest(3600)).toEqual([900, 1800, 3600, 14_400, 28_800, 86_400, 172_800, 259_200]);
    expect(longest(120)[0]).toBe(120);
    expect(longest(5400).slice(0, 4)).toEqual([900, 1800, 3600, 5400]);

    const options = (max: number) => durationOptionsForMax(max).map((o) => Number(o.value));
    expect(options(60)).toEqual([60]);
    // The longest allowed is always offered, and once.
    for (const max of [90, 3600, 5000, 72 * 3600]) {
      const all = options(max);
      expect(all.at(-1)).toBe(max);
      expect(new Set(all).size).toBe(all.length);
    }
  });

  it("says a duration in the largest unit that is exact", () => {
    for (const [seconds, label, compact] of [
      [60, "1 minute", "1m"],
      [90, "1m 30s", "90s"],
      [120, "2 minutes", "2m"],
      [3600, "1 hour", "1h"],
      [5400, "90 minutes", "90m"],
      [259_200, "72 hours", "72h"],
    ] as const) {
      expect([formatAllowDurationLabel(seconds), formatAllowDurationCompact(seconds)]).toEqual([label, compact]);
    }
  });
});
