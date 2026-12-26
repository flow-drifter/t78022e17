import { describe, expect, it } from "vitest";
import { formatExactDuration, parseCoreDuration, parseRetentionDuration } from "./duration";
import { isIpAddress, parseAndValidateWebAddresses, validateBindAddress } from "./ip";

describe("Core duration parsing and exact formatting", () => {
  it("parses valid single, compound, and bare-second Core durations and formats exact seconds", () => {
    expect(parseCoreDuration("5m")).toBe(300);
    expect(parseCoreDuration("5m30s")).toBe(330);
    expect(parseCoreDuration("1h30m")).toBe(5400);
    expect(parseCoreDuration("1w2d3h4m5s")).toBe(7 * 86_400 + 2 * 86_400 + 3 * 3600 + 4 * 60 + 5);
    expect(parseCoreDuration("90")).toBe(90);
    expect(parseCoreDuration("0")).toBe(0);
    expect(parseCoreDuration("0s")).toBe(0);

    expect(formatExactDuration(330)).toBe("5m30s");
    expect(formatExactDuration(360)).toBe("6m");
    expect(formatExactDuration(3600)).toBe("1h");
    expect(formatExactDuration(5400)).toBe("1h30m");
    expect(formatExactDuration(7 * 86_400)).toBe("7d");
  });

  it("rejects fractional, whitespace-separated, millisecond, negative, trailing-digit, and overflowing durations", () => {
    for (const invalid of ["", "1.5d", "3 d", "3600000ms", "-5m", "1h5", "5x", "1y", "999999999999999999w"]) {
      expect(parseCoreDuration(invalid), invalid).toBeNull();
    }
  });

  it("parses whole-day retention shortcuts and rejects invalid or overflowing inputs", () => {
    expect(parseRetentionDuration("3")).toEqual({ normalized: "3d", seconds: 3 * 86_400 });
    expect(parseRetentionDuration("366")).toEqual({ normalized: "366d", seconds: 366 * 86_400 });
    expect(parseRetentionDuration("72h")).toEqual({ normalized: "72h", seconds: 72 * 3600 });
    expect(parseRetentionDuration("1h30m")).toEqual({ normalized: "1h30m", seconds: 5400 });
    expect(parseRetentionDuration("0")).toEqual({ normalized: "0d", seconds: 0 });
    for (const invalid of ["", "1.5d", "3 d", "3600000ms", "1h5", "999999999999999999999"]) {
      expect(parseRetentionDuration(invalid), invalid).toBeNull();
    }
  });
});

describe("Core web.addresses and bind address validation", () => {
  it("recognizes valid IPv4 and IPv6 literals and rejects malformed ones", () => {
    expect(isIpAddress("192.0.2.10")).toBe(true);
    expect(isIpAddress("2001:db8::1")).toBe(true);
    expect(isIpAddress("::ffff:192.0.2.10")).toBe(true);
    expect(isIpAddress("192.0.2.10:8443")).toBe(false);
    expect(isIpAddress("192.0.2.0/24")).toBe(false);
    expect(isIpAddress("[2001:db8::1]")).toBe(false);
    expect(isIpAddress("picket.home.arpa")).toBe(false);
  });

  it("normalizes IPv4-mapped IPv6 addresses, deduplicates, and rejects non-unicast web.addresses", () => {
    const ok = parseAndValidateWebAddresses("::ffff:192.0.2.50, 192.0.2.50\n2001:db8:0:0::10 2001:db8::10");
    expect(ok).toEqual({ ok: true, addresses: ["192.0.2.50", "2001:db8::10"] });

    for (const bad of [
      "0.0.0.0",
      "::",
      "::0.0.0.0",
      "::ffff:0.0.0.0",
      "224.0.0.1",
      "::ffff:224.0.0.1",
      "255.255.255.255",
      "::ffff:255.255.255.255",
      "ff02::1",
      "192.0.2.10:8443",
      "192.0.2.0/24",
      "picket.home.arpa",
    ]) {
      expect(parseAndValidateWebAddresses(bad).ok, bad).toBe(false);
    }

    const tooMany = Array.from({ length: 33 }, (_, i) => `192.0.2.${i + 1}`).join(", ");
    expect(parseAndValidateWebAddresses(tooMany).ok).toBe(false);
  });

  it("validates Core bind addresses matching settings::check_bind", () => {
    expect(validateBindAddress("")).toEqual({ ok: true, value: null });
    expect(validateBindAddress("192.0.2.10")).toEqual({ ok: true, value: "192.0.2.10" });
    expect(validateBindAddress("2001:db8:0::1")).toEqual({ ok: true, value: "2001:db8::1" });

    for (const bad of [
      "0.0.0.0",
      "::",
      "::0.0.0.0",
      "::ffff:0.0.0.0",
      "::ffff:192.0.2.10",
      "fe80::1",
      "febf::1",
      "224.0.0.1",
      "255.255.255.255",
      "ff02::1",
      "picket.home.arpa",
    ]) {
      expect(validateBindAddress(bad).ok, bad).toBe(false);
    }
  });

  it("reads and writes IPv6 addresses as core does", () => {
    const bind = (s: string) => {
      const r = validateBindAddress(s);
      return r.ok ? r.value : null;
    };
    for (const [written, canonical] of [
      ["2001:DB8:1:2:3:4:5:6", "2001:db8:1:2:3:4:5:6"],
      ["2001:db8:0:1:2:3:4:5", "2001:db8:0:1:2:3:4:5"],
      ["2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"],
      ["2001:db8:0:0:1:0:0:0", "2001:db8:0:0:1::"],
      ["::1", "::1"],
      ["64:ff9b::192.0.2.1", "64:ff9b::c000:201"],
      // Only ::ffff:0:0/96 is IPv4 written as IPv6.
      ["1::ffff:192.0.2.1", "1::ffff:c000:201"],
      ["0:1::ffff:192.0.2.1", "0:1::ffff:c000:201"],
      ["::1:ffff:192.0.2.1", "::1:ffff:c000:201"],
      ["::fffe:192.0.2.1", "::fffe:c000:201"],
      // Near an address that no listener can have.
      ["0.0.0.1", "0.0.0.1"],
      ["1.0.0.0", "1.0.0.0"],
      ["255.255.255.254", "255.255.255.254"],
      ["240.0.0.1", "240.0.0.1"],
      ["fec0::1", "fec0::1"],
    ] as const) {
      expect(bind(written), written).toBe(canonical);
    }
    for (const bad of [
      "2001:db8:1:2:3:4:5",
      "2001:db8:1:2:3:4:5:6:7",
      "1:2:3:4::5:6:7:8",
      "1::2::3",
      "2001:db8::12345",
      "2001:db8::x",
      "192.0.2.1::1",
      "::192.0.2.1:1",
      "::192.0.2.256",
      "192.0.2.01",
      "192.0.2.256",
    ]) {
      expect(isIpAddress(bad), bad).toBe(false);
    }
  });

  it("says why an IPv4-mapped bind address is refused", () => {
    const why = (s: string) => {
      const r = validateBindAddress(s);
      return r.ok ? null : r.error;
    };
    expect(why("::ffff:0.0.0.0")).toMatch(/every address/);
    expect(why("::ffff:224.0.0.1")).toMatch(/not a unicast/);
    expect(why("::ffff:255.255.255.255")).toMatch(/not a unicast/);
    expect(why("::ffff:192.0.2.10")).toMatch(/IPv4 address \(192\.0\.2\.10\)/);
  });
});
