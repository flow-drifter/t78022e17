import { describe, expect, it } from "vitest";
import { answersWithRecords, isAddress, outcomeName, underZone, validateBundleCheckInput, validateDomainInput, validateRecordedName, wireName } from "./preview";

describe("what is checked", () => {
  it("puts a name in the form it has in a request, and refuses what is not a name", () => {
    expect(wireName(" Ads.Example.COM. ")).toBe("ads.example.com");
    expect(wireName("bücher.example")).toBe("xn--bcher-kva.example");
    expect(wireName("https://ads.example/x")).toBeNull();
    expect(wireName("a b.example")).toBeNull();
    expect(wireName("")).toBeNull();
  });

  it("knows an address from a name: Explain would match an address as an answer's, not as a request", () => {
    for (const a of ["192.0.2.1", "2001:db8::1", "[2001:db8::1]", "::ffff:192.0.2.1"]) expect(isAddress(a)).toBe(true);
    for (const n of ["ads.example", "1.example", "192.0.2", "dead.beef"]) expect(isAddress(n)).toBe(false);
  });

  it("names an outcome that is an object by its key", () => {
    expect(outcomeName("block")).toBe("block");
    expect(outcomeName({ rewrite: { cname: "x" } })).toBe("rewrite");
    expect(outcomeName({ host_mapping: ["192.0.2.1"] })).toBe("host_mapping");
    expect(outcomeName(null)).toBe("other");
  });

  it("validates domain names strictly and allows strict IP literals only for bundle checks", () => {
    expect(validateDomainInput(" Ads.Example.NET. ")).toBe("ads.example.net");
    expect(validateDomainInput("_dmarc.example.net")).toBe("_dmarc.example.net");
    expect(validateDomainInput("bücher.example")).toBe("xn--bcher-kva.example");
    expect(validateDomainInput(`${"a".repeat(63)}.example.net`)).toBe(`${"a".repeat(63)}.example.net`);

    const badDomains = [
      "",
      "   ",
      "www..example.net",
      ".example.net",
      "example.net..",
      "-bad.example.net",
      "bad-.example.net",
      `${"a".repeat(64)}.example.net`,
      `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(62)}`,
      "http://ads.example.net",
      "ads.example.net/path",
      "bücher.example:8080",
      "192.0.2.1",
      "999.999.999.999",
      "2001:db8::1",
      "[2001:db8::1]",
    ];
    for (const bad of badDomains) {
      expect(validateDomainInput(bad), `domain should be rejected: ${bad}`).toBeNull();
    }

    // A record can hold a name spelled like an IPv4 address; the syntax and length checks stay.
    const numericNames = ["192.0.2.1", "999.999.999.999"];
    for (const name of numericNames) expect(validateRecordedName(name)).toBe(name);
    for (const bad of badDomains.filter((d) => !numericNames.includes(d))) {
      expect(validateRecordedName(bad), `recorded name should be rejected: ${bad}`).toBeNull();
    }
    expect(validateRecordedName(" Ads.Example.NET. ")).toBe("ads.example.net");

    expect(validateBundleCheckInput("ads.example.net")).toBe("ads.example.net");
    expect(validateBundleCheckInput("192.0.2.1")).toBe("192.0.2.1");
    expect(validateBundleCheckInput("2001:db8::1")).toBe("2001:db8::1");
    expect(validateBundleCheckInput("[2001:db8::1]")).toBe("2001:db8::1");
    for (const bad of ["www..example.net", "foo/bar", "999.999.999.999", "01.2.3.4", "2001:db8:::1", `${"a".repeat(64)}.example.net`]) {
      expect(validateBundleCheckInput(bad), `bundle check should reject: ${bad}`).toBeNull();
    }
  });

  it("holds a name in a zone by whole labels", () => {
    expect(underZone("A.Example.", "example")).toBe(true);
    expect(underZone("wlan.example", "lan.example")).toBe(false);
  });

  it("tells a rewrite that gives records from one that refuses", () => {
    expect(answersWithRecords({ rewrite: { cname: "safe.example" } })).toBe(true);
    expect(answersWithRecords({ rewrite: { records: [[1, { ip: "203.0.113.7" }]] } })).toBe(true);
    for (const refusal of ["block", { rewrite: { rcode: 3 } }, { rewrite: { records: [] } }]) expect(answersWithRecords(refusal)).toBe(false);
    // A hosts mapping answers only with the null IP response, and only with addresses of the asked family.
    const v4 = { host_mapping: ["192.0.2.10"] };
    expect(answersWithRecords(v4, "A", "null_ip")).toBe(true);
    expect(answersWithRecords(v4, "AAAA", "null_ip")).toBe(false);
    expect(answersWithRecords({ host_mapping: ["2001:db8::10"] }, "AAAA", "null_ip")).toBe(true);
    expect(answersWithRecords(v4, "TXT", "null_ip")).toBe(false);
    expect(answersWithRecords(v4, "A", "nxdomain")).toBe(false);
  });
});
