// Network reference checks, address validation, proxy endpoints, and UniFi assignment reasons.
import { describe, expect, it } from "vitest";
import {
  crosscheckConflicts,
  encryptedGroupProblem,
  forwardingGroupProblem,
  forwardingUpstreams,
  groupTransport,
  isPlainUpstream,
  lookupGroupOf,
  lookupGroupProblem,
  MAX_ASKED_MEMBERS,
  resolverGroupOf,
  zoneUsers,
} from "./references";
import { canonicalIp } from "./addresses";
import { isProtocol, protocolLabel, PROTOCOLS, proxyEndpoint } from "@/features/proxies/proxy-endpoint";
import { assignmentReason, keyRefused, NEW_KEY } from "@/features/unifi/reasons";
import type { ForwardZoneDef, LookupProviderDef, ProfileDef, ProxyDef, Settings, UpstreamDef, UpstreamGroupDef } from "@/api/types";

const dot = (id: string, ip: string, operator = "cloudflare", name = id): UpstreamDef => ({
  id,
  name,
  protocol: "dot",
  ip,
  port: 853,
  operator,
});

const udp = (id: string, ip = "192.168.1.1"): UpstreamDef => ({
  id,
  name: id,
  protocol: "udp",
  ip,
  port: 53,
});

describe("network references", () => {

  it("reads the group a lookup provider and core's resolver name, and the profiles that list a forward zone", () => {
    const profiles: ProfileDef[] = [
      { id: "p1", name: "Default", upstream_group: "g1", forward_zones: ["z1"] },
      { id: "p2", name: "Kids", upstream_group: "g2", forward_zones: [] },
    ];
    const settings = {
      resolver: { group: "g1" },
    } as Settings;
    const lookups: LookupProviderDef[] = [
      { id: "q9", name: "Quad9", module: "dns", config: { servers: { group: "g1" } } },
      { id: "http1", name: "HTTP", module: "http_json", config: { url: "https://example.test" } },
    ];

    expect(lookupGroupOf(lookups[0]!)).toBe("g1");
    expect(lookupGroupOf(lookups[1]!)).toBeNull();
    expect(resolverGroupOf(settings)).toBe("g1");
    expect(resolverGroupOf({ resolver: "system" } as unknown as Settings)).toBeNull();

    expect(zoneUsers("z1", profiles)).toEqual([expect.objectContaining({ label: "Default" })]);
  });

  it("enforces transport, member-count, and cross-check independence constraints", () => {
    const upstreams = [
      dot("cf1", "1.1.1.1", "Cloudflare", "CF 1"),
      dot("cf2", "1.0.0.1", "cloudflare", "CF 2"),
      dot("q9", "9.9.9.9", "Quad9", "Quad9"),
      dot("dup-ip", "::ffff:1.1.1.1", "Other", "Mapped CF"),
      udp("lan", "192.168.1.1"),
    ];
    expect(isPlainUpstream(upstreams[4])).toBe(true);
    expect(isPlainUpstream(upstreams[0])).toBe(false);
    expect(groupTransport([], upstreams)).toBe("empty");
    expect(groupTransport(["cf1", "q9"], upstreams)).toBe("encrypted");
    expect(groupTransport(["lan"], upstreams)).toBe("plain");
    expect(groupTransport(["cf1", "lan"], upstreams)).toBe("mixed");
    expect(groupTransport(["cf1", "missing"], upstreams)).toBe("unknown");

    expect(encryptedGroupProblem([], upstreams)).toMatch(/no upstreams/);
    expect(encryptedGroupProblem(["lan"], upstreams)).toMatch(/plain DNS/);
    expect(encryptedGroupProblem(["cf1", "missing"], upstreams)).toMatch(/does not exist/);
    const many = Array.from({ length: MAX_ASKED_MEMBERS + 1 }, (_, i) => dot(`u${i}`, `198.51.100.${i + 1}`));
    expect(encryptedGroupProblem(many.map((u) => u.id!), many)).toMatch(/at most 8/);
    expect(encryptedGroupProblem(["cf1", "q9"], upstreams)).toBeNull();

    expect(forwardingGroupProblem(["lan"], upstreams)).toBeNull();
    expect(forwardingGroupProblem(["cf1", "lan"], upstreams)).toMatch(/mixes plain and encrypted/);
    expect(lookupGroupProblem(["lan"], upstreams)).toBeNull();
    expect(lookupGroupProblem(many.map((u) => u.id!), many)).toMatch(/at most 8/);

    const groups: UpstreamGroupDef[] = [
      { id: "main", upstreams: ["cf1"] },
      { id: "lan-group", upstreams: ["lan"] },
    ];
    const profiles: ProfileDef[] = [{ id: "default", upstream_group: "main", forward_zones: ["lan-zone"] }];
    const zones: ForwardZoneDef[] = [{ id: "lan-zone", zone: "home.arpa", group: "lan-group" }];
    const forwarding = forwardingUpstreams(profiles, zones, groups);
    expect([...forwarding.keys()]).toEqual(["cf1", "lan"]);

    expect(crosscheckConflicts(["q9"], upstreams, forwarding)).toEqual([]);
    expect(crosscheckConflicts(["cf1"], upstreams, forwarding)).toEqual([expect.stringMatching(/also forwards your devices' queries/)]);
    expect(crosscheckConflicts(["cf2"], upstreams, forwarding)).toEqual([expect.stringMatching(/run by cloudflare/i)]);
    expect(crosscheckConflicts(["dup-ip"], upstreams, forwarding)).toEqual([expect.stringMatching(/IP address of CF 1/)]);
  });
});

describe("network address helpers, proxy endpoints, and UniFi assignment reasons", () => {
  it("canonicalizes IPs", () => {
    expect(canonicalIp("192.0.2.1")).toBe("192.0.2.1");
    expect(canonicalIp("2001:0db8::0001")).toBe("2001:db8::1");
    expect(canonicalIp("::ffff:192.0.2.1")).toBe("192.0.2.1");
    expect(canonicalIp("not-an-ip")).toBeNull();
  });

  it("formats proxy protocols and endpoints safely", () => {
    expect(PROTOCOLS.map((p) => p.value)).toEqual(["socks5", "http", "https", "mtls_tunnel"]);
    expect(isProtocol("socks5")).toBe(true);
    expect(isProtocol("ftp")).toBe(false);
    expect(protocolLabel(undefined)).toBe("SOCKS5");
    expect(protocolLabel("mtls_tunnel")).toBe("mTLS tunnel");
    expect(proxyEndpoint({ address: "proxy.local:1080" } as ProxyDef)).toBe("socks5://proxy.local:1080");
    expect(proxyEndpoint({ protocol: "https", address: "proxy.local:443" } as ProxyDef)).toBe("https://proxy.local:443");
  });

  it("maps known UniFi assignment reasons without matching Object.prototype keys and identifies key refusals", () => {
    expect(assignmentReason("network_profile")).toBe("Network profile");
    expect(assignmentReason("named_not_permitted")).toBe("Named profile refused");
    expect(assignmentReason("toString")).toBe("toString");
    expect(assignmentReason("constructor")).toBe("constructor");
    expect(keyRefused({ code: "unauthorized" })).toBe(true);
    expect(keyRefused({ code: "forbidden" })).toBe(true);
    expect(keyRefused({ code: "timeout" })).toBe(false);
    expect(keyRefused(null)).toBe(false);
    expect(NEW_KEY).toContain("API key");
  });
});
