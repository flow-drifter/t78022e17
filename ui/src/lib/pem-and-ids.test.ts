// Certificate PEM validation, LAN CA root decoding/fingerprinting, entity ID derivation, IP parsing, and OpenAPI schema lookups.
import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { derFingerprint, holdsPrivateKey, MAX_PEM_BYTES, pemProblem, rootCertificate } from "./pem";
import { generateEntityId, idFromName, isDnsLabel, isProfileId, isSlug, profileIdFromName, slugFromName } from "./ids";
import { isIpAddress, isIpv4Address, isIpv6Address } from "./ip";
import { componentSchema } from "./openapi";

const SAMPLE_CERT = `-----BEGIN CERTIFICATE-----\n${btoa("example-der-certificate-bytes")}\n-----END CERTIFICATE-----\n`;

describe("PEM validation and LAN CA root decoding", () => {
  it("accepts valid PEM blocks and rejects private keys, trailing text, unclosed blocks, and oversized input", () => {
    expect(pemProblem("", true)).toBeNull();
    expect(pemProblem("", false)).toMatch(/Paste one or more certificates/);
    expect(pemProblem(SAMPLE_CERT, false)).toBeNull();
    expect(pemProblem(`${SAMPLE_CERT}\n${SAMPLE_CERT}`, false)).toBeNull();

    expect(pemProblem("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", false)).toMatch(/never paste a key/i);
    expect(pemProblem("extra text\n" + SAMPLE_CERT, false)).toMatch(/remove the text outside/);
    expect(pemProblem("-----BEGIN CERTIFICATE-----\nAAAA\n-----BEGIN CERTIFICATE-----", false)).toMatch(/not closed/);
    expect(pemProblem("-----BEGIN CERTIFICATE-----\nAAAA", false)).toMatch(/not closed/);
    expect(pemProblem("a".repeat(MAX_PEM_BYTES + 1), true)).toMatch(/at most 64 KiB/);
  });

  it.each(["PRIVATE KEY", "RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY", "PRIVATE  KEY", "PRIVATE\u00a0KEY", "PRIVATEKEY"])("finds a %s beside a certificate", (label) => {
    expect(holdsPrivateKey(SAMPLE_CERT)).toBe(false);
    expect(holdsPrivateKey(`${SAMPLE_CERT}-----BEGIN ${label}-----\nAAAA\n-----END ${label}-----`)).toBe(true);
  });

  it("decodes a single root certificate, re-encodes canonical PEM, and rejects missing, multiple, or corrupt certificates", async () => {
    expect(rootCertificate("no cert here")).toEqual({ why: "the answer holds no certificate" });
    expect(rootCertificate(`${SAMPLE_CERT}\n${SAMPLE_CERT}`)).toEqual({ why: "the answer holds 2 certificates, not the one root" });
    expect(rootCertificate("-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----")).toEqual({
      why: "the certificate in the answer can't be read",
    });

    const parsed = rootCertificate(`ignored preamble\n${SAMPLE_CERT}\nignored trailer`);
    expect("der" in parsed).toBe(true);
    if ("der" in parsed) {
      expect(parsed.pem).toBe(SAMPLE_CERT);
      const fp = await derFingerprint(parsed.der);
      const expected = createHash("sha256").update(parsed.der).digest("hex");
      expect(fp).toBe(`SHA256:${expected}`);
    }
  });
});

describe("entity IDs, DNS labels, IP addresses, and OpenAPI schema lookups", () => {
  it("gives a new object another id than the one of the page that adds it", () => {
    expect(idFromName("New")).toBe("new-2");
    expect(profileIdFromName(" new! ")).toBe("new-2");
    expect(idFromName("New York")).toBe("new-york");
    expect(slugFromName("New")).toBe("new");
  });

  it("derives slugs and profile IDs without trailing -all and checks Core validation rules", () => {
    expect(slugFromName("  Home & Guest Wi-Fi!  ")).toBe("home-guest-wi-fi");
    expect(profileIdFromName("Kids All")).toBe("kids");
    expect(profileIdFromName("Kids-All-All")).toBe("kids");
    expect(profileIdFromName("Family All")).toBe("family");
    expect(slugFromName("Family All")).toBe("family-all");

    expect(isSlug("hagezi_pro-1")).toBe(true);
    expect(isSlug("-bad")).toBe(false);
    expect(isSlug("Bad")).toBe(false);

    expect(isDnsLabel("kids-1")).toBe(true);
    expect(isDnsLabel("a")).toBe(true);
    expect(isDnsLabel("-kids")).toBe(false);
    expect(isDnsLabel("kids-")).toBe(false);
    expect(isDnsLabel("a".repeat(64))).toBe(false);

    expect(isProfileId("kids")).toBe(true);
    expect(isProfileId("kids-all")).toBe(false);
  });

  it("generates unique lowercase UUID v4 slug IDs with and without crypto.randomUUID", () => {
    const uuidV4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
    const first = generateEntityId();
    const second = generateEntityId();
    expect(first).toMatch(uuidV4);
    expect(second).toMatch(uuidV4);
    expect(first).not.toBe(second);
    expect(isSlug(first)).toBe(true);
    expect(isSlug(second)).toBe(true);

    const orig = Object.getOwnPropertyDescriptor(crypto, "randomUUID");
    try {
      Object.defineProperty(crypto, "randomUUID", { value: undefined, configurable: true });
      const fallback = generateEntityId();
      expect(fallback).toMatch(uuidV4);
      expect(isSlug(fallback)).toBe(true);
    } finally {
      if (orig) Object.defineProperty(crypto, "randomUUID", orig);
      else vi.restoreAllMocks();
    }
  });

  it("validates IPv4 and IPv6 addresses strictly", () => {
    expect(isIpv4Address("192.0.2.1")).toBe(true);
    expect(isIpv4Address("0.0.0.0")).toBe(true);
    expect(isIpv4Address("01.2.3.4")).toBe(false);
    expect(isIpv4Address("256.0.0.1")).toBe(false);
    expect(isIpv6Address("2001:db8::1")).toBe(true);
    expect(isIpv6Address("::1")).toBe(true);
    expect(isIpv6Address("2001:db8::g")).toBe(false);
    expect(isIpAddress("192.0.2.1")).toBe(true);
    expect(isIpAddress("2001:db8::1")).toBe(true);
    expect(isIpAddress("[::1]")).toBe(false);
  });

  it("reads component schemas from openapi.json", () => {
    expect(componentSchema("Settings").properties).toBeDefined();
  });
});
