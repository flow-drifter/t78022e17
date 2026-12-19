import { describe, expect, it } from "vitest";
import { HOME_CA_PEM } from "../demo/home-ca";
import { readCertificates } from "./certificates";

const wrapPem = (body: string) => `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----\n`;

const [HOME_CA_1, HOME_CA_2] = [
  ...HOME_CA_PEM.matchAll(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g),
].map((m) => m[0]);

describe("readCertificates DER envelope validation", () => {
  it("rejects bare sequence tags, empty sequences, incomplete lengths, non-canonical lengths, and truncated or trailing payloads", () => {
    const firstBody = HOME_CA_1!.replace(/-----[A-Z ]+-----|\s+/g, "");
    const firstBytes = atob(firstBody);
    const truncatedCert = btoa(firstBytes.slice(0, -1));
    const trailingCert = btoa(firstBytes + "\x00");

    const invalidBodies = [
      "MA==", // 0x30: sequence tag only
      "MAA=", // 0x30 0x00: empty sequence
      "MAE=", // 0x30 0x01: short-form length missing payload
      "MIE=", // 0x30 0x81: incomplete 1-byte long-form length
      "MII=", // 0x30 0x82: incomplete 2-byte long-form length
      "MIIB", // 0x30 0x82 0x01: missing second byte of long-form length
      "MIAA", // 0x30 0x80 0x00: indefinite BER length
      "MP8=", // 0x30 0xff: reserved ASN.1 length byte
      "MIEA", // 0x30 0x81 0x00: non-canonical leading zero in length
      "MIEBAQ==", // 0x30 0x81 0x01 0x01: non-minimal long-form length (< 0x80)
      "MIGB", // 0x30 0x81 0x81: declared 129-byte payload missing
      truncatedCert, // real cert truncated by 1 byte
      trailingCert, // real cert with 1 trailing garbage byte
    ];

    for (const body of invalidBodies) {
      expect(() => readCertificates(wrapPem(body), false), body).toThrow(/Certificate 1 is invalid/);
    }
  });

  it("keeps fixture summaries for known certs and returns null slots for structurally valid unknown certs", () => {
    // Alter one signature character in a real cert so it stays DER-complete but has no fixture summary.
    const unknownCert = HOME_CA_1!.replace(/([A-Za-z0-9])(?=[\w+/]{6}={0,2}\s*-----END)/, (c) => (c === "A" ? "B" : "A"));
    expect(unknownCert).not.toBe(HOME_CA_1);

    const parsed = readCertificates(`${HOME_CA_1!}\n${unknownCert}\n${HOME_CA_2!}`, false);
    expect(parsed).toHaveLength(3);
    expect(parsed[0]?.subject).toMatch(/Home CA/);
    expect(parsed[1]).toBeNull();
    expect(parsed[2]?.subject).toMatch(/Home CA 2027/);
  });

  it("allows empty PEM only when Mozilla roots are included", () => {
    expect(readCertificates("", true)).toEqual([]);
    expect(() => readCertificates("", false)).toThrow(/Paste one or more certificates/);
  });
});
