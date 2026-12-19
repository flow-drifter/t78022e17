import { certificates } from "virtual:review-data";
import { pemProblem } from "../src/lib/pem";

function isCompleteDerSequence(binary: string): boolean {
  if (binary.length < 2 || binary.charCodeAt(0) !== 0x30) return false;
  const firstLen = binary.charCodeAt(1);
  if (firstLen < 0x80) return firstLen > 0 && 2 + firstLen === binary.length;
  if (firstLen === 0x80 || firstLen === 0xff) return false;
  const lenBytes = firstLen & 0x7f;
  if (lenBytes > 4 || 2 + lenBytes > binary.length) return false;
  if (binary.charCodeAt(2) === 0x00) return false;
  let payloadLen = 0;
  for (let i = 0; i < lenBytes; i++) {
    payloadLen = payloadLen * 256 + binary.charCodeAt(2 + i);
  }
  return payloadLen >= 0x80 && 2 + lenBytes + payloadLen === binary.length;
}

// Only Core can inspect a new certificate. Keep unknown positions in mixed bundles.
export function readCertificates(pem: string, includeMozilla: boolean) {
  const problem = pemProblem(pem, includeMozilla);
  if (problem) throw Error(problem);
  const blocks = pem.split("-----BEGIN CERTIFICATE-----").slice(1);
  if (blocks.length > 256) throw Error("A trust store holds at most 256 certificates.");
  return blocks.map((block, index) => {
    const body = block.replace("-----END CERTIFICATE-----", "").replace(/\s/g, "");
    try {
      const binary = atob(body);
      if (!isCompleteDerSequence(binary) || btoa(binary) !== body) throw Error();
    } catch {
      throw Error(`Certificate ${index + 1} is invalid. Paste a complete X.509 certificate in PEM format.`);
    }
    return certificates[body] ?? null;
  });
}
