import { certificates } from "virtual:review-data";
import { pemProblem } from "../src/lib/pem";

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
      if (!binary.startsWith("\x30") || btoa(binary) !== body) throw Error();
    } catch {
      throw Error(`Certificate ${index + 1} is invalid. Paste a complete X.509 certificate in PEM format.`);
    }
    return certificates[body] ?? null;
  });
}
