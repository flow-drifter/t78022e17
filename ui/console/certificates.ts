import { AsnParser } from "@peculiar/asn1-schema";
import { Certificate } from "@peculiar/asn1-x509";
import { fromBER } from "asn1js";
import { pemProblem } from "../src/lib/pem";

// The standalone HTML has no Core or Node certificate service. Parse the saved
// bundle locally for display. Core checks trust-anchor suitability in production.
export function readCertificates(pem: string, includeMozilla: boolean) {
  const problem = pemProblem(pem, includeMozilla);
  if (problem) throw Error(problem);
  const blocks = pem.split("-----BEGIN CERTIFICATE-----").slice(1);
  if (blocks.length > 256) throw Error("A trust store holds at most 256 certificates.");
  return blocks.map((block, index) => {
    try {
      const body = block.replace("-----END CERTIFICATE-----", "").replace(/\s/g, "");
      const binary = atob(body);
      if (btoa(binary) !== body) throw Error();
      const der = Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
      const { offset, result } = fromBER(der);
      if (offset !== der.length || result.error) throw Error();
      const { subject, validity } = AsnParser.fromASN(result, Certificate).tbsCertificate;
      const attributes = subject.flat();
      const commonName = attributes.find((a) => a.type === "2.5.4.3");
      const name = commonName?.value.toString() || attributes.map((a) => a.value.toString()).join(", ");
      return { name: name || `Certificate ${index + 1}`, expires: validity.notAfter.getTime().toISOString() };
    } catch {
      throw Error(`Certificate ${index + 1} is invalid. Paste a complete X.509 certificate in PEM format.`);
    }
  });
}
