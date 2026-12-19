import { X509Certificate } from "node:crypto";
import type { CertificateSummary } from "../src/api/schema";

export function certificateSummary(pem: string): CertificateSummary {
  const cert = new X509Certificate(pem);
  return {
    subject: cert.subject.replaceAll("\n", ", "),
    issuer: cert.issuer.replaceAll("\n", ", "),
    not_before: cert.validFromDate.toISOString(),
    not_after: cert.validToDate.toISOString(),
    ca: cert.ca,
  };
}
