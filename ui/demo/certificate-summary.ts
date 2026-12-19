import { X509Certificate } from "node:crypto";
import type { CertificateSummary } from "../src/api/schema";

export function certificateSummary(pem: string): CertificateSummary {
  const cert = new X509Certificate(pem);
  return {
    subject: cert.subject.replace(/\n/g, ", "),
    issuer: cert.issuer.replace(/\n/g, ", "),
    not_before: cert.validFromDate.toISOString(),
    not_after: cert.validToDate.toISOString(),
    ca: cert.ca,
  };
}
