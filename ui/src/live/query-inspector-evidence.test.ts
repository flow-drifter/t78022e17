import { describe, expect, it } from "vitest";
import type { Alert } from "@/api/types";
import { verifyAssociatedAlerts } from "./query-inspector-evidence";

type Params = Parameters<typeof verifyAssociatedAlerts>[0];

const at = "2026-07-20T10:00:00Z";
const detail = {
  id: "r-1",
  ts: at,
  received_at: at,
  edge: "e-home",
  qname: "www.example.test",
  qtype: "A",
  answer_id: "a-1",
  device: "tablet",
  client_ip: "192.0.2.15",
} as unknown as Params["detail"];
const exactDnssec = {
  outcome: "bogus",
  zone: "example.test",
  answer_id: "a-1",
  received_at: at,
  edges: ["e-home"],
  clients: ["tablet"],
} as unknown as NonNullable<Params["exactDnssec"]>;

/** Whether the query is linked to its zone's alert with these details. */
function linked(details: Record<string, unknown>, zone = "example.test"): boolean {
  const alert = { id: 1, kind: "dnssec_bogus", details: { zone, edges: ["e-home", "e-other"], ...details } } as unknown as Alert;
  return verifyAssociatedAlerts({ detail, alerts: [alert], exactDnssec, latestDnssecResults: [] }).length === 1;
}

describe("a DNSSEC alert that had no room for everything", () => {
  const other = { name: "other.example.test", qtype: "A", edges: ["e-home"] };
  const elsewhere = { name: "www.example.test", qtype: "A", edges: ["e-other"] };

  it("is linked to a query whose name it left out", () => {
    expect(linked({ names: [other], names_left_out: 3 })).toBe(true);
    expect(linked({ names: [other] })).toBe(false);
    expect(linked({ names: [other], names_left_out: 3, edges: ["e-other"] })).toBe(false);
    expect(linked({ names: [other], names_left_out: 3 }, "another.test")).toBe(false);
    expect(linked({ names: [elsewhere], names_left_out: 3 })).toBe(false);
  });

  it("is linked to a query whose edge or client its name left out", () => {
    expect(linked({ names: [{ ...elsewhere, incomplete: true }] })).toBe(true);
    expect(linked({ names: [elsewhere] })).toBe(false);
    expect(linked({ names: [{ ...elsewhere, incomplete: true }], edges: ["e-other"] })).toBe(false);
  });
});
