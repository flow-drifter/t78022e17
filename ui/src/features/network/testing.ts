// An edge's status over core's captured answer, for the network features' tests.
import fixtures from "@/test/fixtures/core.json";
import type { EdgeStatusView } from "@/api/types";

export type Rec = Record<string, unknown>;
const fx = fixtures as unknown as Record<string, unknown>;

/** The captured edge (`gw <img …>`, UniFi, never connected) and its status. */
export const EDGE_ID = "e-cacc845b";
export const STATUS = fx[`/edges/${EDGE_ID}/status`] as Rec;
export const HELLO = {
  addr: "192.168.1.1:50000",
  arch: "aarch64",
  at: "2026-11-23T10:41:00Z",
  boot: "b1",
  edge_version: "0.1.0",
  firmware: "4.1.13",
  firmware_changed_at: null,
  kernel: "5.15",
  mem_total: 3_000_000_000,
  os: "UniFi OS",
  platform: "unifi",
  starts: 1,
  updates_enabled: true,
};

/** An edge's status: online with a hello, and the named versions applied, unless said otherwise. */
export function edgeStatus(over: Rec = {}, opts: { applied?: boolean; edge?: string; name?: string } = {}): EdgeStatusView {
  const applied = opts.applied ?? true;
  const named = (STATUS.named as Rec[]).map((n) => ({ ...n, active_at: applied ? "2026-11-23T10:41:05Z" : null }));
  return {
    ...STATUS,
    edge: opts.edge ?? EDGE_ID,
    name: opts.name ?? (STATUS.name as string),
    online: true,
    last_seen: "2026-11-23T10:41:30Z",
    hello: HELLO,
    session: { addr: "192.168.1.1:50000", since: "2026-11-23T10:41:00Z", boot: "b1" },
    named,
    ...over,
  } as unknown as EdgeStatusView;
}
