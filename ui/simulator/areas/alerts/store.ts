// The alerts and their history, as Core keeps them (apps/picket-core/src/alerts.rs): one for each `dedupe_key`, which
// counts up while it is open and opens again when its cause returns.
import catalogue from "../../../src/test/fixtures/alert-kinds.json" with { type: "json" };
import type { Alert } from "../../../src/api/types";
import type { Core } from "../../core";
import { Refusal, type Schemas } from "../../routes";
import { iso, SECOND } from "../../time";
import type { NewAlert } from "../alerts";
import { pastAlerts, type Past } from "./samples";
import { standing } from "./standing";

type Entry = Schemas["HistoryEntry"];
interface Row {
  alert: Alert;
  /** Oldest first. */
  history: Entry[];
  dropped: number;
}

/** How long Core takes to find again what somebody resolved while it lasts. */
const AGAIN_MS = 8 * SECOND;
/** The history that Core keeps of one alert. */
const KEPT_ENTRIES = 100;
const FIRST_ID = 101;
const KINDS = new Map(catalogue.map((k) => [k.kind, k]));

const blank = { details: {}, edge: null, feed: null, feed_provider: null, bundle: null, count: 1, resolved_by_hand: false, resolved_at: null } as const;
const typeOf = (kind: string): Alert["type"] => (KINDS.get(kind)?.type === "security" ? "security" : "operational");
const isArea = (area: string | undefined): area is Alert["area"] => area === "traffic" || area === "lists" || area === "health";
function areaOf(kind: string): Alert["area"] {
  const area = KINDS.get(kind)?.area;
  return isArea(area) ? area : "health";
}

export class AlertStore {
  readonly #core: Core;
  readonly #rows = new Map<number, Row>();
  readonly #byKey = new Map<string, Row>();
  /** The keys of the alerts that go with their cause. */
  readonly #standing = new Set<string>();
  /** Until when Core hasn't found again what was resolved or deleted by hand. */
  readonly #quiet = new Map<string, number>();
  #nextId = FIRST_ID;
  #seeded = false;
  #syncing = false;

  constructor(core: Core) {
    this.#core = core;
  }

  /** Made when they are first asked for: they tell of what the other areas have. */
  #seed() {
    if (this.#seeded) return;
    this.#seeded = true;
    this.#syncing = true;
    const core = this.#core;
    const holding = standing(core);
    const past = pastAlerts(core, new Set(holding.map((s) => s.kind)));
    const all: Past[] = [...past, ...holding.map(({ since, ...s }) => ({ ...s, raised: [Math.min(since, core.startedAt)] }))];
    for (const s of holding) this.#standing.add(s.dedupe_key);
    for (const a of all.sort((x, y) => (x.raised[0] ?? 0) - (y.raised[0] ?? 0))) this.#add(a);
    core.areas.alerts.allows.seedRefusal((g) => {
      const edge = g.device.edge;
      const name = core.config.edges.get(edge)?.name ?? edge;
      return this.#add({
        kind: "temporary_allow_refused", severity: "warning", title: `Temporary allow refused for ${g.device.mac} on ${name}`, dedupe_key: `temporary_allow_refused:${edge}:${g.id}`, edge, raised: [g.at],
        details: { edge, grant: g.id, record: g.record, device: g.device.mac, source_addr: g.address, name: g.target, profile: g.profile, code: g.code, reason: g.reason },
      }).alert.id;
    });
    this.#syncing = false;
  }

  #add({ raised, resolved, byHand = false, ...given }: Past): Row {
    const [first = this.#core.now()] = raised;
    const last = raised.at(-1) ?? first;
    const alert: Alert = {
      ...blank, type: typeOf(given.kind), area: areaOf(given.kind), ...given, id: this.#nextId++, count: given.count ?? raised.length, first_seen: iso(first), last_seen: iso(last),
      state: resolved === undefined ? "open" : "resolved", resolved_by_hand: byHand, resolved_at: resolved === undefined ? null : iso(resolved),
    };
    const history = raised.map((at, i): Entry => ({ at: iso(at), change: i ? "repeated" : "raised", detail: given.details ?? {} }));
    if (resolved !== undefined) history.push({ at: iso(resolved), change: "resolved", detail: byHand ? { by: "hand" } : null });
    const row = { alert, history: history.slice(-KEPT_ENTRIES), dropped: Math.max(0, alert.count - raised.length) + Math.max(0, history.length - KEPT_ENTRIES) };
    this.#rows.set(alert.id, row);
    this.#byKey.set(alert.dedupe_key, row);
    return row;
  }

  /** Open ones first, then the more severe, then the last seen. */
  all(): Alert[] {
    this.sync();
    const severity = { critical: 0, warning: 1, info: 2 };
    return [...this.#rows.values()].map((r) => r.alert).sort((a, b) =>
      Number(a.state === "resolved") - Number(b.state === "resolved") || severity[a.severity] - severity[b.severity] || b.last_seen.localeCompare(a.last_seen) || b.id - a.id);
  }

  history(id: number): { history: Entry[]; history_dropped: number } {
    const row = this.#rows.get(id);
    return { history: row?.history ?? [], history_dropped: row?.dropped ?? 0 };
  }

  /** Raises what has come to hold since the last look, and resolves what no longer does. */
  sync() {
    this.#seed();
    // Working out what holds can ask for the alerts.
    if (this.#syncing) return;
    this.#syncing = true;
    try {
      const holding = new Map(standing(this.#core).map((s) => [s.dedupe_key, s]));
      for (const key of this.#standing) if (!holding.has(key)) this.#end(key);
      for (const [key, { since, ...s }] of holding) this.#hold(key, s, since);
    } finally {
      this.#syncing = false;
    }
  }

  #hold(key: string, alert: NewAlert, since: number) {
    this.#standing.add(key);
    if (this.#byKey.get(key)?.alert.state === "open" || (this.#quiet.get(key) ?? 0) > this.#core.now()) return;
    this.#quiet.delete(key);
    // It can have begun a while ago, which the alert's first time says.
    if (this.#byKey.has(key)) this.#raise(alert);
    else this.#tell(this.#add({ ...alert, raised: [Math.min(since, this.#core.now())] }).alert);
  }

  #end(key: string) {
    this.#standing.delete(key);
    this.#quiet.delete(key);
    this.#clear(key);
  }

  raise(alert: NewAlert): Alert {
    this.#seed();
    return this.#raise(alert);
  }

  #raise(given: NewAlert): Alert {
    const now = this.#core.now();
    const known = this.#byKey.get(given.dedupe_key);
    if (!known) {
      const row = this.#add({ ...given, raised: [now] });
      this.#tell(row.alert);
      return row.alert;
    }
    const change = known.alert.state === "open" ? "repeated" : "reopened";
    known.alert = { ...known.alert, ...given, count: known.alert.count + 1, last_seen: iso(now), state: "open", resolved_by_hand: false, resolved_at: null };
    this.#note(known, change, known.alert.details);
    return known.alert;
  }

  /** The cause is gone: what a person had resolved can't be opened again either. */
  clear(key: string) {
    this.#seed();
    this.#clear(key);
  }

  #clear(key: string) {
    const row = this.#byKey.get(key);
    if (!row) return;
    if (row.alert.state === "open") this.#resolve(row, false);
    else if (row.alert.resolved_by_hand) row.alert = { ...row.alert, resolved_by_hand: false };
  }

  #resolve(row: Row, byHand: boolean) {
    row.alert = { ...row.alert, state: "resolved", resolved_by_hand: byHand, resolved_at: iso(this.#core.now()) };
    this.#note(row, "resolved", byHand ? { by: "hand" } : null);
  }

  #note(row: Row, change: string, detail: unknown) {
    row.history.push({ at: iso(this.#core.now()), change, detail });
    if (row.history.length > KEPT_ENTRIES) {
      row.history.shift();
      row.dropped += 1;
    }
    this.#tell(row.alert);
  }

  #tell({ id, kind, count, state }: Alert, deleted = false) {
    this.#core.emit({ type: "alert", data: { alerts: [{ id, kind, count, deleted, state: deleted ? null : state }], alerts_truncated: false, changes: 1 } });
  }

  /** Core looks again a few seconds after a person put an alert away. */
  #lookAgain(key: string) {
    if (!this.#standing.has(key)) return;
    this.#quiet.set(key, this.#core.now() + AGAIN_MS);
    this.#core.after(AGAIN_MS, () => this.sync());
  }

  #row(id: string): Row {
    this.sync();
    const row = this.#rows.get(Number(id));
    if (!row) throw new Refusal(404, "not_found", `no alert ${id}`);
    return row;
  }

  get(id: string): Alert {
    return this.#row(id).alert;
  }

  resolveByHand(id: string): Alert {
    const row = this.#row(id);
    if (row.alert.state === "open") {
      this.#resolve(row, true);
      this.#lookAgain(row.alert.dedupe_key);
    }
    return row.alert;
  }

  reopen(id: string): Alert {
    const row = this.#row(id);
    if (row.alert.state === "open") return row.alert;
    if (!row.alert.resolved_by_hand) throw new Refusal(409, "conflict", `alert ${id} can't be reopened: its cause cleared. It is raised again if the cause returns`);
    row.alert = { ...row.alert, state: "open", resolved_by_hand: false, resolved_at: null };
    this.#quiet.delete(row.alert.dedupe_key);
    this.#note(row, "reopened_by_hand", null);
    return row.alert;
  }

  delete(id: string) {
    const { alert } = this.#row(id);
    this.#rows.delete(alert.id);
    this.#byKey.delete(alert.dedupe_key);
    this.#lookAgain(alert.dedupe_key);
    this.#tell(alert, true);
  }
}
