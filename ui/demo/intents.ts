// What the demo's profiles and edges store (#71, decision record 0220): their intent, as core
// keeps it, once a page of the demo saved one. A read answers what each runs with, worked out
// from the intent by core's rules (src/test/local-core.ts), and `/resolved` answers core's view of
// the intent, so a value set here that equals its default stays set here.
import type { DemoState } from "./seed";

type Rec = Record<string, unknown>;

const states = new WeakMap<DemoState, { profiles: Map<string, Rec>; edges: Map<string, Rec> }>();

/** The intents the demo keeps of one kind, by id. */
export function intents(s: DemoState, kind: "profiles" | "edges"): Map<string, Rec> {
  let st = states.get(s);
  if (!st) {
    st = { profiles: new Map(), edges: new Map() };
    states.set(s, st);
  }
  return st[kind];
}
