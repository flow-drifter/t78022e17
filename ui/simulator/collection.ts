// The configuration entities as Core keeps them: each as the intent that was saved, read back resolved over its
// preset and Core's defaults (docs/decisions/0220-shared-configuration-and-live-defaults.md).
import type { EntityTypes } from "../src/api/entities";
import type { EdgeDef } from "../src/api/types";
import { random } from "./ids";
import type { Schemas } from "./routes";

export type Entities = EntityTypes & { edges: EdgeDef };
export type Kind = keyof Entities;
/** A stored intent: the fields a save sent. */
export type Intent = Record<string, unknown> & { id?: string | null };
export type Resolve = (stored: Record<string, unknown>) => Schemas["View"];

/** For entities that run with what was saved. */
const asSaved: Resolve = (stored) => ({ stored, inherited: {}, effective: stored, provenance: {}, chain: [] });

/** Records that Core makes from others, such as the members that an upstream group's preset gives it. */
export interface Derived<K extends Kind> {
  list: () => Entities[K][];
  get: (id: string) => Entities[K] | undefined;
}

interface Row<T> {
  intent: Intent;
  revision: string;
  effective: T;
}

export class Collection<K extends Kind> {
  readonly kind: K;
  readonly #resolve: Resolve;
  readonly #derived: Derived<K> | undefined;
  readonly #rows = new Map<string, Row<Entities[K]>>();
  #saves = 0;

  constructor(kind: K, resolve: Resolve = asSaved, derived?: Derived<K>) {
    this.kind = kind;
    this.#resolve = resolve;
    this.#derived = derived;
  }

  list(): Entities[K][] {
    return [...[...this.#rows.values()].map((row) => row.effective), ...(this.#derived?.list() ?? [])];
  }

  /** The ids of what was saved, without derived records. */
  ids(): string[] {
    return [...this.#rows.keys()];
  }

  has(id: string): boolean {
    return this.get(id) !== undefined;
  }

  /** What the entity runs with. */
  get(id: string | null | undefined): Entities[K] | undefined {
    return this.#rows.get(id ?? "")?.effective ?? this.#derived?.get(id ?? "");
  }

  /** What was saved. */
  intent(id: string): Intent | undefined {
    return this.#rows.get(id)?.intent;
  }

  revision(id: string): string | undefined {
    return this.#rows.get(id)?.revision;
  }

  /** Core's view of the entity (`GET …/{id}/resolved`). */
  view(id: string): Schemas["View"] | undefined {
    const row = this.#rows.get(id);
    return row && { ...this.#resolve(row.intent), revision: row.revision };
  }

  /** Core's view of a draft. */
  draft(intent: Record<string, unknown>): Schemas["View"] {
    return this.#resolve(intent);
  }

  save(def: Entities[K]): Entities[K] {
    const intent = structuredClone(def) as Intent;
    const id = intent.id ?? "";
    const effective = this.#resolve(intent).effective as Entities[K];
    this.#rows.set(id, { intent, effective, revision: random(`${this.kind}:${id}:${this.#saves++}`, 32) });
    return effective;
  }

  remove(id: string) {
    this.#rows.delete(id);
  }
}
