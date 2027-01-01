// Chart lines: what is counted from the queries, and what Core and the gateways measure of themselves. Both are missing
// where nobody could measure: before the installation, while Core was down, and while a gateway was offline.
import type { ChartLine } from "../../../src/api/types";
import type { Core } from "../../core";
import { seedOf } from "../../ids";
import { HOUR, MINUTE, SECOND, type Range } from "../../time";
import { dayShape, type Query } from "./queries";

export type Value = number | null;

const phases = new Map<string, number>();
function phaseOf(seed: string): number {
  let phase = phases.get(seed);
  if (phase === undefined) {
    phase = (seedOf(seed) % 628) / 100;
    phases.set(seed, phase);
  }
  return phase;
}

/** A number between -1 and 1 that wanders with the time, the same for everyone who asks. */
export function wander(seed: string, at: number): number {
  const phase = phaseOf(seed);
  return 0.5 * Math.sin(at / (71 * MINUTE) + phase) + 0.3 * Math.sin(at / (17 * MINUTE) + 2 * phase) + 0.2 * Math.sin(at / (9 * HOUR) + 3 * phase);
}

/** How busy the house is, from 0 to 1. */
export const load = (at: number) => dayShape(at, "family");

export class Steps {
  readonly core: Core;
  readonly stepS: number;
  readonly #from: number;
  readonly #step: number;
  readonly count: number;
  /** The gateways that the lines are of, and whether each has its own. */
  readonly edges: readonly string[];
  readonly apart: boolean;

  constructor(core: Core, range: Range, edge: string | undefined) {
    this.core = core;
    this.stepS = range.stepS;
    this.#step = range.stepS * SECOND;
    this.#from = Math.floor(range.from / this.#step);
    this.count = Math.max(1, Math.ceil(range.to / this.#step) - this.#from);
    this.apart = edge !== undefined && edge !== "all";
    const known = core.world.gateways.map((g) => g.id).filter((id) => !this.apart || core.config.edges.has(id));
    this.edges = this.apart && edge !== "each" ? known.filter((id) => id === edge) : known;
  }

  /** When a step begins. */
  at(i: number): number {
    return (this.#from + i) * this.#step;
  }

  /** Whether Core took any reading in a step. */
  measured(i: number): boolean {
    const [from, to] = [this.at(i), this.at(i) + this.#step];
    const { core } = this;
    if (from >= core.now() || to <= core.startedAt - core.areas.system.installedMs()) return false;
    return !core.outages.some((o) => from >= o.from && to <= o.to);
  }

  /** Whether a gateway reported in a step. */
  reported(edge: string, i: number): boolean {
    const { offlineFor = -Infinity, connectedAt = -Infinity } = this.core.world.gateways.find((g) => g.id === edge) ?? {};
    return this.measured(i) && this.at(i + 1) > connectedAt && (offlineFor === -Infinity || this.at(i) < this.core.startedAt - offlineFor);
  }

  line(name: string, labels: Record<string, string>, edge: string | null, value: (i: number) => Value): ChartLine {
    return { name, labels, edge, points: Array.from({ length: this.count }, (_, i) => [(this.#from + i) * this.stepS, value(i)]) };
  }

  /** The step that holds a moment; undefined for one outside the chart. */
  stepOf(at: number): number | undefined {
    const i = Math.floor(at / this.#step) - this.#from;
    return i >= 0 && i < this.count ? i : undefined;
  }

  /** What happened at some moments, added up by step. */
  sums(events: readonly { at: number; n: number }[]): number[] {
    const sums = new Array<number>(this.count).fill(0);
    for (const { at, n } of events) {
      const i = this.stepOf(at);
      if (i !== undefined) sums[i] = (sums[i] ?? 0) + n;
    }
    return sums;
  }

  /** What Core measures of itself. */
  ofCore(name: string, labels: Record<string, string>, value: (at: number) => Value): ChartLine {
    return this.line(name, labels, null, (i) => (this.measured(i) ? value(this.at(i)) : null));
  }

  /** What each gateway measures: a line for each, or one of their sum. */
  ofGateways(name: string, labels: Record<string, string>, value: (edge: string, i: number) => Value, together: "sum" | "mean" = "sum"): ChartLine[] {
    const reading = (edge: string, i: number) => (this.reported(edge, i) ? value(edge, i) : null);
    if (this.apart) return this.edges.map((edge) => this.line(name, labels, edge, (i) => reading(edge, i)));
    if (this.edges.length === 0) return [];
    return [this.line(name, labels, null, (i) => {
      const values = this.edges.map((edge) => reading(edge, i)).filter((v) => v !== null);
      if (values.length === 0) return null;
      const sum = values.reduce((a, b) => a + b, 0);
      return together === "sum" ? sum : sum / values.length;
    })];
  }

  /** Counts queries by step under the keys that `keysOf` gives them. */
  tally(keysOf: (q: Query) => readonly string[]): { of: (key: string, i: number) => number; keys: string[] } {
    const counts = new Map<string, number[]>();
    for (const q of this.core.areas.traffic.log.between(this.at(0), this.at(this.count))) {
      const i = Math.floor(q.at / this.#step) - this.#from;
      for (const key of keysOf(q)) {
        const line = counts.get(key) ?? new Array<number>(this.count).fill(0);
        line[i] = (line[i] ?? 0) + 1;
        counts.set(key, line);
      }
    }
    return { of: (key, i) => counts.get(key)?.[i] ?? 0, keys: [...counts.keys()].sort((a, b) => a.localeCompare(b)) };
  }
}
