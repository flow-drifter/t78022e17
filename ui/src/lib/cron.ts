// A small 5-field cron reader (UTC) that previews a feed provider's next run times. Core accepts more
// forms (seconds, `L`, `W`, `#`, `FRI-SUN`, a `*` in a list of days), so an expression this can't read
// has no preview but may be right: core judges it on save.

interface Field {
  min: number;
  max: number;
  names?: ReadonlyMap<string, number>;
  /** Day of month or day of week: `?` is `*` there. */
  day?: boolean;
}

const FIELDS: readonly [Field, Field, Field, Field, Field] = [
  { min: 0, max: 59 },
  { min: 0, max: 23 },
  { min: 1, max: 31, day: true },
  {
    min: 1,
    max: 12,
    names: new Map([
      ["jan", 1],
      ["feb", 2],
      ["mar", 3],
      ["apr", 4],
      ["may", 5],
      ["jun", 6],
      ["jul", 7],
      ["aug", 8],
      ["sep", 9],
      ["oct", 10],
      ["nov", 11],
      ["dec", 12],
    ]),
  },
  {
    min: 0,
    max: 7,
    day: true,
    names: new Map([
      ["sun", 0],
      ["mon", 1],
      ["tue", 2],
      ["wed", 3],
      ["thu", 4],
      ["fri", 5],
      ["sat", 6],
    ]),
  },
];

const MACROS: ReadonlyMap<string, string> = new Map([
  ["@hourly", "0 * * * *"],
  ["@daily", "0 0 * * *"],
  ["@midnight", "0 0 * * *"],
  ["@weekly", "0 0 * * 0"],
  ["@monthly", "0 0 1 * *"],
  ["@yearly", "0 0 1 1 *"],
  ["@annually", "0 0 1 1 *"],
]);

function parseValue(s: string, f: Field): number | null {
  const named = f.names?.get(s.toLowerCase());
  if (named !== undefined) return named;
  if (!/^\d+$/.test(s)) return null;
  const n = Number(s);
  return n >= f.min && n <= f.max ? n : null;
}

function parseField(text: string, f: Field): Set<number> | null {
  const out = new Set<number>();
  // Whether core takes such a list of days for every day depends on where its `*` stands.
  if (f.day && text.includes(",") && /[*?]/.test(text)) return null;
  for (const part of text.split(",")) {
    const [range = "", stepText, extraStep] = part.split("/");
    if (extraStep !== undefined) return null;
    const step = stepText === undefined ? 1 : Number(stepText);
    if (!Number.isInteger(step) || step < 1) return null;
    let lo: number;
    let hi: number;
    if (range === "*" || (range === "?" && f.day)) {
      lo = f.min;
      hi = f.max;
    } else if (range.includes("-")) {
      const [a = "", b = "", extraBound] = range.split("-");
      if (extraBound !== undefined) return null;
      const pa = parseValue(a, f);
      // Sunday ends a range as 7 in core, not as 0.
      const pb = b.toLowerCase() === "sun" ? null : parseValue(b, f);
      if (pa === null || pb === null || pa > pb) return null;
      lo = pa;
      hi = pb;
    } else {
      const v = parseValue(range, f);
      // Core refuses a step from a single value (`0/10`).
      if (v === null || stepText !== undefined) return null;
      lo = v;
      hi = v;
    }
    for (let v = lo; v <= hi; v += step) out.add(v);
  }
  return out;
}

export interface Cron {
  minute: Set<number>;
  hour: Set<number>;
  dom: Set<number>;
  month: Set<number>;
  dow: Set<number>;
  domAny: boolean;
  dowAny: boolean;
}

export function parseCron(expr: string): Cron | null {
  const trimmed = expr.trim();
  const text = MACROS.get(trimmed.toLowerCase()) ?? trimmed;
  const parts = text.split(/\s+/);
  if (parts.length !== 5) return null;
  const [p0, p1, p2, p3, p4] = parts as [string, string, string, string, string];
  const minute = parseField(p0, FIELDS[0]);
  const hour = parseField(p1, FIELDS[1]);
  const dom = parseField(p2, FIELDS[2]);
  const month = parseField(p3, FIELDS[3]);
  const dow = parseField(p4, FIELDS[4]);
  if (!minute || !hour || !dom || !month || !dow) return null;
  if (dow.has(7)) {
    dow.delete(7);
    dow.add(0);
  }
  return {
    minute,
    hour,
    dom,
    month,
    dow,
    domAny: p2 === "*" || p2 === "?",
    dowAny: p4 === "*" || p4 === "?",
  };
}

function matchesDay(c: Cron, d: Date): boolean {
  const dom = c.dom.has(d.getUTCDate());
  const dow = c.dow.has(d.getUTCDay());
  // Standard cron: when both day fields are restricted, either matches.
  if (!c.domAny && !c.dowAny) return dom || dow;
  return dom && dow;
}

/** The next `count` run times after `from`, in UTC (bounded search: nine years, since 29
 * February can be eight away); null when this reader can't read the expression. */
export function nextRuns(expr: string, count = 3, from = new Date()): Date[] | null {
  const c = parseCron(expr);
  if (!c) return null;
  const out: Date[] = [];
  const t = new Date(Math.floor(from.getTime() / 60000) * 60000 + 60000);
  const limit = from.getTime() + 9 * 366 * 86_400_000;
  while (out.length < count && t.getTime() < limit) {
    if (!c.month.has(t.getUTCMonth() + 1) || !matchesDay(c, t)) {
      t.setUTCDate(t.getUTCDate() + 1);
      t.setUTCHours(0, 0, 0, 0);
      continue;
    }
    if (!c.hour.has(t.getUTCHours())) {
      t.setUTCHours(t.getUTCHours() + 1, 0, 0, 0);
      continue;
    }
    if (!c.minute.has(t.getUTCMinutes())) {
      t.setUTCMinutes(t.getUTCMinutes() + 1, 0, 0);
      continue;
    }
    out.push(new Date(t));
    t.setUTCMinutes(t.getUTCMinutes() + 1, 0, 0);
  }
  return out;
}
