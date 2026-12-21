// What feature tests share beside the mock core (test/mock-api.ts) and the app renderer
// (test/render.tsx): the wait they give a page, a page of a paged list, a stateful list of
// entities, and the controls of the shared patterns found the way a reader finds them.
import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import { expect } from "vitest";
import { session } from "@/api/session";
import { reply, type Call, type Route } from "./mock-api";

/** The wait a `findBy…` gets on a page that loads its module and several reads first. */
export const T = { timeout: 8000 };

export type Rec = Record<string, unknown>;

/** One page of a paged list, as core answers it. */
export const page = (items: unknown[]) => ({ items, next_cursor: null });

/** Opens a select (Radix) by its accessible name and gives its list of options. */
export const optionsOf = async (user: { click: (el: Element) => Promise<void> }, name: string | RegExp) => {
  await user.click(screen.getByRole("combobox", { name }));
  return screen.findByRole("listbox", undefined, T);
};

/** A tab of an object page by its name. */
export const tab = (name: RegExp) => screen.getByRole("tab", { name });

/** The card of a settings page that opens one part of it (patterns/steps.tsx), by its title. */
export const card = (name: RegExp) => screen.getByRole("link", { name });

/** An item of the Preset menu on an object's "Inherits from" line. */
export async function presetItem(user: { click: (el: Element) => Promise<void> }, name: RegExp) {
  await user.click(await screen.findByRole("button", { name: "Preset" }, T));
  return screen.findByRole("menuitem", { name }, T);
}

/** The statement of what a change does, beside the save bar (patterns/impact.tsx). */
export const impact = () => document.querySelector("[data-slot=impact]") as HTMLElement;

/** A stateful list of one kind of configuration entity, as core keeps it. */
export interface EntityStore {
  /** The routes to hand `mockApi`: list, read one, replace, create, delete. */
  routes: Route[];
  /** The entities as they are now. */
  list: () => Rec[];
  get: (id: string) => Rec | undefined;
  /** Changes an entity behind the page's back (another tab, another admin). */
  elsewhere: (id: string, change: (e: Rec) => Rec) => void;
  /** Takes an entity away as a write to another entity does (a provider's save that deletes feeds). */
  remove: (id: string) => void;
  /** Changes what an entity of a kind that stores its intent sets, behind the page's back (#71). */
  elsewhereIntent: (id: string, change: (intent: Rec) => Rec) => void;
  /** The intent such an entity stores now. */
  intent: (id: string) => Rec | undefined;
  /** Runs `change` once, as the next write arrives: a write landing after a save read what it composes from. */
  beforeNextWrite: (change: () => void) => void;
}

/**
 * Core's side of a kind of configuration entity (`bundles`, `feeds`, …): the list, one entity,
 * and the writes that change them, each answered with core's `Outcome`. A page under test then
 * reads back what it saved, and a test can change an entity elsewhere.
 */
/**
 * A kind that stores its intent (#71: profiles): what it sets here (`view(intent)` is core's
 * resolved view of one), and the intent a served entity is taken to have.
 */
export interface LiveKind {
  view: (intent: Rec) => { stored: unknown; effective: unknown };
  intentOf: (entity: Rec) => Rec;
  /** Fields core keeps whatever a save sends (a profile's `system`). */
  kept?: string[];
}

const isRec = (v: unknown): v is Rec => v !== null && typeof v === "object" && !Array.isArray(v);

/** The leaf paths where two values differ (objects walked, anything else whole). */
export function differing(a: unknown, b: unknown, prefix = ""): string[] {
  if (isRec(a) && isRec(b)) return [...new Set([...Object.keys(a), ...Object.keys(b)])].flatMap((k) => differing(a[k], b[k], prefix ? `${prefix}.${k}` : k));
  return JSON.stringify(a) === JSON.stringify(b) ? [] : [prefix];
}

export function atPath(v: unknown, path: string): unknown {
  return path.split(".").reduce<unknown>((cur, k) => (isRec(cur) ? cur[k] : undefined), v);
}

export function putPath(v: Rec, path: string, x: unknown): Rec {
  const [head, ...rest] = path.split(".");
  if (head === undefined) return v;
  if (rest.length === 0) return { ...v, [head]: x };
  return { ...v, [head]: putPath(isRec(v[head]) ? v[head] : {}, rest.join("."), x) };
}

export function entityStore(kind: string, initial: Rec[], live?: LiveKind): EntityStore {
  // A kind that stores its intent keeps it, and answers reads with what it runs with (#71).
  const intents = new Map<string, Rec>(live ? initial.map((e) => [String(e.id), live.intentOf(e)]) : []);
  const effective = (e: Rec) => (live ? (live.view(intents.get(String(e.id)) ?? live.intentOf(e)).effective as Rec) : e);
  let items = live ? initial.map(effective) : initial;
  const one = new RegExp(`^/${kind}/[^/]+$`);
  const idOf = (c: Call) => decodeURIComponent(c.path.split("/")[2] ?? "");
  const find = (c: Call) => items.find((e) => e.id === idOf(c));
  const missing = () => reply(404, { error: { code: "not_found", message: `no such ${kind}` } });
  // A live kind's revision (core's `View.revision`): it moves on every write of the entity, and a
  // write sent with an older `base_revision` is refused as core refuses it.
  const revisions = new Map<string, number>();
  const bump = (id: string) => revisions.set(id, (revisions.get(id) ?? 0) + 1);
  const revisionOf = (id: string) => `r${revisions.get(id) ?? 0}`;
  let pending: (() => void) | null = null;
  /** Stores what a write sends: the intent of a live kind, the entity of another. */
  const written = (id: string, body: Rec): Rec => {
    if (!live) return body;
    const before = items.find((e) => e.id === id);
    const kept = Object.fromEntries((live.kept ?? []).map((k) => [k, before?.[k] ?? (k === "system" ? false : undefined)]));
    intents.set(id, { ...body, ...kept, id });
    bump(id);
    return effective({ id });
  };
  return {
    routes: [
      { method: "GET", path: `/${kind}`, pure: true, body: () => page(items) },
      { method: "GET", path: one, pure: true, body: (c: Call) => find(c) ?? missing() },
      ...(live
        ? [
            {
              method: "GET",
              path: new RegExp(`^/${kind}/[^/]+/resolved$`),
              pure: true,
              body: (c: Call) => {
                const e = find(c);
                return e ? { ...live.view(intents.get(String(e.id)) ?? live.intentOf(e)), revision: revisionOf(String(e.id)) } : missing();
              },
            } satisfies Route,
          ]
        : []),
      {
        method: "PUT",
        path: one,
        body: (c: Call) => {
          if (pending) {
            const run = pending;
            pending = null;
            run();
          }
          if (!find(c)) return missing();
          const id = idOf(c);
          const base = c.query.get("base_revision");
          if (base !== null && base !== revisionOf(id)) return reply(409, { error: { code: "intent_changed", message: `this ${kind} changed since its settings were read` } });
          const entity = written(id, c.body as Rec);
          items = items.map((e) => (e.id === id ? entity : e));
          return { id, entity, warnings: [] };
        },
      },
      {
        method: "POST",
        path: `/${kind}`,
        status: 201,
        body: (c: Call) => {
          const entity = written(String((c.body as Rec).id), c.body as Rec);
          items = [...items, entity];
          return { id: (c.body as Rec).id, entity, warnings: [] };
        },
      },
      {
        method: "DELETE",
        path: one,
        body: (c: Call) => {
          if (!find(c)) return missing();
          const id = idOf(c);
          items = items.filter((e) => e.id !== id);
          intents.delete(id);
          return { id, entity: null, warnings: [] };
        },
      },
    ],
    list: () => items,
    get: (id) => items.find((e) => e.id === id),
    elsewhere: (id, change) => {
      items = items.map((e) => {
        if (e.id !== id) return e;
        const next = change(e);
        if (!live) return next;
        // Another editor's save: what it changed is set there; the rest of the intent stays.
        let intent = intents.get(id) ?? live.intentOf(e);
        for (const p of differing(e, next)) intent = putPath(intent, p, atPath(next, p));
        intents.set(id, intent);
        bump(id);
        return effective(next);
      });
    },
    remove: (id) => {
      items = items.filter((e) => e.id !== id);
      intents.delete(id);
    },
    elsewhereIntent: (id, change) => {
      const e = items.find((x) => x.id === id);
      if (!live || !e) return;
      intents.set(id, change(intents.get(id) ?? live.intentOf(e)));
      bump(id);
      items = items.map((x) => (x.id === id ? effective(x) : x));
    },
    intent: (id) => intents.get(id),
    beforeNextWrite: (change) => {
      pending = change;
    },
  };
}

/**
 * A session core can end while the page is open: the `GET`/`POST session` routes to put first in
 * `mockApi`, `expire()` to end it and wait for the sign-in screen, and `signIn()` to sign the
 * same account in again from it.
 */
export function expirableSession() {
  let expired = false;
  let seq = 1;
  const view = () => ({
    user: "admin",
    provider: "local",
    created_at: "2026-11-24T01:00:00Z",
    expires_at: "2026-11-24T13:00:00Z",
    idle_timeout_s: 3600,
    id: `sess-expirable-${seq}`,
  });
  const routes: Route[] = [
    {
      method: "GET",
      path: "/session",
      refuses: true,
      body: () =>
        expired ? reply(401, { error: { code: "session_expired", message: "your session expired" } }) : view(),
    },
    {
      method: "POST",
      path: "/session",
      body: () => {
        expired = false;
        seq += 1;
        return view();
      },
    },
  ];
  return {
    routes,
    /** Ends the session and waits until no dialog is left over the sign-in screen and it holds focus. */
    async expire() {
      expired = true;
      await act(async () => {
        await session.confirm();
      });
      expect(await screen.findByRole("heading", { name: "Session expired" })).toBeInTheDocument();
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
      const password = screen.getByLabelText("Password");
      await waitFor(() => expect(document.activeElement).toBe(password));
    },
    /** Signs the same account in again and waits for the shell to come back. */
    async signIn() {
      fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
      fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
      // The shell stays hidden behind "Connecting to Picket" until Core has answered for the new session.
      await waitFor(() => {
        expect(screen.queryByRole("heading", { name: "Session expired" })).not.toBeInTheDocument();
        expect(screen.queryByRole("heading", { name: "Connecting to Picket" })).not.toBeInTheDocument();
      });
    },
  };
}
