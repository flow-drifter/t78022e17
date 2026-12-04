// What feature tests share beside the mock core (test/mock-api.ts) and the app renderer
// (test/render.tsx): the wait they give a page, a page of a paged list, a stateful list of
// entities, and the controls of the shared patterns found the way a reader finds them.
import { screen } from "@testing-library/react";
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
}

/**
 * Core's side of a kind of configuration entity (`bundles`, `feeds`, …): the list, one entity,
 * and the writes that change them, each answered with core's `Outcome`. A page under test then
 * reads back what it saved, and a test can change an entity elsewhere.
 */
export function entityStore(kind: string, initial: Rec[]): EntityStore {
  let items = initial;
  const one = new RegExp(`^/${kind}/[^/]+$`);
  const idOf = (c: Call) => decodeURIComponent(c.path.split("/")[2] ?? "");
  const find = (c: Call) => items.find((e) => e.id === idOf(c));
  const missing = () => reply(404, { error: { code: "not_found", message: `no such ${kind}` } });
  return {
    routes: [
      { method: "GET", path: `/${kind}`, pure: true, body: () => page(items) },
      { method: "GET", path: one, pure: true, body: (c: Call) => find(c) ?? missing() },
      {
        method: "PUT",
        path: one,
        body: (c: Call) => {
          if (!find(c)) return missing();
          items = items.map((e) => (e.id === idOf(c) ? (c.body as Rec) : e));
          return { id: idOf(c), entity: c.body, warnings: [] };
        },
      },
      {
        method: "POST",
        path: `/${kind}`,
        status: 201,
        body: (c: Call) => {
          items = [...items, c.body as Rec];
          return { id: (c.body as Rec).id, entity: c.body, warnings: [] };
        },
      },
      {
        method: "DELETE",
        path: one,
        body: (c: Call) => {
          if (!find(c)) return missing();
          const id = idOf(c);
          items = items.filter((e) => e.id !== id);
          return { id, entity: null, warnings: [] };
        },
      },
    ],
    list: () => items,
    get: (id) => items.find((e) => e.id === id),
    elsewhere: (id, change) => {
      items = items.map((e) => (e.id === id ? change(e) : e));
    },
    remove: (id) => {
      items = items.filter((e) => e.id !== id);
    },
  };
}
