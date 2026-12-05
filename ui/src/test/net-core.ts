// Core's upstreams and upstream groups with live defaults (#12) as routes for the tests: each
// entity kept as its intent, read back resolved (test/net-model.ts), saves refused as core
// refuses them (an owned member's PUT or DELETE, `--` in an id, a preset that does not build).
import { reply, type Call, type Route } from "./mock-api";
import { DEFAULTS, NetStore, split, viewOf, type Kind } from "./net-model";

type Rec = Record<string, unknown>;
const SEP = "--";

const notFound = (what: string) => reply(404, { error: { code: "not_found", message: `no such ${what}` } });
const invalid = (field: string, code: string, message: string, entity: string, id: string) => reply(422, { error: { code: "invalid", message, issues: [{ severity: "error", entity, id, field, code, message }] } });
const page = (items: unknown[]) => ({ items, next_cursor: null });

/** Why core refuses an upstream or group save here (`owned_member`, `--` in an id, a preset that does not build), or null. */
function refusal(kind: Kind, body: Rec, store: NetStore, id: string) {
  const entity = kind === "upstream" ? "upstream" : "upstream_group";
  if (id.includes(SEP)) return invalid("id", "bad_id", `"${id}": -- is kept for a group's own members`, entity, id);
  const problem = (viewOf(kind, body) as { preset_problem?: string }).preset_problem;
  if (problem) return invalid("preset", "bad_preset", problem, entity, id);
  const unknown = Object.keys(split(kind, body).stored).find((k) => !Object.hasOwn(DEFAULTS[kind], k));
  if (unknown) return invalid(unknown, "invalid", `${kind}: unknown field "${unknown}"`, entity, id);
  if (kind === "group") {
    const own = (split("group", body).stored.upstreams as string[] | undefined) ?? [];
    const owned = own.find((u) => store.isOwned(u));
    if (owned) return invalid("upstreams", "owned_member", `${owned} is a member of another group's preset`, entity, id);
  }
  return null;
}

/**
 * The routes of a core holding these upstreams and groups as intents (each stored as a save sends
 * it). `store` is the state, for a test that changes it behind the page's back.
 */
export function netCore(upstreams: Rec[], groups: Rec[]) {
  const store = new NetStore(upstreams, groups);
  const one = (base: string) => new RegExp(`^/${base}/([^/]+)$`);
  const idOf = (c: Call, re: RegExp) => decodeURIComponent(re.exec(c.path)?.[1] ?? "");
  const crud = (kind: Kind, base: "upstreams" | "upstream-groups"): Route[] => {
    const list = () => (kind === "upstream" ? store.upstreams : store.groups);
    const set = (next: Rec[]) => {
      if (kind === "upstream") store.upstreams = next;
      else store.groups = next;
    };
    const what = kind === "upstream" ? "upstream" : "upstream group";
    const effective = (id: string) => (kind === "upstream" ? store.upstream(id) : store.group(id));
    return [
      { method: "GET", path: `/${base}`, pure: true, body: () => page(kind === "upstream" ? store.allUpstreams() : store.allGroups()) },
      { method: "GET", path: one(base), pure: true, body: (c: Call) => effective(idOf(c, one(base))) ?? notFound(what) },
      {
        method: "GET",
        path: new RegExp(`^/${base}/([^/]+)/resolved$`),
        pure: true,
        body: (c: Call) => {
          const id = idOf(c, new RegExp(`^/${base}/([^/]+)/resolved$`));
          return (kind === "upstream" ? store.upstreamView(id) : store.groupView(id)) ?? notFound(what);
        },
      },
      {
        method: "PUT",
        path: one(base),
        refuses: true,
        body: (c: Call) => {
          const id = idOf(c, one(base));
          if (kind === "upstream" && store.isOwned(id)) return invalid("id", "owned_member", `${id} is a member of a group's preset: change the group`, "upstream", id);
          if (!list().some((x) => x.id === id)) return notFound(what);
          const body = c.body as Rec;
          const no = refusal(kind, body, store, id);
          if (no) return no;
          set(list().map((x) => (x.id === id ? { ...split(kind, body).stored, ...split(kind, body).managed } : x)));
          return { id, entity: effective(id), warnings: [] };
        },
      },
      {
        method: "POST",
        path: `/${base}`,
        refuses: true,
        body: (c: Call) => {
          const body = c.body as Rec;
          const id = typeof body.id === "string" ? body.id : "";
          const no = refusal(kind, body, store, id);
          if (no) return no;
          if (list().some((x) => x.id === id)) return reply(409, { error: { code: "conflict", message: `${what} ${id} exists` } });
          set([...list(), { ...split(kind, body).stored, ...split(kind, body).managed }]);
          return reply(201, { id, entity: effective(id), warnings: [] });
        },
      },
      {
        method: "DELETE",
        path: one(base),
        refuses: true,
        body: (c: Call) => {
          const id = idOf(c, one(base));
          if (kind === "upstream" && store.isOwned(id)) return invalid("id", "owned_member", `${id} is a member of a group's preset: change the group`, "upstream", id);
          if (!list().some((x) => x.id === id)) return notFound(what);
          set(list().filter((x) => x.id !== id));
          return { id, entity: null, warnings: [] };
        },
      },
    ];
  };
  const routes: Route[] = [
    { method: "POST", path: "/upstream-drafts/resolve", body: (c: Call) => viewOf("upstream", c.body) },
    { method: "POST", path: "/upstream-group-drafts/resolve", body: (c: Call) => viewOf("group", c.body) },
    ...crud("upstream", "upstreams"),
    ...crud("group", "upstream-groups"),
  ];
  return { routes, store };
}

