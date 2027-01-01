// The simulator's routes, typed by the API types generated from Core's OpenAPI document. Each route is
// named by its method and path. A changed path, parameter, body or answer of Core's API fails the type check.
import type { components, operations } from "../src/api/schema";
import type { Core } from "./core";

export type Schemas = components["schemas"];
type Operations = { [O in keyof operations]: operations[O] };
type Operation = keyof Operations;

/** `GET /feeds/{id}` of an operation. */
type NameOf<O extends Operation> = Operations[O] extends { method: infer M extends string; data: { url: `/api/ui/v1${infer P}` } }
  ? `${M} ${P}`
  : never;
type Named = { [O in Operation as NameOf<O>]: Operations[O] };
/** Every operation of Core's API. */
export type RouteName = keyof Named;

/** A query parameter as it arrives: text. A parameter with a fixed set of values keeps it. */
type AsText<T> = T extends string ? T : T extends boolean ? "true" | "false" : string;
type QueryOf<D> = D extends { query?: infer Q } ? { [K in keyof Q]?: AsText<NonNullable<Q[K]>> } : undefined;
type PathOf<D> = D extends { path: infer P } ? { [K in keyof P]: string } : undefined;
type BodyOf<D> = D extends { body?: infer B } ? ([Exclude<B, undefined>] extends [never] ? undefined : Exclude<B, undefined>) : undefined;

export interface Call<N extends RouteName = RouteName> {
  path: PathOf<Named[N]["data"]>;
  query: QueryOf<Named[N]["data"]>;
  body: BodyOf<Named[N]["data"]>;
  /** The moment of the request, in milliseconds. */
  now: number;
}

/** What a route answers: Core's 2xx body. A file is a `FileAnswer`. */
export type AnswerOf<N extends RouteName> = Named[N]["response"] | FileAnswer;
export type Handler<N extends RouteName> = (core: Core, call: Call<N>) => AnswerOf<N>;
export type Routes = { [N in RouteName]: Handler<N> };

/** A file Core sends as a download, or an image. */
export class FileAnswer {
  readonly content: BlobPart;
  readonly type: string;
  readonly name: string | undefined;
  constructor(content: BlobPart, type: string, name?: string) {
    this.content = content;
    this.type = type;
    this.name = name;
  }
}

/** An answer that refuses the request, in the form of Core's errors. */
export class Refusal extends Error {
  readonly status: number;
  readonly code: string;
  readonly more: Record<string, unknown>;
  constructor(status: number, code: string, message: string, more: Record<string, unknown> = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.more = more;
  }
}

export const notFound = (what: string) => new Refusal(404, "not_found", `no such ${what}`);

/** Core's answer to a definition it can't take: one issue at a field. */
export function invalid(entity: string, id: string, field: string, message: string, code = "invalid") {
  const issue: Schemas["Issue"] = { severity: "error", entity, id, field, code, message };
  return new Refusal(422, "invalid", message, { issues: [issue] });
}

/** `value`, or a refusal where there is none. */
export function found<T>(value: T | null | undefined, what: string): T {
  if (value === null || value === undefined) throw notFound(what);
  return value;
}

/** What Core answers with 201 or 202 instead of 200. An answer without a body is 204. */
const CREATED = /^POST \/(edges|edges\/pending\/\{fp\}\/approve|feeds\/import|plugin-uploads|[a-z-]+s)$/;
const ACCEPTED = new Set<string>(["POST /bundles/{id}/build", "POST /feed-providers/{id}/check", "POST /unifi/writes"]);
export function statusOf(name: RouteName, body: unknown): number {
  if (body === undefined) return 204;
  if (ACCEPTED.has(name)) return 202;
  return CREATED.test(name) && name !== "POST /unifi/bindings" ? 201 : 200;
}
