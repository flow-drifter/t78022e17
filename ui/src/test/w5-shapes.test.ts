// Every answer the wave-5 capture keeps (fixtures/w5.json, ui/scripts/capture-w5.mjs) against
// core's OpenAPI document: the tests read core's shapes, so a capture core's document no longer
// describes is recaptured rather than read.
import { describe, expect, it } from "vitest";
import doc from "@/api/openapi.json";
import { W5 } from "@/test/core-w5";
import { checkSchema, findOperation } from "@/test/contract";

type Schema = Record<string, unknown>;
type Op = { responses?: Record<string, { content?: Record<string, { schema?: Schema }> } | { $ref: string }> };

const responses = (doc as unknown as { components: { responses: Record<string, { content?: Record<string, { schema?: Schema }> }> } }).components.responses;

/** Captures that answer no request of the UI API: the edge API's, and the script's own notes. */
const NOT_UI = new Set(["POST /v1/logs", "record ids", "events", "event counts", "limits", "evidence cursors", "second edge", "trial edge"]);
/** Captures kept under another name than their request's path. */
const REQUESTS: Record<string, string> = {
  "POST /lookup-providers/resolve (dns)": "POST /lookup-modules/dns/resolve",
  "POST /lookup-providers/resolve (quad9)": "POST /lookup-modules/dns/resolve",
};

/** The method, path and answer (status and body) a capture's key and value stand for. */
function answerOf(key: string, value: unknown): { method: string; path: string; status: number; body: unknown } {
  const request = REQUESTS[key] ?? key;
  const [method, target] = request.startsWith("/") ? ["GET", request] : [request.slice(0, request.indexOf(" ")), request.slice(request.indexOf(" ") + 1)];
  // A placeholder (`{seq 2}`, `{lookup block}`) stands for an id; a note in brackets follows a space.
  const path = target.replace(/\{[^}]*\}/g, "id").split(" ")[0]!.split("?")[0]!;
  const v = value as Record<string, unknown> | null;
  const wrapped = v !== null && typeof v === "object" && typeof v.status === "number" && "body" in v && Object.keys(v).every((k) => ["status", "body", "sent", "cursor"].includes(k));
  return wrapped ? { method, path, status: v.status as number, body: v.body } : { method, path, status: 200, body: value };
}

/** The JSON schema of an operation's answer with this status (the documented error for an undocumented refusal). */
function schemaOf(op: Op, status: number): Schema | undefined {
  let r = op.responses?.[String(status)] ?? (status >= 400 ? op.responses?.default : undefined);
  if (r && "$ref" in r) r = responses[r.$ref.split("/").pop()!];
  return r?.content?.["application/json"]?.schema;
}

describe("the wave-5 capture", () => {
  const keys = Object.keys(W5).filter((k) => !NOT_UI.has(k));

  it("answers requests core's document has", () => {
    expect(keys.filter((k) => !findOperation(answerOf(k, W5[k]).method, answerOf(k, W5[k]).path))).toEqual([]);
  });

  it.each(keys)("%s is in core's documented shape", (key) => {
    const { method, path, status, body } = answerOf(key, W5[key]);
    const found = findOperation(method, path)!;
    const schema = schemaOf(found.op, status);
    expect(schema, `${method} ${found.template} documents no JSON answer with ${status}`).toBeDefined();
    expect(checkSchema(schema, body, key)).toEqual([]);
  });
});
