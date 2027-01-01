// For the simulator's tests: a simulated Core with a clock set by hand, whose every answer is checked against Core's
// OpenAPI document.
import { checkSchema, contractViolations, findOperation } from "@/test/contract";
import { createCore, routes } from "./index";
import { Dispatcher } from "./http";
import type { Fault, Sample } from "./samples";
import { manualClock } from "./time";

const PREFIX = "/api/ui/v1";
export const START = Date.parse("2027-01-01T12:00:00Z");

interface Operation {
  responses: Record<string, { content?: Record<string, { schema?: Record<string, unknown> }> }>;
}

export interface Answered<T = unknown> {
  status: number;
  body: T;
}

export function testCore(sample: Sample = "basic", faults: Fault[] = []) {
  const clock = manualClock(START);
  const core = createCore({ sample, startedAt: START, clock, faults: new Set(faults) });
  const dispatcher = new Dispatcher(routes);

  /** Asks as the console does. Throws for a route that is missing and for what Core wouldn't take or answer. */
  async function ask<T = unknown>(method: string, path: string, body?: unknown): Promise<Answered<T>> {
    const url = new URL(PREFIX + path, "http://demo.example");
    const route = url.pathname.slice(PREFIX.length);
    const response = dispatcher.answer(core, method, url, body === undefined ? undefined : structuredClone(body));
    const type = response.headers.get("Content-Type") ?? "";
    const answer: unknown = type.includes("json") ? await response.json() : await response.text();
    if (response.status < 400) {
      // A file is sent as it is.
      const sentAs = typeof body === "string" ? "application/octet-stream" : "application/json";
      const wrong = contractViolations(method, route, url.searchParams, body, undefined, body === undefined ? undefined : sentAs);
      const operation = findOperation(method, route)?.op as unknown as Operation;
      const documented = operation.responses[String(response.status)];
      if (!documented) wrong.push(`${method} ${route}: Core doesn't answer ${response.status}`);
      const schema = documented?.content?.["application/json"]?.schema;
      if (schema && type.includes("json")) wrong.push(...checkSchema(schema, answer, `${method} ${route}`));
      if (wrong.length > 0) throw new Error(wrong.slice(0, 12).join("\n"));
    }
    return { status: response.status, body: answer as T };
  }

  return { core, clock, ask, get: <T = unknown>(path: string) => ask<T>("GET", path) };
}
