import type { components } from "@/api/schema";
import type { NameCheck } from "@/api/types";
import type { Call, Route } from "./mock-api";

type Step = NameCheck["steps"][number];
type Asked = components["schemas"]["CheckNameBody"];
/** Core's answers of `POST profiles/{id}/check-name` that a test gives: what it leaves out is a name nothing decides. */
type Given = Partial<Omit<NameCheck, "answers">> & { answers?: Partial<NameCheck["answers"][number]>[] };

export const undecided = { kind: "none", exception: null, rewrite: null } as const;

/** A step of a bundle; `rule`: the feed and the text of the rule that decides in it. */
export function bundleStep(
  step: "allow" | "block" | "trial",
  id: string,
  result: Step["result"],
  { rule, reason, ...rules }: { rule?: [feed: string, rule: string]; reason?: NonNullable<Step["reason"]> } & Partial<Step["rules"] & object> = {},
): Step {
  const answer = {
    outcome: "none" as const,
    matches: rule ? [{ feed: rule[0], rule: rule[1], line: 1, role: "decisive", level: null }] : [],
    more_matches: 0,
    rewrite_order_unknown: false,
    built: "same" as const,
    ...rules,
  };
  return { step: `${step}_bundle`, id, result, reason: reason ?? null, rules: reason ? null : answer };
}

export function lookupStep(id: string, result: Step["result"], reason: Step["reason"] = null): Step {
  return { step: "lookup", id, result, reason, rules: null };
}

/** The route of `profile`'s checks; `answer` gets what was asked. */
export function checkRoute(profile: string, answer: (asked: Asked) => unknown): Route {
  return { method: "POST", path: `/profiles/${profile}/check-name`, refuses: true, body: (c: Call) => answer(c.body as Asked) };
}

export function nameCheck(asked: Asked, given: Given = {}): NameCheck {
  const decision = given.decision ?? undecided;
  const checks = given.checks_answer ?? decision.kind === "none";
  const values = checks ? (asked.answers ?? []) : [];
  return {
    name: asked.name,
    qtype: asked.qtype ?? "A",
    steps: [],
    edge_names_first: true,
    unread: [],
    ...given,
    decision,
    checks_answer: checks,
    answers: values.map(({ value, qtype }, i) => ({ value, qtype, steps: [], decision: undecided, ...given.answers?.[i] })),
  };
}

/** The checks a test's page asked for. */
export const checksAsked = (calls: readonly Call[]) => calls.filter((c) => c.path.endsWith("/check-name")).map((c) => c.body as Asked);
