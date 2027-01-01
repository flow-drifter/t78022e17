import { blockedByUpstream, failedUpstream } from "@/features/queries/reason";
import { escapeControl } from "@/lib/text";
import { State } from "../../console/primitives";
import { names } from "../../console/routes";
import { decisionTone } from "./helpers";

type QueryRecord = Readonly<{ decision: string; rcode: string; answer?: { blocked: boolean } | null }>;

/**
 * How a query ended, in words. An allowed query that its upstream failed or blocked isn't plain "Allowed".
 * Only a query's details have the `answer` that tells of a block.
 */
export function queryResult(record: QueryRecord): { label: string; tone: string } {
  if (blockedByUpstream(record)) return { label: "Allowed, blocked upstream", tone: "amber" };
  if (failedUpstream(record)) return { label: "Allowed, failed upstream", tone: "amber" };
  return { label: names[record.decision] ?? escapeControl(record.decision), tone: decisionTone(record.decision) };
}

export function QueryResult({ record }: Readonly<{ record: QueryRecord }>) {
  const { label, tone } = queryResult(record);
  return <State tone={tone}>{label}</State>;
}
