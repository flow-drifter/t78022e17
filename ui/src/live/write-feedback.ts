import { ApiError, StaleEntity, errorMessage, type Issue } from "@/api/errors";
import { StaleSettings } from "@/api/queries/core";
import { OutcomeUnknown } from "@/api/session";
import { formatSeconds } from "@/lib/format";

export interface WriteFeedback {
  message: string;
  fields: Record<string, string>;
  issues?: Issue[];
  staleSettings?: StaleSettings;
  staleEntity?: StaleEntity;
  datasetReplaced?: boolean;
  retryAfter?: number | null;
}

export function formatRetryAfter(seconds: number | null | undefined): string | null {
  if (seconds == null || !Number.isFinite(seconds) || seconds <= 0) return null;
  return formatSeconds(Math.ceil(seconds));
}

function issueFieldKeys(issue: ApiError["issues"][number]): string[] {
  const keys: string[] = [];
  if (issue.entity === "settings") {
    if (issue.id && issue.field) keys.push(`${issue.id}.${issue.field}`);
    if (issue.id) keys.push(issue.id);
  }
  if (issue.field) keys.push(issue.field);
  return keys;
}

function extractWriteFields(error: ApiError): Record<string, string> {
  if (error.status !== 422) return {};
  const out = error.fieldErrors();
  for (const issue of error.issues) {
    if (issue.severity !== "error") continue;
    for (const key of issueFieldKeys(issue)) {
      if (!out[key]) out[key] = issue.message;
    }
  }
  return out;
}

/** Recovery invalidates the whole page. Only local conflicts can be retried against newer data. */
export function isResourceConflict(error: unknown): boolean {
  return error instanceof ApiError && error.status === 409 && error.code !== "dataset_replaced";
}

function mapApiWriteError(error: ApiError): WriteFeedback {
  if (error.status === 409 && error.code === "dataset_replaced") {
    return {
      message: "Core's data was replaced by a recovery. Reload the page to continue making changes.",
      fields: {},
      datasetReplaced: true,
    };
  }
  const fields = extractWriteFields(error);
  const wait = formatRetryAfter(error.retryAfter);
  if ((error.status === 429 || error.status === 503) && wait) {
    const base = error.message.endsWith(".") ? error.message.slice(0, -1) : error.message;
    return {
      message: `${base}. Try again in ${wait}.`,
      fields,
      retryAfter: error.retryAfter,
    };
  }
  return {
    message: errorMessage(error),
    fields,
    issues: error.issues,
    retryAfter: error.retryAfter,
  };
}

export function mapWriteError(error: unknown): WriteFeedback {
  if (error instanceof StaleSettings) {
    return { message: error.message, fields: {}, staleSettings: error };
  }
  if (error instanceof StaleEntity) {
    return { message: error.message, fields: {}, staleEntity: error };
  }
  if (error instanceof OutcomeUnknown) {
    return { message: error.message, fields: {} };
  }
  if (error instanceof ApiError) {
    return mapApiWriteError(error);
  }
  return { message: errorMessage(error), fields: {} };
}
