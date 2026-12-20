import type { QueueStatus } from "@/api/types";

export interface ActiveFailureSummary {
  kind: "both" | "receive" | "delete" | "alert";
  label: string;
  description: string;
}

export interface QueueActivitySummary {
  badgeLabel: string;
  badgeTone: "green" | "amber" | "red" | "gray";
  badgeAttention?: boolean;
  activityLabel: string;
  skippedReason?: string;
  receiveFailingSince?: string;
  deleteFailingSince?: string;
  activeFailure?: ActiveFailureSummary;
  lastError?: string;
  lastErrorAt?: string;
}

function activeFailureSummary(
  receiveFailingSince: string | undefined,
  deleteFailingSince: string | undefined,
  alert: boolean,
): ActiveFailureSummary | undefined {
  if (receiveFailingSince && deleteFailingSince) {
    return {
      kind: "both",
      label: "Receive and delete failing",
      description: "SQS receive and delete requests are currently failing.",
    };
  }
  if (receiveFailingSince) {
    return {
      kind: "receive",
      label: "Receive failing",
      description: "SQS receive requests are currently failing.",
    };
  }
  if (deleteFailingSince) {
    return {
      kind: "delete",
      label: "Delete failing",
      description: "SQS message deletes are currently failing.",
    };
  }
  if (alert) {
    return {
      kind: "alert",
      label: "Polling failing",
      description: "An active SQS queue failure alert is open.",
    };
  }
  return undefined;
}

function trimmedText(value: string | null | undefined): string | undefined {
  return value?.trim() || undefined;
}

function describePolledQueueActivity(
  status: QueueStatus,
  lastError: string | undefined,
  lastErrorAt: string | undefined,
): QueueActivitySummary {
  const skippedReason = trimmedText(status.skipped_reason);
  const receiveFailingSince = trimmedText(status.receive_failing_since);
  const deleteFailingSince = trimmedText(status.delete_failing_since);
  const activeFailure = activeFailureSummary(receiveFailingSince, deleteFailingSince, status.alert);
  const problemTone = status.alert ? "red" : "amber";
  const badgeAttention = status.alert || undefined;

  if (skippedReason) {
    const detail = activeFailure ? `; ${activeFailure.label.toLowerCase()}` : "";
    return {
      badgeLabel: "Polling skipped",
      badgeTone: problemTone,
      badgeAttention,
      activityLabel: `Polling skipped (no usable route${detail})`,
      skippedReason,
      receiveFailingSince,
      deleteFailingSince,
      activeFailure,
      lastError,
      lastErrorAt,
    };
  }

  if (activeFailure) {
    return {
      badgeLabel: activeFailure.kind === "both" ? "Failing" : activeFailure.label,
      badgeTone: problemTone,
      badgeAttention,
      activityLabel: activeFailure.label,
      receiveFailingSince,
      deleteFailingSince,
      activeFailure,
      lastError,
      lastErrorAt,
    };
  }

  return {
    badgeLabel: "Polling",
    badgeTone: "green",
    activityLabel: "Polling",
    lastError,
    lastErrorAt,
  };
}

export function describeQueueActivity(
  status: QueueStatus | undefined,
  isError: boolean,
): QueueActivitySummary {
  if (!status) {
    return isError
      ? { badgeLabel: "Status unavailable", badgeTone: "amber", activityLabel: "Status unavailable" }
      : { badgeLabel: "Loading status…", badgeTone: "gray", activityLabel: "Loading status…" };
  }

  const lastError = trimmedText(status.last_error);
  const lastErrorAt = trimmedText(status.last_error_at);

  if (!status.polled) {
    return {
      badgeLabel: "Idle",
      badgeTone: "gray",
      activityLabel:
        status.subscribers.length > 0 ? "Idle (no enabled subscribers)" : "Idle (no subscribers)",
      lastError,
      lastErrorAt,
    };
  }

  return describePolledQueueActivity(status, lastError, lastErrorAt);
}
