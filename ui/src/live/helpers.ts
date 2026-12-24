import { useCallback, useEffect, useMemo, useRef, type MouseEvent as ReactMouseEvent } from "react";
import type {
  EdgeView,
  LookupClientState,
  ProxyProbeState,
  UpstreamHealthState,
} from "@/api/types";
import { escapeControl } from "@/lib/text";
import { fmt } from "../../console/routes";

function trimDashes(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value[start] === "-") start += 1;
  while (end > start && value[end - 1] === "-") end -= 1;
  return value.slice(start, end);
}

export function slugify(text: string, maxLen = 48): string {
  const collapsed = text
    .trim()
    .toLowerCase()
    .replaceAll(/[^a-z0-9]+/g, "-");
  const clean = trimDashes(trimDashes(collapsed).slice(0, maxLen));
  return clean || "item";
}

export function normalizeOperator(raw: string): string {
  return raw.trim().toLowerCase();
}

export function formatEndpoint(protocol: string | undefined, ip: string | undefined, port: number | undefined): string {
  const proto = (protocol ?? "dot").toUpperCase();
  const host = ip ?? "";
  const formattedHost = host.includes(":") ? `[${host}]` : host;
  return `${proto} · ${formattedHost}:${port ?? 853}`;
}

export function protocolLabel(protocol: string | undefined): string {
  switch (protocol) {
    case "dot":
      return "DoT";
    case "doh":
      return "DoH";
    case "udp":
      return "UDP";
    case "tcp":
      return "TCP";
    case "socks5":
      return "SOCKS5";
    case "http":
      return "HTTP";
    case "https":
      return "HTTPS";
    case "mtls_tunnel":
      return "mTLS tunnel";
    default:
      return escapeControl(protocol ?? "—");
  }
}

export function defaultPortForProtocol(protocol: string): number {
  if (protocol === "dot") return 853;
  if (protocol === "doh") return 443;
  return 53;
}

export function healthTone(state: UpstreamHealthState): string {
  switch (state) {
    case "healthy":
      return "green";
    case "errors":
      return "amber";
    case "skipped":
      return "amber";
    case "offline":
    case "no_data":
      return "gray";
  }
}

export function healthLabel(state: UpstreamHealthState, errors?: number): string {
  switch (state) {
    case "healthy":
      return "Healthy";
    case "errors": {
      if (errors && errors > 0) return `${errors} ${errors === 1 ? "error" : "errors"}`;
      return "Errors";
    }
    case "skipped":
      return "Skipped";
    case "offline":
      return "Offline";
    case "no_data":
      return "No data";
  }
}

export function probeTone(state: ProxyProbeState): string {
  switch (state) {
    case "reachable":
      return "green";
    case "unreachable":
      return "red";
    case "unavailable":
    case "skipped":
      return "amber";
    case "disabled":
    case "offline":
      return "gray";
  }
}

export function probeLabel(state: ProxyProbeState): string {
  switch (state) {
    case "reachable":
      return "Reachable";
    case "unreachable":
      return "Unreachable";
    case "unavailable":
      return "Unavailable";
    case "skipped":
      return "Skipped";
    case "disabled":
      return "Disabled";
    case "offline":
      return "Offline";
  }
}

export function lookupStateTone(state: LookupClientState): string {
  switch (state) {
    case "active":
      return "green";
    case "rate_limited":
    case "refused":
      return "amber";
    case "breaker_open":
    case "invalid_credentials":
      return "red";
  }
}

export function lookupStateLabel(state: LookupClientState): string {
  switch (state) {
    case "active":
      return "Active";
    case "rate_limited":
      return "Rate limited";
    case "refused":
      return "Refused";
    case "breaker_open":
      return "Breaker open";
    case "invalid_credentials":
      return "Invalid credentials";
  }
}

export function generateRuleUuidHex(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function senderOptions(edges: EdgeView[]): { value: string; label: string }[] {
  return [
    { value: "core", label: "Picket Core" },
    ...edges.map((e) => ({
      value: e.id ?? "",
      label: `${escapeControl(e.name || e.id || "")}${e.status?.online ? "" : " (offline)"}`,
    })),
  ];
}

export function asRecord(v: unknown): Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

export function asString(v: unknown): string {
  return typeof v === "string" ? v : "";
}

export function omitKey<T>(obj: Record<string, T>, key: string): Record<string, T> {
  return Object.fromEntries(Object.entries(obj).filter(([k]) => k !== key));
}

export function shouldSelectLiveRow(event: ReactMouseEvent<HTMLTableRowElement>): boolean {
  if (!(event.target instanceof Element)) return true;
  return event.currentTarget.contains(event.target) && !event.target.closest("a, button, input, select, label");
}

export function liveListCount(
  shown: number,
  total: number,
  singular: string,
  plural: string,
  suffix = "",
): string {
  if (shown === total) {
    return `Showing ${fmt(total)} ${total === 1 ? singular : plural}${suffix}`;
  }
  return `Showing ${fmt(shown)} of ${fmt(total)} ${plural}${suffix}`;
}

/** Runs async draft previews with cancellation and latest-wins sequencing. */
export function useLatestAsync() {
  const seqRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);

  const cancel = useCallback(() => {
    seqRef.current += 1;
    abortRef.current?.abort();
    abortRef.current = null;
  }, []);

  useEffect(() => cancel, [cancel]);

  const run = useCallback(
    async <T,>(
      fn: (signal: AbortSignal) => Promise<T>,
      onSuccess: (value: T) => void,
      onError?: (error: unknown) => void,
    ) => {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      const seq = ++seqRef.current;
      try {
        const result = await fn(controller.signal);
        if (seqRef.current === seq && !controller.signal.aborted) {
          onSuccess(result);
        }
      } catch (err) {
        if (seqRef.current === seq && !controller.signal.aborted) {
          onError?.(err);
        }
      }
    },
    [],
  );

  return useMemo(() => ({ run, cancel }), [run, cancel]);
}

/** The colour of a DNS decision (`LogDecision`). */
export function decisionTone(decision: string): string {
  if (decision === "block") return "red";
  if (decision === "allow") return "green";
  if (decision === "rewrite") return "blue";
  return "amber";
}

export function sameStringList(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

/** A field that holds text, as it is; undefined when it is empty or something else. */
export function strField(obj: Record<string, unknown>, key: string): string | undefined {
  const v = obj[key];
  return typeof v === "string" && v.length > 0 ? v : undefined;
}
