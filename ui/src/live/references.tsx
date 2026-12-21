import { useState, type ReactNode } from "react";
import { AlertTriangle, Trash2 } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { reloadAfterConflict, useReferences } from "@/api/queries/core";
import type { Alert, Outcome, ProxyDef, RefEntityKind, RefItem, References, SecretView, TrustStoreDef } from "@/api/types";
import { escapeControl } from "@/lib/text";
import { icons } from "../../console/icons";
import { AlertIcon, LinkRow, Note, Section, State, UnavailableAction } from "../../console/primitives";
import { useShellOverlay } from "../../console/overlay-context";
import type { Go, Page } from "../../console/routes";
import { ReadErrorNote } from "./read-note";
import { mapWriteError } from "./write-feedback";

export { liveListCount as liveCountText, shouldSelectLiveRow } from "./helpers";

const KIND_PAGE: Record<RefEntityKind, Page> = {
  edge: "unifi",
  profile: "profiles",
  upstream: "upstreams",
  upstream_group: "groups",
  proxy: "proxies",
  sqs_queue: "queues",
  trust_store: "stores",
  forward_zone: "zones",
  feed_provider: "providers",
  feed: "feeds",
  bundle: "bundles",
  lookup_provider: "lookups",
  secret: "secrets",
  settings: "settings",
};

const KIND_LABEL: Record<RefEntityKind, string> = {
  edge: "Gateway",
  profile: "Profile",
  upstream: "Upstream",
  upstream_group: "Upstream group",
  proxy: "Proxy",
  sqs_queue: "SQS queue",
  trust_store: "Trust store",
  forward_zone: "Forward zone",
  feed_provider: "Feed provider",
  feed: "Feed",
  bundle: "Bundle",
  lookup_provider: "Lookup provider",
  secret: "Secret",
  settings: "Settings",
};

export function refKindLabel(kind: RefEntityKind): string {
  return KIND_LABEL[kind];
}

export function secretDisplayName(secret: Pick<SecretView, "name" | "display_name">): string {
  return secret.display_name?.trim() ? secret.display_name : secret.name;
}

export function alertDetailString(alert: Alert, key: string): string | undefined {
  if (!alert.details || typeof alert.details !== "object" || Array.isArray(alert.details)) return undefined;
  const val = (alert.details as Record<string, unknown>)[key];
  return typeof val === "string" ? val : undefined;
}

function refRowMeta(item: RefItem): ReactNode {
  const kind = refKindLabel(item.kind);
  const role = item.field ? `${kind} · ${item.field}` : kind;
  if (!item.exists) {
    return (
      <State tone="red">
        <AlertTriangle size={12} aria-hidden /> Missing ({role})
      </State>
    );
  }
  return role;
}

function RefList({
  title,
  items,
  emptyText,
  go,
  notice,
}: Readonly<{
  title: string;
  items: readonly RefItem[];
  emptyText: string;
  go: Go;
  notice?: ReactNode;
}>) {
  return (
    <Section title={title}>
      {notice}
      {items.length === 0 ? (
        <p>{emptyText}</p>
      ) : (
        items.map((item) => {
          const page = KIND_PAGE[item.kind];
          const Icon = icons[page];
          const label = escapeControl(item.name || item.id);
          const key = `${item.kind}:${item.id}:${item.field}:${item.role}`;
          if (!item.exists) {
            return (
              <div
                key={key}
                className="row"
                style={{ gap: 9, padding: "5px 0", minHeight: 34, fontSize: "12.5px" }}
              >
                <Icon size={16} aria-hidden />
                <span style={{ flex: 1, minWidth: 0, overflowWrap: "anywhere" }}>{label}</span>
                <small style={{ flex: "none", textAlign: "right" }}>{refRowMeta(item)}</small>
              </div>
            );
          }
          const targetId = item.kind === "settings" ? undefined : item.id;
          return (
            <LinkRow
              key={key}
              go={go}
              page={page}
              id={targetId}
              label={label}
              meta={refRowMeta(item)}
              icon={<Icon size={16} />}
            />
          );
        })
      )}
    </Section>
  );
}

export function LiveReferences({
  kind,
  id,
  go,
  showUses = true,
  emptyUsedBy = "Not referenced by any saved resource.",
}: Readonly<{
  kind: RefEntityKind;
  id: string;
  go: Go;
  showUses?: boolean;
  emptyUsedBy?: string;
}>) {
  const query = useReferences(kind, id);
  if (query.isPending) {
    return (
      <Section title="Used by">
        <p>Checking references…</p>
      </Section>
    );
  }
  if (query.isError && !query.data) {
    return (
      <Section title="Used by">
        <Note
          severity="warning"
          title="Could not check references"
          action={
            <button type="button" className="text-link" onClick={() => void query.refetch()}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(query.error)}</p>
        </Note>
      </Section>
    );
  }
  const refs = query.data;
  const missingUses = refs.uses.filter((u) => !u.exists);
  return (
    <>
      {missingUses.length > 0 && (
        <Note severity="warning" title="Missing referenced resource">
          <p>
            This configuration points to{" "}
            {missingUses.map((u) => `${refKindLabel(u.kind).toLowerCase()} "${escapeControl(u.id)}"`).join(", ")}{" "}
            which does not currently exist in Core.
          </p>
        </Note>
      )}
      <RefList
        title="Used by"
        items={refs.used_by}
        emptyText={emptyUsedBy}
        go={go}
        notice={
          // A failed refetch keeps the last list; say it may be stale and offer Retry, since pages
          // without a Delete section have no other way to retry.
          query.isError && (
            <ReadErrorNote
              title="Showing last loaded references"
              prefix="Could not refresh references: "
              error={query.error}
              retrying={query.isFetching}
              onRetry={() => void query.refetch()}
            />
          )
        }
      />
      {showUses && refs.uses.length > 0 && (
        <RefList title="Uses" items={refs.uses} emptyText="No dependencies." go={go} />
      )}
    </>
  );
}

export function ResourceAlertsSection({
  alerts,
  go,
  title = "Operational alerts",
}: Readonly<{
  alerts: readonly Alert[];
  go: Go;
  title?: string;
}>) {
  if (alerts.length === 0) return null;
  return (
    <Section title={title}>
      {alerts.map((alert) => {
        const severity = alert.severity === "critical" || alert.severity === "warning" ? alert.severity : "info";
        return (
          <LinkRow
            key={alert.id}
            go={go}
            page="alerts"
            id={String(alert.id)}
            label={escapeControl(alert.title)}
            meta={escapeControl(alert.kind)}
            icon={<AlertIcon severity={severity} state={alert.state} size={16} />}
          />
        );
      })}
    </Section>
  );
}

function formatRefUser(u: RefItem): string {
  if (u.kind === "settings") {
    return u.field ? `Settings (${escapeControl(u.field)})` : "Settings";
  }
  return `${refKindLabel(u.kind)} "${escapeControl(u.name || u.id)}"`;
}

function summarizeUsers(usedBy: readonly RefItem[]): string {
  const labels = usedBy.slice(0, 3).map(formatRefUser);
  const extra = usedBy.length > 3 ? ` and ${usedBy.length - 3} more` : "";
  return `In use by ${labels.join(", ")}${extra}. Update or remove those references first.`;
}

export function useEntityConflictReload(
  refetch: (() => Promise<{ isError: boolean; status: string; data: unknown; error: unknown }>) | undefined,
  onReset: () => void,
) {
  const [reloading, setReloading] = useState(false);
  const [reloadError, setReloadError] = useState("");

  async function reload() {
    if (!refetch) {
      onReset();
      return;
    }
    setReloading(true);
    setReloadError("");
    try {
      const res = await reloadAfterConflict(refetch);
      if (res.ok) onReset();
      else setReloadError(errorMessage(res.error));
    } finally {
      setReloading(false);
    }
  }

  return {
    reloading,
    reloadError,
    clearReloadError: () => setReloadError(""),
    reload: () => void reload(),
  };
}

export interface UniFiControllerImpact {
  gateways: readonly string[];
  pending: boolean;
  error: unknown;
}

export function UniFiControllerImpactNote({
  impact,
  actionDescription,
  confirmedDetail,
  onRetry,
}: Readonly<{
  impact: UniFiControllerImpact;
  actionDescription: string;
  confirmedDetail?: string;
  onRetry?: () => void;
}>) {
  if (impact.gateways.length > 0) {
    const count = impact.gateways.length;
    const summary =
      count === 1
        ? `gateway ${escapeControl(impact.gateways[0] ?? "")}`
        : `${count} gateways (${impact.gateways.map((g) => escapeControl(g)).join(", ")})`;
    return (
      <Note
        severity="warning"
        title="UniFi controller generation will renew"
        action={
          impact.error != null && onRetry ? (
            <button type="button" className="text-link" onClick={onRetry}>
              Retry check
            </button>
          ) : undefined
        }
      >
        <p>
          {actionDescription} starts a new UniFi controller generation for {summary}.
          {confirmedDetail ? ` ${confirmedDetail}` : ""}
        </p>
        {impact.pending && <p>Checking whether additional UniFi controllers use this…</p>}
        {impact.error != null && (
          <p>Could not verify all controller references ({errorMessage(impact.error)}).</p>
        )}
      </Note>
    );
  }
  if (impact.pending) {
    return (
      <Note severity="warning" title="Checking UniFi controller usage">
        <p>
          Controller impact is still loading. {actionDescription} starts a new UniFi controller generation for any
          gateway using it.
        </p>
      </Note>
    );
  }
  if (impact.error != null) {
    return (
      <Note
        severity="warning"
        title="Could not check UniFi controller usage"
        action={
          onRetry ? (
            <button type="button" className="text-link" onClick={onRetry}>
              Retry
            </button>
          ) : undefined
        }
      >
        <p>
          {errorMessage(impact.error)} {actionDescription} starts a new UniFi controller generation if any gateway uses
          it.
        </p>
      </Note>
    );
  }
  return null;
}

export function EntityConflictBanner({
  title,
  message,
  busy,
  reloading = false,
  reloadError,
  onReload,
  onOverwrite,
}: Readonly<{
  title: string;
  message: string;
  busy: boolean;
  reloading?: boolean;
  reloadError?: string;
  onReload: () => void;
  onOverwrite?: () => void;
}>) {
  return (
    <div role="alert">
      <Note severity="warning" title={title}>
        <p>{message}</p>
        {reloadError && <p className="field-error">Could not reload: {reloadError}</p>}
        <div className="live-conflict-actions">
          <button type="button" className="action secondary" disabled={reloading} onClick={onReload}>
            {reloading ? "Reloading…" : "Reload"}
          </button>
          {onOverwrite && (
            <button type="button" className="action primary" disabled={busy || reloading} onClick={onOverwrite}>
              Save mine over it
            </button>
          )}
        </div>
      </Note>
    </div>
  );
}

export function outcomeWarningMessages(outcome: Outcome | undefined): string[] {
  if (!outcome || !Array.isArray(outcome.warnings)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const issue of outcome.warnings) {
    const msg = typeof issue.message === "string" ? issue.message.trim() : "";
    if (msg && !seen.has(msg)) {
      seen.add(msg);
      out.push(msg);
    }
  }
  return out;
}

export function formatSavedNotice(base: string, warnings: readonly string[]): string {
  if (warnings.length === 0) return base;
  const label = warnings.length === 1 ? "warning" : `${warnings.length} warnings`;
  return `${base} (with ${label}: ${warnings.join("; ")})`;
}

export function SavedWarningsNote({
  warnings,
  onDismiss,
  title,
}: Readonly<{
  warnings: readonly string[];
  onDismiss: () => void;
  title?: string;
}>) {
  if (warnings.length === 0) return null;
  return (
    <output style={{ display: "block" }}>
      <Note
        severity="warning"
        title={title ?? (warnings.length === 1 ? "Saved with a warning" : "Saved with warnings")}
        action={
          <button type="button" className="text-link" onClick={onDismiss}>
            Dismiss
          </button>
        }
      >
        {warnings.map((w) => (
          <p key={w}>{escapeControl(w)}</p>
        ))}
      </Note>
    </output>
  );
}

export function InspectorErrorState({
  title,
  error,
  onRetry,
}: Readonly<{
  title: string;
  error: unknown;
  onRetry: () => void;
}>) {
  return (
    <Note severity="critical" title={title}>
      <p>{errorMessage(error)}</p>
      <div className="live-banner-actions">
        <button type="button" className="action secondary" onClick={onRetry}>
          Retry
        </button>
      </div>
    </Note>
  );
}

/** Core marks unlisted missing-secret placeholders with an empty `source` string. */
export function isSelectableSecret(secret: { source?: string }): boolean {
  return secret.source !== "";
}

/**
 * Where a referenced secret stands in a successfully read secrets list. Core lists a referenced
 * name that no source provides as an empty-source row, so only a selectable row counts as present;
 * when an external source could not be read (`source_unavailable`), absence is not confirmed.
 */
export function secretPresence(
  secrets: readonly Pick<SecretView, "name" | "source" | "source_unavailable">[],
  name: string,
): "present" | "missing" | "source_unavailable" {
  const row = secrets.find((s) => s.name === name);
  if (row && isSelectableSecret(row)) return "present";
  return row?.source_unavailable ? "source_unavailable" : "missing";
}

export function buildSecretOptions(
  secrets: readonly SecretView[] | undefined,
  referencedNames: readonly string[],
  emptyLabel: string,
  confirmed = true,
): { value: string; label: string }[] {
  const all = secrets ?? [];
  const known = all.filter(isSelectableSecret);
  const unavailable = new Set(all.filter((s) => s.source_unavailable).map((s) => s.name));
  const missing = referencedNames.filter(
    (name, idx, arr) => Boolean(name) && arr.indexOf(name) === idx && !known.some((s) => s.name === name),
  );
  const missingSuffix = confirmed ? " (missing)" : " (saved)";
  return [
    { value: "", label: emptyLabel },
    ...known.map((s) => ({ value: s.name, label: escapeControl(secretDisplayName(s)) })),
    ...missing.map((name) => ({
      value: name,
      label: `${escapeControl(name)}${unavailable.has(name) ? " (source unavailable)" : missingSuffix}`,
    })),
  ];
}

export function buildStoreOptions(
  stores: readonly TrustStoreDef[] | undefined,
  currentStore: string,
  defaultLabel: string,
): { value: string; label: string }[] {
  const known = stores ?? [];
  return [
    { value: "", label: defaultLabel },
    ...known.map((t) => ({ value: t.id, label: escapeControl(t.name || t.id) })),
    ...(currentStore && !known.some((t) => t.id === currentStore)
      ? [{ value: currentStore, label: `${escapeControl(currentStore)} (missing)` }]
      : []),
  ];
}

function unresolvedDeleteReason(
  references: References | undefined,
  referencesPending?: boolean,
  referencesError?: boolean,
): string | undefined {
  if (referencesPending) return "Checking references…";
  if (referencesError) return "Could not check references. Retry loading references before deleting.";
  if (references === undefined) return "Checking references…";
  return references.used_by.length > 0 ? summarizeUsers(references.used_by) : undefined;
}

function UnavailableDeleteAction({
  noun,
  reason,
  showRetry,
  onRetry,
}: Readonly<{
  noun: string;
  reason: string;
  showRetry: boolean;
  onRetry: () => void;
}>) {
  const unavailable = (
    <UnavailableAction reason={reason}>
      <Trash2 size={14} /> Delete {noun}
    </UnavailableAction>
  );
  if (!showRetry) return unavailable;
  return (
    <div className="live-conflict-actions">
      {unavailable}
      <button type="button" className="action secondary" onClick={onRetry}>
        Retry
      </button>
    </div>
  );
}

export function LiveDeleteSection({
  noun,
  name,
  references,
  referencesPending,
  referencesError,
  onRetryReferences,
  disabledReason,
  onDelete,
}: Readonly<{
  noun: string;
  name: string;
  references: References | undefined;
  referencesPending?: boolean;
  referencesError?: boolean;
  onRetryReferences: () => void;
  disabledReason?: string;
  onDelete: () => Promise<void>;
}>) {
  const active = useShellOverlay();
  const [confirming, setConfirming] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  if (!active && confirming) setConfirming(false);
  const blockReason = disabledReason ?? unresolvedDeleteReason(references, referencesPending, referencesError);

  async function confirmDelete() {
    setError("");
    setPending(true);
    try {
      await onDelete();
    } catch (e) {
      setError(mapWriteError(e).message);
      setConfirming(false);
      onRetryReferences();
    } finally {
      setPending(false);
    }
  }

  let control: ReactNode;
  if (blockReason) {
    control = (
      <UnavailableDeleteAction
        noun={noun}
        reason={blockReason}
        showRetry={Boolean(referencesError && !referencesPending && !disabledReason)}
        onRetry={onRetryReferences}
      />
    );
  } else if (confirming) {
    control = (
      <Note severity="warning" title={`Delete ${noun} "${escapeControl(name)}"?`}>
        <p>This permanently removes the {noun} from Picket Core.</p>
        <div className="live-conflict-actions">
          <button type="button" className="action secondary" disabled={pending} onClick={() => setConfirming(false)}>
            Cancel
          </button>
          <button type="button" className="action danger" disabled={pending} onClick={() => void confirmDelete()}>
            {pending ? "Deleting…" : "Confirm delete"}
          </button>
        </div>
      </Note>
    );
  } else {
    control = (
      <button type="button" className="action secondary" onClick={() => setConfirming(true)}>
        <Trash2 size={14} /> Delete {noun}
      </button>
    );
  }

  return (
    <Section title="Delete">
      {error && (
        <div role="alert">
          <Note severity="critical" title={`Could not delete ${noun}`}>
            <p>{error}</p>
          </Note>
        </div>
      )}
      {control}
    </Section>
  );
}

export const CORE_PROXY_REQUIRED_MSG = "Core must be able to reach this proxy.";

export function buildCoreProxyOptions(
  proxies: readonly ProxyDef[],
  selectedProxy: string,
  proxiesConfirmed: boolean,
  directLabel = "Direct HTTPS",
): { value: string; label: string }[] {
  const options = [
    { value: "", label: directLabel },
    ...proxies.map((p) => ({ value: p.id, label: escapeControl(p.name || p.id) })),
  ];
  if (selectedProxy && !proxies.some((p) => p.id === selectedProxy)) {
    const suffix = proxiesConfirmed ? " (deleted proxy)" : " (saved proxy)";
    options.push({ value: selectedProxy, label: `${escapeControl(selectedProxy)}${suffix}` });
  }
  return options;
}

export function coreProxyUnavailableReason(
  id: string,
  proxies: readonly ProxyDef[],
  proxiesConfirmed: boolean,
): string | undefined {
  if (!id) return undefined;
  const found = proxies.find((p) => p.id === id);
  if (found) {
    return found.reachable_from?.core === false ? `${CORE_PROXY_REQUIRED_MSG} Gateway-only proxy.` : undefined;
  }
  return proxiesConfirmed ? "Proxy no longer exists" : undefined;
}

export function coreProxyProblem(
  selectedProxy: string,
  proxies: readonly ProxyDef[],
  proxiesConfirmed: boolean,
  directLabel = "Direct HTTPS",
): string | null {
  if (!selectedProxy) return null;
  const known = proxies.find((p) => p.id === selectedProxy);
  if (known?.reachable_from?.core === false) {
    return `${CORE_PROXY_REQUIRED_MSG} Choose a Core-reachable proxy or ${directLabel}.`;
  }
  if (!known && proxiesConfirmed) {
    return `Saved proxy no longer exists. Choose a Core-reachable proxy or ${directLabel}.`;
  }
  return null;
}

export function RetryNote({
  title,
  error,
  detail,
  severity = "warning",
  onRetry,
}: Readonly<{
  title: string;
  error: unknown;
  detail?: string;
  severity?: "warning" | "critical";
  onRetry: () => void;
}>) {
  return (
    <Note
      severity={severity}
      title={title}
      action={
        <button type="button" className="text-link" onClick={onRetry}>
          Retry
        </button>
      }
    >
      <p>
        {errorMessage(error)}
        {detail ? ` ${detail}` : ""}
      </p>
    </Note>
  );
}
