import { useMemo, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Timer } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { useEntities } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import { useAllowGrants, useGrantTempAllow, useRevokeTempAllow } from "@/api/queries/unifi";
import type { AllowGrant, EdgeView, LogDetail } from "@/api/types";
import { displayText } from "@/lib/defang";
import { parseDuration } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import {
  Choice,
  FactList,
  LinkRow,
  Note,
  PanelAction,
  Section,
  State,
  UnavailableAction,
  type FactRow,
} from "../../console/primitives";
import type { Go } from "../../console/routes";
import { timestamp } from "../../console/time";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

export const MIN_ALLOW_S = 60;
export const DEFAULT_ALLOW_MAX_S = 24 * 3600;
export const MAX_ALLOW_S = 72 * 3600;
export const SINGLE_SWITCH_ON_POLICY = {
  self_service: true,
  ips: true,
  max_duration: "72h",
} as const;

const DURATION_PRESETS_S = [60, 300, 900, 1800, 3600, 14_400, 28_800, 86_400, 172_800, MAX_ALLOW_S] as const;
const DEFAULT_GRANT_DURATION_S = 900;

const REFUSAL_REASONS: Record<string, string> = {
  limit: "The gateway reached its temporary-allow capacity limit.",
  max_active: "The gateway reached its active temporary-allow limit.",
  bypass_off: "A governing profile no longer permits temporary allows.",
  profile_gone: "The block's profile no longer exists.",
  unknown_device: "The request's address no longer belongs to the same device.",
  invalid: "The temporary allow request was invalid.",
};

export interface TemporaryAllowPolicySummary {
  enabled: boolean;
  selfService: boolean;
  ips: boolean;
  maxDurationS: number;
  rawMax: string;
  zeroDenied: boolean;
  isStandardSingleSwitch: boolean;
  isRestricted: boolean;
}

export function parseProfileTemporaryAllowPolicy(
  ta:
    | {
        self_service?: boolean;
        ips?: boolean;
        max_duration?: string | null;
      }
    | null
    | undefined,
): TemporaryAllowPolicySummary {
  const selfService = Boolean(ta?.self_service);
  const ips = Boolean(ta?.ips);
  const rawMax = (ta?.max_duration ?? "1d").trim() || "1d";
  const parsed = rawMax === "0" || rawMax === "0s" ? 0 : parseDuration(rawMax);
  let maxDurationS: number;
  if (parsed === null || !Number.isFinite(parsed)) {
    maxDurationS = DEFAULT_ALLOW_MAX_S;
  } else if (parsed < MIN_ALLOW_S) {
    maxDurationS = 0;
  } else {
    maxDurationS = Math.min(Math.floor(parsed), MAX_ALLOW_S);
  }
  const enabled = selfService && maxDurationS >= MIN_ALLOW_S;
  const zeroDenied = selfService && maxDurationS === 0;
  const isStandardSingleSwitch = enabled && ips && maxDurationS === MAX_ALLOW_S;
  const isRestricted = enabled && !isStandardSingleSwitch;
  return {
    enabled,
    selfService,
    ips,
    maxDurationS,
    rawMax,
    zeroDenied,
    isStandardSingleSwitch,
    isRestricted,
  };
}

export function formatAllowDurationLabel(seconds: number): string {
  if (seconds < 60) return `${seconds} ${seconds === 1 ? "second" : "seconds"}`;
  if (seconds % 3600 === 0) {
    const h = seconds / 3600;
    return `${h} ${h === 1 ? "hour" : "hours"}`;
  }
  if (seconds % 60 === 0) {
    const m = seconds / 60;
    return `${m} ${m === 1 ? "minute" : "minutes"}`;
  }
  const m = Math.floor(seconds / 60);
  const rem = seconds % 60;
  return `${m}m ${rem}s`;
}

export function formatAllowDurationCompact(seconds: number): string {
  if (seconds % 3600 === 0) return `${seconds / 3600}h`;
  if (seconds % 60 === 0) return `${seconds / 60}m`;
  return `${seconds}s`;
}

export function durationOptionsForMax(maxSeconds: number): Array<{ value: string; label: string }> {
  const cap = Math.min(Math.floor(maxSeconds), MAX_ALLOW_S);
  if (cap < MIN_ALLOW_S) return [];
  const secs: number[] = DURATION_PRESETS_S.filter((s) => s <= cap);
  if (!secs.includes(cap)) secs.push(cap);
  return secs.map((s) => ({ value: String(s), label: formatAllowDurationLabel(s) }));
}

function defaultDurationForMax(maxSeconds: number): string {
  const opts = durationOptionsForMax(maxSeconds);
  if (opts.some((o) => Number(o.value) === DEFAULT_GRANT_DURATION_S)) {
    return String(DEFAULT_GRANT_DURATION_S);
  }
  return opts.at(-1)?.value ?? String(MIN_ALLOW_S);
}

export function refusalReasonText(code: string | null | undefined): string | null {
  if (!code) return null;
  const known = Object.hasOwn(REFUSAL_REASONS, code) ? REFUSAL_REASONS[code] : undefined;
  return known ? `${known} (${escapeControl(code)})` : escapeControl(code);
}

function isPastIso(iso: string | null | undefined, nowMs: number): boolean {
  if (!iso || nowMs <= 0) return false;
  const parsed = Date.parse(iso);
  return Number.isFinite(parsed) && parsed <= nowMs;
}

export type GrantStatusKind =
  | "pending"
  | "refused"
  | "acknowledged"
  | "revoke_pending"
  | "ended"
  | "expired"
  | "revoked";

export interface GrantStateDescription {
  kind: GrantStatusKind;
  label: string;
  tone: string;
  detail: string;
  canRevoke: boolean;
  effectiveExpiresAt: string;
}

export function describeGrantState(
  grant: AllowGrant,
  edgeOffline: boolean,
  nowMs = 0,
): GrantStateDescription {
  const effectiveExpiresAt = grant.allow_expires_at || grant.expires_at;
  if (grant.state === "refused") {
    return {
      kind: "refused",
      label: "Refused",
      tone: "red",
      detail: refusalReasonText(grant.refusal) ?? "The temporary allow request was refused.",
      canRevoke: false,
      effectiveExpiresAt,
    };
  }
  if (grant.state === "revoked") {
    return {
      kind: "revoked",
      label: "Revoked",
      tone: "gray",
      detail: "Revoked before the gateway activated the allow.",
      canRevoke: false,
      effectiveExpiresAt,
    };
  }
  if (grant.state === "expired") {
    return {
      kind: "expired",
      label: "Expired",
      tone: "gray",
      detail: "Expired before the gateway reported it.",
      canRevoke: false,
      effectiveExpiresAt,
    };
  }
  if (grant.state === "requested") {
    if (isPastIso(grant.expires_at, nowMs)) {
      return {
        kind: "expired",
        label: "Expired",
        tone: "gray",
        detail: "Expired before the gateway confirmed the request.",
        canRevoke: false,
        effectiveExpiresAt,
      };
    }
    return {
      kind: "pending",
      label: "Pending",
      tone: "amber",
      detail: edgeOffline
        ? "Queued on Core while this gateway is offline. The gateway will evaluate it when it reconnects."
        : "Waiting for gateway confirmation.",
      canRevoke: true,
      effectiveExpiresAt,
    };
  }
  // grant.state === "made" (acknowledged by the gateway); Core derives allow_state from temp_allows.
  if (grant.allow_state === "revoke_pending") {
    return {
      kind: "revoke_pending",
      label: "Acknowledged · Revoke pending",
      tone: "amber",
      detail: "Gateway acknowledged the allow; revocation was requested and awaits gateway confirmation.",
      canRevoke: false,
      effectiveExpiresAt,
    };
  }
  if (grant.allow_state === "revoked") {
    return {
      kind: "revoked",
      label: "Revoked",
      tone: "gray",
      detail: "Gateway acknowledged the allow and later confirmed its revocation.",
      canRevoke: false,
      effectiveExpiresAt,
    };
  }
  if (grant.allow_state === "ended") {
    return {
      kind: "ended",
      label: "Ended",
      tone: "gray",
      detail: "Gateway acknowledged the allow; it has since ended.",
      canRevoke: false,
      effectiveExpiresAt,
    };
  }
  if (grant.allow_state === "expired" || (!grant.allow_state && isPastIso(effectiveExpiresAt, nowMs))) {
    return {
      kind: "expired",
      label: "Expired",
      tone: "gray",
      detail: "Gateway acknowledged the allow; it has since expired.",
      canRevoke: false,
      effectiveExpiresAt,
    };
  }
  return {
    kind: "acknowledged",
    label: "Acknowledged",
    tone: "green",
    detail: "Confirmed and active on the gateway.",
    canRevoke: true,
    effectiveExpiresAt,
  };
}

export interface ExistingGrantFeedback {
  recordId: string;
  grant: AllowGrant;
  requestedDurationS: number;
  requestedSubdomains: boolean;
}

function upsertAllowGrant(current: readonly AllowGrant[] | undefined, grant: AllowGrant): AllowGrant[] {
  const existing = current ?? [];
  const filtered = existing.filter((g) => g.id !== grant.id);
  return [grant, ...filtered];
}

function unavailableTempAllowInfo(params: {
  matchingGrants: readonly AllowGrant[];
  edgeOffline: boolean;
  asOfMs: number;
  eligibility: LogDetail["temporary_allow"];
  dialogOpen: boolean;
  grantsError: unknown;
  grantsPending: boolean;
}): { label: string; reason: string } | null {
  for (const g of params.matchingGrants) {
    const state = describeGrantState(g, params.edgeOffline, params.asOfMs);
    if (state.kind === "pending") {
      return {
        label: "Temporary allow pending",
        reason:
          "A temporary allow request for this block is already pending on the gateway. Manage or revoke it above.",
      };
    }
    if (state.kind === "acknowledged") {
      return {
        label: "Temporarily allowed",
        reason: "An active temporary allow is already in force for this block. Revoke it above or on the client.",
      };
    }
  }
  if (!params.eligibility?.eligible) {
    return {
      label: "Allow temporarily",
      reason: params.eligibility?.reason ?? "Temporary allows are unavailable for this query.",
    };
  }
  if (!params.dialogOpen && params.grantsError) {
    return {
      label: "Allow temporarily",
      reason: `Existing temporary allow status is unknown (${errorMessage(params.grantsError)}). Retry loading temporary allow requests above before creating a new one.`,
    };
  }
  if (!params.dialogOpen && params.grantsPending) {
    return {
      label: "Allow temporarily",
      reason: "Checking existing temporary allow requests…",
    };
  }
  return null;
}

function formatTempAllowContext(
  detail: LogDetail,
  edge: EdgeView | undefined,
  eligibility: NonNullable<LogDetail["temporary_allow"]>,
  flagged: ReadonlySet<string>,
) {
  const cleanName = detail.qname.replace(/\.$/, "");
  const displayName = displayText(cleanName, flagged);
  const gatewayName = escapeControl(edge?.name || detail.edge);
  const identityLabel =
    detail.device_context?.name || detail.mac || detail.device || detail.source_addr;
  const deviceFact =
    detail.mac && detail.mac.toLowerCase() !== identityLabel.toLowerCase()
      ? `${escapeControl(identityLabel)} (${escapeControl(detail.mac)} · ${escapeControl(detail.source_addr)})`
      : `${escapeControl(identityLabel)} (${escapeControl(detail.source_addr)})`;
  const governingText = eligibility.governing_profiles
    .map((p) =>
      p.max_duration_s < MAX_ALLOW_S
        ? `${escapeControl(p.name || p.id)} (max ${formatAllowDurationCompact(p.max_duration_s)})`
        : escapeControl(p.name || p.id),
    )
    .join(", ");
  const limitingName = eligibility.limiting_profile_name || eligibility.limiting_profile;
  return { displayName, gatewayName, deviceFact, governingText, limitingName };
}

async function submitTempAllowGrant(params: {
  detail: LogDetail;
  grantsError: unknown;
  effectiveDuration: string;
  maxDurationS: number;
  subdomains: boolean;
  edgeOffline: boolean;
  mutateAsync: ReturnType<typeof useGrantTempAllow>["mutateAsync"];
  qc: ReturnType<typeof useQueryClient>;
  notify: (message: string) => void;
  onExistingGrant?: (feedback: ExistingGrantFeedback | null) => void;
}) {
  const {
    detail,
    grantsError,
    effectiveDuration,
    maxDurationS,
    subdomains,
    edgeOffline,
    mutateAsync,
    qc,
    notify,
    onExistingGrant,
  } = params;
  if (grantsError) {
    throw new Error(
      `Existing temporary allow status is unknown: ${errorMessage(grantsError)}. Retry before creating a new request.`,
    );
  }
  const seconds = Number(effectiveDuration);
  if (!Number.isInteger(seconds) || seconds < MIN_ALLOW_S || seconds > maxDurationS) {
    throw new Error(`Duration must be between 1 minute and ${formatAllowDurationLabel(maxDurationS)}.`);
  }
  try {
    const answer = await mutateAsync({
      edge: detail.edge,
      body: {
        record: detail.id,
        duration_s: seconds,
        subdomains,
      },
    });
    qc.setQueryData<AllowGrant[]>(
      qk.allowGrants({ edge: detail.edge, record: detail.id, state: "all" }),
      (prev) => upsertAllowGrant(prev, answer.grant),
    );
    if (!answer.created) {
      onExistingGrant?.({
        recordId: detail.id,
        grant: answer.grant,
        requestedDurationS: seconds,
        requestedSubdomains: subdomains,
      });
      notify("Existing temporary allow kept; selected duration and subdomain choice were not applied.");
      return;
    }
    onExistingGrant?.(null);
    notify(
      edgeOffline
        ? "Temporary allow queued (gateway offline)"
        : "Temporary allow requested; awaiting gateway confirmation",
    );
  } catch (e) {
    throw new Error(mapWriteError(e).message, { cause: e });
  }
}

function TempAllowDialogBody({
  detailId,
  grantsError,
  grantsFetching,
  onRetryGrants,
  edgeOffline,
  gatewayName,
  displayName,
  deviceFact,
  governingCount,
  governingText,
  effectiveDuration,
  durationOptions,
  onDurationChange,
  limitingName,
  maxDurationS,
  subdomains,
  onSubdomainsChange,
}: Readonly<{
  detailId: string;
  grantsError: unknown;
  grantsFetching: boolean;
  onRetryGrants: () => void;
  edgeOffline: boolean;
  gatewayName: string;
  displayName: ReactNode;
  deviceFact: string;
  governingCount: number;
  governingText: string;
  effectiveDuration: string;
  durationOptions: readonly { value: string; label: string }[];
  onDurationChange: (next: string) => void;
  limitingName: string | null | undefined;
  maxDurationS: number;
  subdomains: boolean;
  onSubdomainsChange: (next: boolean) => void;
}>) {
  return (
    <>
      {grantsError ? (
        <Note
          severity="warning"
          title="Could not verify existing temporary allows"
          action={
            <button type="button" className="text-link" disabled={grantsFetching} onClick={onRetryGrants}>
              {grantsFetching ? "Retrying…" : "Retry"}
            </button>
          }
        >
          <p>
            Existing temporary allow status is unknown: {errorMessage(grantsError)}. Retry before creating a new
            request.
          </p>
        </Note>
      ) : null}
      {edgeOffline && (
        <Note severity="warning" title="Gateway offline">
          <p>
            {gatewayName} is currently offline. Core will queue this request as pending until the gateway reconnects
            and evaluates it.
          </p>
        </Note>
      )}
      <p>
        Allow <strong>{displayName}</strong> for this device only. The gateway must confirm the request before traffic
        is permitted.
      </p>
      <FactList
        rows={[
          {
            label: "Gateway",
            value: edgeOffline ? (
              <>
                {gatewayName} <State tone="amber">Offline</State>
              </>
            ) : (
              gatewayName
            ),
          },
          { label: "Device", value: deviceFact },
          { label: "Recorded block", value: <code>{escapeControl(detailId)}</code> },
          {
            label: governingCount > 1 ? "Governing profiles" : "Governing profile",
            value: governingText,
          },
        ]}
      />
      <div className="field">
        Duration
        <Choice
          label="Duration"
          value={effectiveDuration}
          options={durationOptions}
          onChange={onDurationChange}
        />
        {limitingName && maxDurationS < MAX_ALLOW_S && (
          <small>
            Limited to {formatAllowDurationLabel(maxDurationS)} by {escapeControl(limitingName)}.
          </small>
        )}
      </div>
      <label className="row">
        <input
          type="checkbox"
          checked={subdomains}
          onChange={(e) => onSubdomainsChange(e.target.checked)}
        />
        <span>Also allow subdomains of {displayName}</span>
      </label>
    </>
  );
}

export function LiveTemporaryAllow({
  detail,
  edges,
  flagged,
  onExistingGrant,
}: Readonly<{
  detail: LogDetail;
  edges: readonly EdgeView[] | undefined;
  flagged: ReadonlySet<string>;
  onExistingGrant?: (feedback: ExistingGrantFeedback | null) => void;
}>) {
  const { notify } = useLiveSession();
  const qc = useQueryClient();
  const isBlock = detail.decision === "block";
  const grantsQuery = useAllowGrants({ edge: detail.edge, record: detail.id }, { enabled: isBlock });
  const grantMutation = useGrantTempAllow();

  const [dialogOpen, setDialogOpen] = useState(false);
  const [durationS, setDurationS] = useState(String(DEFAULT_GRANT_DURATION_S));
  const [subdomains, setSubdomains] = useState(false);

  const matchingGrants = useMemo(
    () => (grantsQuery.data ?? []).filter((g) => g.edge === detail.edge && g.record === detail.id),
    [grantsQuery.data, detail.edge, detail.id],
  );

  if (!isBlock) return null;

  const edge = edges?.find((e) => e.id === detail.edge);
  const edgeOffline = edge?.status ? !edge.status.online : false;
  const eligibility = detail.temporary_allow;
  const unavailable = unavailableTempAllowInfo({
    matchingGrants,
    edgeOffline,
    asOfMs: grantsQuery.dataUpdatedAt,
    eligibility,
    dialogOpen,
    grantsError: grantsQuery.error,
    grantsPending: grantsQuery.isPending,
  });
  if (unavailable || !eligibility) {
    return (
      <UnavailableAction reason={unavailable?.reason ?? "Temporary allows are unavailable for this query."}>
        <Timer />
        {unavailable?.label ?? "Allow temporarily"}
      </UnavailableAction>
    );
  }

  const maxDurationS = eligibility.max_duration_s ?? MAX_ALLOW_S;
  const durationOptions = durationOptionsForMax(maxDurationS);
  if (durationOptions.length === 0) {
    return (
      <UnavailableAction reason="Temporary allows are unavailable for this query.">
        <Timer />
        Allow temporarily
      </UnavailableAction>
    );
  }

  const effectiveDuration = durationOptions.some((o) => o.value === durationS)
    ? durationS
    : defaultDurationForMax(maxDurationS);
  const { displayName, gatewayName, deviceFact, governingText, limitingName } = formatTempAllowContext(
    detail,
    edge,
    eligibility,
    flagged,
  );

  return (
    <PanelAction
      label="Allow temporarily"
      icon={<Timer />}
      title="Temporary allow"
      hint="Request a bounded temporary exception for this device and blocked query on its gateway."
      submit="Allow temporarily"
      submitDisabled={grantMutation.isPending || Boolean(grantsQuery.error)}
      onOpen={() => {
        setDurationS(defaultDurationForMax(maxDurationS));
        setSubdomains(false);
      }}
      onOpenChange={setDialogOpen}
      apply={() =>
        submitTempAllowGrant({
          detail,
          grantsError: grantsQuery.error,
          effectiveDuration,
          maxDurationS,
          subdomains,
          edgeOffline,
          mutateAsync: grantMutation.mutateAsync,
          qc,
          notify,
          onExistingGrant,
        })
      }
    >
      <TempAllowDialogBody
        detailId={detail.id}
        grantsError={grantsQuery.error}
        grantsFetching={grantsQuery.isFetching}
        onRetryGrants={() => void grantsQuery.refetch()}
        edgeOffline={edgeOffline}
        gatewayName={gatewayName}
        displayName={displayName}
        deviceFact={deviceFact}
        governingCount={eligibility.governing_profiles.length}
        governingText={governingText}
        effectiveDuration={effectiveDuration}
        durationOptions={durationOptions}
        onDurationChange={setDurationS}
        limitingName={limitingName}
        maxDurationS={maxDurationS}
        subdomains={subdomains}
        onSubdomainsChange={setSubdomains}
      />
    </PanelAction>
  );
}

function ExistingGrantNotice({
  feedback,
  edgeOffline,
  asOfMs,
  onDismiss,
}: Readonly<{
  feedback: ExistingGrantFeedback;
  edgeOffline: boolean;
  asOfMs: number;
  onDismiss?: () => void;
}>) {
  const status = describeGrantState(feedback.grant, edgeOffline, asOfMs);
  const stateWord = status.kind === "acknowledged" ? "active" : status.label.toLowerCase();
  const actualScope = feedback.grant.subdomains ? "domain and subdomains" : "exact domain only";
  const selectedScope = feedback.requestedSubdomains ? "domain and subdomains" : "exact domain only";
  return (
    <Note
      severity="warning"
      title="Existing temporary allow kept"
      action={
        onDismiss ? (
          <button type="button" className="text-link" onClick={onDismiss}>
            Dismiss
          </button>
        ) : undefined
      }
    >
      <p>
        Core returned existing {stateWord} temporary allow <code>{escapeControl(feedback.grant.id)}</code> instead of
        creating a new one. Your selected {formatAllowDurationLabel(feedback.requestedDurationS)} duration and{" "}
        {selectedScope} choice were not applied.
      </p>
      <p>
        Existing grant covers {actualScope} and expires {timestamp(status.effectiveExpiresAt)}.
      </p>
    </Note>
  );
}

export function QueryGrantsSection({
  detail,
  edges,
  flagged,
  go,
  existingFeedback,
  onDismissExistingFeedback,
}: Readonly<{
  detail: LogDetail;
  edges: readonly EdgeView[] | undefined;
  flagged: ReadonlySet<string>;
  go: Go;
  existingFeedback?: ExistingGrantFeedback | null;
  onDismissExistingFeedback?: () => void;
}>) {
  const { notify } = useLiveSession();
  const isBlock = detail.decision === "block";
  const profilesQuery = useEntities("profiles", { enabled: isBlock });
  const grantsQuery = useAllowGrants({ edge: detail.edge, record: detail.id }, { enabled: isBlock });
  const revokeMutation = useRevokeTempAllow();
  const [revokeError, setRevokeError] = useState("");
  const [revokingId, setRevokingId] = useState<string | null>(null);

  const matching = useMemo(
    () => (grantsQuery.data ?? []).filter((g) => g.edge === detail.edge && g.record === detail.id),
    [grantsQuery.data, detail.edge, detail.id],
  );
  const profileNames = useMemo(
    () => new Map((profilesQuery.data ?? []).map((p) => [p.id, p.name || p.id])),
    [profilesQuery.data],
  );

  if (!isBlock) return null;

  const edge = edges?.find((e) => e.id === detail.edge);
  const edgeOffline = edge?.status ? !edge.status.online : false;
  const asOfMs = grantsQuery.dataUpdatedAt;
  const activeFeedback = existingFeedback?.recordId === detail.id ? existingFeedback : null;

  if (grantsQuery.error) {
    return (
      <Section title="Temporary allow requests">
        {activeFeedback && (
          <ExistingGrantNotice
            feedback={activeFeedback}
            edgeOffline={edgeOffline}
            asOfMs={asOfMs}
            onDismiss={onDismissExistingFeedback}
          />
        )}
        <Note
          severity="warning"
          title="Could not load temporary allow requests"
          action={
            <button
              type="button"
              className="text-link"
              disabled={grantsQuery.isFetching}
              onClick={() => void grantsQuery.refetch()}
            >
              {grantsQuery.isFetching ? "Retrying…" : "Retry"}
            </button>
          }
        >
          <p>Existing temporary allow status is unknown: {errorMessage(grantsQuery.error)}</p>
        </Note>
      </Section>
    );
  }
  if (matching.length === 0 && !activeFeedback) return null;

  return (
    <Section title="Temporary allow requests">
      {activeFeedback && (
        <ExistingGrantNotice
          feedback={activeFeedback}
          edgeOffline={edgeOffline}
          asOfMs={asOfMs}
          onDismiss={onDismissExistingFeedback}
        />
      )}
      {revokeError && (
        <Note severity="warning" title="Revoke failed">
          <p>{revokeError}</p>
        </Note>
      )}
      {matching.map((g) => {
        const status = describeGrantState(g, edgeOffline, asOfMs);
        const profileLabel = g.profile ? profileNames.get(g.profile) ?? g.profile : null;
        const rows: FactRow[] = [
          { label: "Request", value: <code>{escapeControl(g.id)}</code> },
          {
            label: "State",
            value: <State tone={status.tone}>{status.label}</State>,
          },
          {
            label: "Target",
            value: (
              <>
                <code>{displayText(g.target, flagged)}</code>
                {g.subdomains ? " (and subdomains)" : ""}
              </>
            ),
          },
          { label: "Device", value: escapeControl(g.device || g.source_addr) },
          ...(profileLabel ? [{ label: "Profile", value: escapeControl(profileLabel) }] : []),
          { label: "Requested", value: timestamp(g.requested_at) },
          { label: "Expires", value: timestamp(status.effectiveExpiresAt) },
          ...(g.reported_at ? [{ label: "Reported", value: timestamp(g.reported_at) }] : []),
          ...(g.refusal ? [{ label: "Refusal", value: refusalReasonText(g.refusal) ?? escapeControl(g.refusal) }] : []),
        ];
        return (
          <div key={g.id} className="live-card">
            <FactList rows={rows} />
            <p>{status.detail}</p>
            {g.alert_id != null && (
              <LinkRow
                go={go}
                page="alerts"
                id={String(g.alert_id)}
                label={`Refused temporary allow alert #${g.alert_id}`}
                meta="Alert"
                icon={<AlertTriangle size={16} />}
              />
            )}
            {status.canRevoke && (
              <div className="live-banner-actions">
                <button
                  type="button"
                  className="action secondary"
                  disabled={revokeMutation.isPending && revokingId === g.id}
                  onClick={() => {
                    setRevokeError("");
                    setRevokingId(g.id);
                    void revokeMutation
                      .mutateAsync({ edge: g.edge, allowId: g.id })
                      .then(() =>
                        notify(
                          status.kind === "pending"
                            ? "Pending temporary allow revoked"
                            : "Temporary allow revoke requested",
                        ),
                      )
                      .catch((e: unknown) => setRevokeError(mapWriteError(e).message))
                      .finally(() => setRevokingId(null));
                  }}
                >
                  Revoke
                </button>
              </div>
            )}
          </div>
        );
      })}
    </Section>
  );
}
