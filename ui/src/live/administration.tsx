import { Fragment, useEffect, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Clock, FingerprintPattern, KeyRound, Server, ShieldCheck } from "lucide-react";
import { errorMessage } from "@/api/errors";
import {
  StaleSettings,
  reloadAfterConflict,
  usePinnedSettingsVersion,
  useSaveSettings,
  useSettings,
} from "@/api/queries/core";
import type { SettingsView } from "@/api/types";
import { formatExactDuration, parseCoreDuration } from "@/lib/duration";
import { formatSeconds } from "@/lib/format";
import { isDnsLabel } from "@/lib/ids";
import { isIpAddress, parseAndValidateWebAddresses, validateBindAddress } from "@/lib/ip";
import { PASSWORD_CONTROL_HINT, hasControlCharacter, validateNewPassword } from "@/lib/password";
import { offlineCommand, resetListenersCommand } from "@/lib/recovery";
import { escapeControl } from "@/lib/text";
import { CopyValue } from "../../console/copy";
import { corePortDefaults, edgeDnsPortDefaults, sessionLimitDefaults } from "./defaults";
import {
  Choice,
  FactList,
  InheritedField,
  InlineEdit,
  Note,
  SettingInput,
  SettingLabel,
  editMark,
} from "../../console/primitives";
import type { Go } from "../../console/routes";
import { timestamp } from "../../console/time";
import { Loading } from "./loading";
import { OfflineCommand } from "./offline-command";
import { useLiveSession } from "./provider";
import {
  computePendingRestartSummary,
  recordSavedRestartGuidance,
  useRecordedRestartGuidance,
  type RestartSettingChange,
} from "./restart-guidance";
import {
  OfflineRecoveryGuidance,
  reconcilePasswordOutcome,
  refreshAfterPasswordChange,
  submitPasswordChange,
} from "./sign-in";
import { mapWriteError } from "./write-feedback";

const BLANK_PASSWORD = { current: "", password: "", repeat: "" };

type PasswordFieldKey = keyof typeof BLANK_PASSWORD;

const PASSWORD_FIELDS: readonly [PasswordFieldKey, string, string][] = [
  ["current", "Current password", "current-password"],
  ["password", "New password", "new-password"],
  ["repeat", "Confirm new password", "new-password"],
];

function exactSessionDurationString(value: string | null | undefined, fallback: string): string {
  const raw = value?.trim();
  if (!raw) return fallback;
  const secs = parseCoreDuration(raw);
  return secs != null && secs > 0 ? formatExactDuration(secs) : raw;
}

function PasswordFieldRow({
  fieldKey,
  label,
  autoComplete,
  value,
  onPasteRejected,
  onChange,
}: Readonly<{
  fieldKey: PasswordFieldKey;
  label: string;
  autoComplete: string;
  value: string;
  onPasteRejected: () => void;
  onChange: (value: string) => void;
}>) {
  return (
    <label className="field">
      {label}
      <input
        type="password"
        autoComplete={autoComplete}
        value={value}
        onPaste={(e) => {
          // Password inputs can silently strip line breaks before onChange.
          if (fieldKey === "current" || !hasControlCharacter(e.clipboardData.getData("text/plain"))) return;
          e.preventDefault();
          onPasteRejected();
        }}
        onChange={(e) => onChange(e.target.value)}
      />
    </label>
  );
}

function PasswordSection() {
  const qc = useQueryClient();
  const { account, notify } = useLiveSession();
  const [fields, setFields] = useState(BLANK_PASSWORD);
  const [pasteError, setPasteError] = useState("");
  const [errorTitle, setErrorTitle] = useState("Changes not saved");

  async function applyPasswordChange() {
    setErrorTitle("Changes not saved");
    if (!fields.current) throw new Error("Enter the current password.");
    const problem = validateNewPassword(fields.password);
    if (problem) throw new Error(problem);
    if (fields.password !== fields.repeat) throw new Error("The new passwords don't match.");
    try {
      const ran = await submitPasswordChange(fields.current, fields.password);
      if (!ran) return;
      setFields(BLANK_PASSWORD);
      setPasteError("");
      await refreshAfterPasswordChange(qc);
      notify("Password changed");
    } catch (e) {
      const outcome = await reconcilePasswordOutcome(qc, e);
      setErrorTitle(outcome.title);
      throw new Error(outcome.message, { cause: e });
    }
  }

  return (
    <section>
      <h2>
        <KeyRound size={16} />
        Admin password
      </h2>
      <p>Changing the administrator password ends every other active session and renews this browser's session.</p>
      <OfflineRecoveryGuidance />
      {account?.initial_password && (
        <Note severity="warning" title="Initial password still active">
          <p>Replace the generated setup password so Core removes the initial-password file.</p>
        </Note>
      )}
      {account?.password_changed_at && (
        <small>Last changed · {timestamp(account.password_changed_at)}</small>
      )}
      <InlineEdit
        dirty={Object.values(fields).some(Boolean)}
        cancel={() => {
          setFields(BLANK_PASSWORD);
          setPasteError("");
          setErrorTitle("Changes not saved");
        }}
        submitDisabled={Boolean(pasteError)}
        errorTitle={errorTitle}
        apply={applyPasswordChange}
        submit="Change password"
      >
        <input
          type="text"
          name="username"
          autoComplete="username"
          value={account?.user ?? "admin"}
          readOnly
          className="sr"
          tabIndex={-1}
          aria-hidden="true"
        />
        {PASSWORD_FIELDS.map(([key, label, autoComplete]) => (
          <PasswordFieldRow
            key={key}
            fieldKey={key}
            label={label}
            autoComplete={autoComplete}
            value={fields[key]}
            onPasteRejected={() => setPasteError(key)}
            onChange={(val) => {
              if (key === pasteError) setPasteError("");
              setFields({ ...fields, [key]: val });
            }}
          />
        ))}
        {pasteError && (
          <Note severity="warning" title="Password not pasted">
            <p>{PASSWORD_CONTROL_HINT}</p>
          </Note>
        )}
      </InlineEdit>
    </section>
  );
}

function SessionSection() {
  const { sessionView, sessionQuery } = useLiveSession();
  let body: ReactNode;
  if (sessionView) {
    body = (
      <FactList
        rows={[
          { label: "Account", value: escapeControl(sessionView.user) },
          { label: "Provider", value: escapeControl(sessionView.provider) },
          { label: "Signed in", value: timestamp(sessionView.created_at) },
          { label: "Maximum end", value: timestamp(sessionView.expires_at) },
          { label: "Idle timeout", value: formatSeconds(sessionView.idle_timeout_s) },
        ]}
      />
    );
  } else if (sessionQuery.isError && !sessionQuery.isFetching) {
    body = (
      <div role="alert">
        <Note
          severity="warning"
          title="Could not load session details"
          action={
            <button type="button" className="text-link" onClick={() => void sessionQuery.refetch()}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(sessionQuery.error)}</p>
        </Note>
      </div>
    );
  } else {
    body = <Loading>Refreshing session details…</Loading>;
  }
  return (
    <section>
      <h2>
        <ShieldCheck size={16} />
        Current session
      </h2>
      {body}
    </section>
  );
}

type LimitDraft = { idle?: string | null; lifetime?: string | null };

function isFieldDirty(draftVal: string | null | undefined, savedStr: string, isStored: boolean): boolean {
  if (draftVal === null) return isStored;
  return draftVal !== undefined && draftVal !== savedStr;
}

function resolveSessionLimitSecs(
  draftVal: string | null | undefined,
  savedRaw: string | null | undefined,
  defaultSecs: number,
): number | null {
  if (draftVal === null) return defaultSecs;
  if (draftVal !== undefined) return parseCoreDuration(draftVal);
  if (savedRaw) return parseCoreDuration(savedRaw) ?? defaultSecs;
  return defaultSecs;
}

function applyIdleLimitPatch(
  draftVal: string | null | undefined,
  idleSecs: number | null,
  patch: Record<string, string | null>,
  errors: Record<string, string>,
) {
  if (draftVal === null) {
    patch.session_idle = null;
  } else if (idleSecs === null) {
    errors["web.session_idle"] = "Enter a Core duration between 5m and 7d (for example 30m, 5m30s, or 1h).";
  } else if (idleSecs < sessionLimitDefaults.minIdleSecs || idleSecs > sessionLimitDefaults.maxIdleSecs) {
    errors["web.session_idle"] = "Idle timeout must be between 5m and 7d.";
  } else {
    patch.session_idle = draftVal?.trim() ?? formatExactDuration(idleSecs);
  }
}

function applyLifetimeLimitPatch(
  draftVal: string | null | undefined,
  lifetimeSecs: number | null,
  patch: Record<string, string | null>,
  errors: Record<string, string>,
) {
  if (draftVal === null) {
    patch.session_lifetime = null;
  } else if (lifetimeSecs === null) {
    errors["web.session_lifetime"] = "Enter a Core duration from the idle timeout up to 30d (for example 12h or 7d).";
  } else if (lifetimeSecs > sessionLimitDefaults.maxLifetimeSecs) {
    errors["web.session_lifetime"] = "Maximum session must be at least web.session_idle and at most 30d.";
  } else {
    patch.session_lifetime = draftVal?.trim() ?? formatExactDuration(lifetimeSecs);
  }
}

function buildSessionLimitsPatch(
  draft: LimitDraft,
  view: SettingsView,
  idleDirty: boolean,
  lifetimeDirty: boolean,
): { patch: Record<string, string | null>; errors: Record<string, string> } {
  const patch: Record<string, string | null> = {};
  const errors: Record<string, string> = {};
  const idleSecs = resolveSessionLimitSecs(
    idleDirty ? draft.idle : undefined,
    view.settings.web?.session_idle,
    sessionLimitDefaults.idleSecs,
  );
  const lifetimeSecs = resolveSessionLimitSecs(
    lifetimeDirty ? draft.lifetime : undefined,
    view.settings.web?.session_lifetime,
    sessionLimitDefaults.lifetimeSecs,
  );

  if (idleDirty) applyIdleLimitPatch(draft.idle, idleSecs, patch, errors);
  if (lifetimeDirty) applyLifetimeLimitPatch(draft.lifetime, lifetimeSecs, patch, errors);

  const canCompareBounds =
    !errors["web.session_idle"] && !errors["web.session_lifetime"] && idleSecs !== null && lifetimeSecs !== null;
  if (canCompareBounds && lifetimeSecs < idleSecs) {
    errors["web.session_lifetime"] = "Maximum session must be at least web.session_idle and at most 30d.";
  }

  return { patch, errors };
}

function updateLimitDraft(
  draft: LimitDraft,
  key: "idle" | "lifetime",
  nextValue: string | null | undefined,
  savedStr: string,
): LimitDraft {
  const effective = typeof nextValue === "string" && nextValue === savedStr ? undefined : nextValue;
  const next: LimitDraft = { ...draft };
  if (key === "idle") {
    if (effective === undefined) delete next.idle;
    else next.idle = effective;
  } else if (effective === undefined) {
    delete next.lifetime;
  } else {
    next.lifetime = effective;
  }
  return next;
}

function removeErrorKey(prev: Record<string, string>, path: string): Record<string, string> {
  if (!prev[path]) return prev;
  return Object.fromEntries(Object.entries(prev).filter(([k]) => k !== path));
}

export function useSettingsConflictReload(onReloaded: () => void) {
  const settingsQuery = useSettings();
  const [reloading, setReloading] = useState(false);
  const [reloadError, setReloadError] = useState("");

  async function reloadSettings() {
    setReloading(true);
    setReloadError("");
    try {
      const res = await reloadAfterConflict(() => settingsQuery.refetch());
      if (res.ok) {
        onReloaded();
      } else {
        setReloadError(errorMessage(res.error));
      }
    } finally {
      setReloading(false);
    }
  }

  function clearReloadError() {
    setReloadError("");
  }

  return { reloading, reloadError, reloadSettings, clearReloadError };
}

export function SettingsConflictBanner({
  conflict,
  saving,
  reloading,
  reloadError,
  warnings,
  onReload,
  onOverwrite,
  onRetryRefresh,
  retrying = false,
  refreshError,
}: Readonly<{
  conflict: StaleSettings;
  saving: boolean;
  reloading?: boolean;
  reloadError?: string;
  warnings?: ReactNode;
  onReload: () => void;
  onOverwrite: () => void;
  onRetryRefresh?: () => void;
  retrying?: boolean;
  refreshError?: unknown;
}>) {
  const missingCurrent = conflict.current === null && Boolean(onRetryRefresh);
  return (
    <div role="alert">
      <Note severity="warning" title="Settings changed elsewhere">
        <p>{conflict.message}</p>
        {missingCurrent && (
          <p>
            Current settings could not be refreshed from Core, so the values shown may be out of date. Your edits are
            kept until current data loads.
            {refreshError != null ? ` (${errorMessage(refreshError)})` : ""}
          </p>
        )}
        {conflict.current === null && !onRetryRefresh && (
          <p>
            Could not refresh the latest settings automatically
            {conflict.refreshError ? `: ${errorMessage(conflict.refreshError)}` : "."} Reload before saving to review
            current values.
          </p>
        )}
        {reloadError && <p className="field-error">Could not reload settings: {reloadError}</p>}
        {!missingCurrent && warnings}
        <div className="live-conflict-actions">
          {missingCurrent ? (
            <button type="button" className="action secondary" disabled={retrying} onClick={onRetryRefresh}>
              {retrying ? "Retrying…" : "Retry refresh"}
            </button>
          ) : (
            <button type="button" className="action secondary" disabled={reloading} onClick={onReload}>
              {reloading ? "Reloading…" : "Reload settings"}
            </button>
          )}
          <button
            type="button"
            className="action primary"
            disabled={saving || reloading || missingCurrent}
            onClick={onOverwrite}
          >
            Save mine over it
          </button>
        </div>
      </Note>
    </div>
  );
}

interface LimitFieldSpec {
  key: "idle" | "lifetime";
  path: string;
  label: string;
  help: string;
  baseline: string;
  value: string;
  isReset: boolean;
  isDirty: boolean;
  isStored: boolean;
}

function SessionLimitFieldRow({
  spec,
  fieldError,
  onReset,
  onChange,
}: Readonly<{
  spec: LimitFieldSpec;
  fieldError: string | undefined;
  onReset: () => void;
  onChange: (value: string) => void;
}>) {
  const canReset = !spec.isReset && (spec.isStored || spec.isDirty);
  return (
    <div>
      <InheritedField
        inline
        label={spec.label}
        help={spec.help}
        baseline={spec.baseline}
        reset={canReset ? onReset : undefined}
      >
        <SettingInput
          aria-label={spec.label}
          required={!spec.isReset}
          spellCheck={false}
          placeholder={spec.isReset ? `Picket default (${spec.baseline})` : spec.baseline}
          value={spec.value}
          {...editMark(spec.isDirty)}
          onChange={(e) => onChange(e.target.value)}
        />
      </InheritedField>
      {fieldError && (
        <span className="field-error" role="alert">
          {fieldError}
        </span>
      )}
    </div>
  );
}

function sessionWouldExpireNow(
  createdAt: string | undefined,
  checkedAt: number,
  lifetimeDirty: boolean,
  effectiveLifetimeSecs: number | null,
): { warn: boolean; label: string; remainingMs: number | null } {
  if (!lifetimeDirty || !createdAt || effectiveLifetimeSecs === null || effectiveLifetimeSecs <= 0) {
    return { warn: false, label: "", remainingMs: null };
  }
  const createdMs = Date.parse(createdAt);
  if (!Number.isFinite(createdMs)) {
    return { warn: false, label: "", remainingMs: null };
  }
  const elapsedMs = Math.max(0, checkedAt - createdMs);
  const thresholdMs = effectiveLifetimeSecs * 1000;
  return {
    warn: elapsedMs > thresholdMs,
    label: formatExactDuration(effectiveLifetimeSecs),
    remainingMs: elapsedMs > thresholdMs ? 0 : thresholdMs - elapsedMs,
  };
}

function useDraftEditorState<T extends object>() {
  const [draft, setDraft] = useState<T>({} as T);
  const [editBaseVersion, setEditBaseVersion] = usePinnedSettingsVersion();
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const [conflict, setConflict] = useState<StaleSettings | null>(null);

  function clearDraft() {
    setDraft({} as T);
    setEditBaseVersion(null);
    setFieldErrors({});
    setSaveError("");
    setConflict(null);
  }

  const conflictReload = useSettingsConflictReload(clearDraft);

  function updateConflict(next: StaleSettings | null) {
    conflictReload.clearReloadError();
    setConflict(next);
  }

  return {
    draft,
    setDraft,
    editBaseVersion,
    setEditBaseVersion,
    fieldErrors,
    setFieldErrors,
    saveError,
    setSaveError,
    conflict,
    setConflict: updateConflict,
    reloading: conflictReload.reloading,
    reloadError: conflictReload.reloadError,
    reloadConflict: () => void conflictReload.reloadSettings(),
    clearDraft: () => {
      conflictReload.clearReloadError();
      clearDraft();
    },
  };
}

function SessionLimitsEditor({
  view,
  refreshError,
  onRetryRefresh,
}: Readonly<{
  view: SettingsView;
  refreshError: unknown;
  onRetryRefresh: () => void;
}>) {
  const { notify, sessionView } = useLiveSession();
  const saveSettings = useSaveSettings();
  // `null` stages a reset to Core's default; a string stages an exact duration override.
  const {
    draft,
    setDraft,
    editBaseVersion,
    setEditBaseVersion,
    fieldErrors,
    setFieldErrors,
    saveError,
    setSaveError,
    conflict,
    setConflict,
    reloading,
    reloadError,
    reloadConflict,
    clearDraft,
  } = useDraftEditorState<LimitDraft>();
  const [checkedAt, setCheckedAt] = useState(() => Date.now());

  const stored = new Set(view.stored);
  const savedIdleStr = exactSessionDurationString(view.settings.web?.session_idle, sessionLimitDefaults.idle);
  const savedLifetimeStr = exactSessionDurationString(
    view.settings.web?.session_lifetime,
    sessionLimitDefaults.lifetime,
  );
  const idleStored = stored.has("web.session_idle");
  const lifetimeStored = stored.has("web.session_lifetime");
  const idleDirty = isFieldDirty(draft.idle, savedIdleStr, idleStored);
  const lifetimeDirty = isFieldDirty(draft.lifetime, savedLifetimeStr, lifetimeStored);
  const dirty = idleDirty || lifetimeDirty;

  const effectiveLifetimeSecs = resolveSessionLimitSecs(
    lifetimeDirty ? draft.lifetime : undefined,
    view.settings.web?.session_lifetime,
    sessionLimitDefaults.lifetimeSecs,
  );
  const expiryCheck = sessionWouldExpireNow(
    sessionView?.created_at,
    checkedAt,
    lifetimeDirty,
    effectiveLifetimeSecs,
  );

  // Schedule a single re-check if the current session will cross the proposed maximum duration while open.
  useEffect(() => {
    if (expiryCheck.warn || expiryCheck.remainingMs === null) return;
    const delay = Math.min(expiryCheck.remainingMs + 50, 2_147_483_647);
    const timer = window.setTimeout(() => setCheckedAt(Date.now()), delay);
    return () => window.clearTimeout(timer);
  }, [expiryCheck.warn, expiryCheck.remainingMs]);

  function stageDraftChange(
    key: "idle" | "lifetime",
    path: string,
    nextValue: string | null | undefined,
    nowMs: number,
  ) {
    setConflict(null);
    setSaveError("");
    setCheckedAt(nowMs);
    setFieldErrors((prev) => removeErrorKey(prev, path));
    const savedStr = key === "idle" ? savedIdleStr : savedLifetimeStr;
    const nextDraft = updateLimitDraft(draft, key, nextValue, savedStr);
    setDraft(nextDraft);
    const hasPending = nextDraft.idle !== undefined || nextDraft.lifetime !== undefined;
    if (!hasPending) setEditBaseVersion(null);
    else if (editBaseVersion === null) setEditBaseVersion(view.version);
  }

  async function saveLimits(overwrite: boolean) {
    setSaveError("");
    const { patch, errors } = buildSessionLimitsPatch(draft, view, idleDirty, lifetimeDirty);
    if (Object.keys(errors).length > 0) {
      setFieldErrors(errors);
      throw new Error(Object.values(errors)[0] ?? "Check the highlighted settings.");
    }
    setFieldErrors({});
    setConflict(null);
    try {
      await saveSettings.mutateAsync({
        patch: { web: patch },
        baseVersion: overwrite ? undefined : (editBaseVersion ?? view.version),
      });
      clearDraft();
      notify("Changes saved");
    } catch (e) {
      const mapped = mapWriteError(e);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      if (mapped.staleSettings) {
        setConflict(mapped.staleSettings);
        return;
      }
      throw new Error(mapped.message, { cause: e });
    }
  }

  const idleInputVal = draft.idle === null ? "" : (draft.idle ?? savedIdleStr);
  const lifetimeInputVal = draft.lifetime === null ? "" : (draft.lifetime ?? savedLifetimeStr);

  const limitFields: LimitFieldSpec[] = [
    {
      key: "idle",
      path: "web.session_idle",
      label: "Idle timeout",
      help: "Sign out after this long without activity. Default: 1h. Range: 5m to 7d (for example 30m, 5m30s, or 1h).",
      baseline: sessionLimitDefaults.idle,
      value: idleInputVal,
      isReset: draft.idle === null,
      isDirty: idleDirty,
      isStored: idleStored,
    },
    {
      key: "lifetime",
      path: "web.session_lifetime",
      label: "Maximum session",
      help: "Require a new sign-in after this long, even during active use. Default: 12h. Range: idle timeout to 30d.",
      baseline: sessionLimitDefaults.lifetime,
      value: lifetimeInputVal,
      isReset: draft.lifetime === null,
      isDirty: lifetimeDirty,
      isStored: lifetimeStored,
    },
  ];

  const handleOverwrite = () => {
    void saveLimits(true).catch((err: unknown) => {
      setSaveError(err instanceof Error ? err.message : String(err));
    });
  };

  return (
    <section>
      <h2>
        <Clock size={16} />
        Session limits
      </h2>
      <p>
        Sign out at the first limit reached. Defaults: {sessionLimitDefaults.idle} idle (5m–7d) and{" "}
        {sessionLimitDefaults.lifetime} maximum (idle–30d). Changes apply immediately to open sessions.
      </p>
      {refreshError != null && (
        <Note
          severity="warning"
          title="Could not refresh settings"
          action={
            <button type="button" className="text-link" onClick={onRetryRefresh}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(refreshError)}</p>
        </Note>
      )}
      <InlineEdit
        dirty={dirty}
        error={saveError}
        cancel={clearDraft}
        saving={saveSettings.isPending || reloading}
        apply={() => saveLimits(false)}
        footerNote={
          conflict && (
            <SettingsConflictBanner
              conflict={conflict}
              saving={saveSettings.isPending}
              reloading={reloading}
              reloadError={reloadError}
              onReload={reloadConflict}
              onOverwrite={handleOverwrite}
            />
          )
        }
      >
        {limitFields.map((spec) => (
          <SessionLimitFieldRow
            key={spec.key}
            spec={spec}
            fieldError={fieldErrors[spec.path]}
            onReset={() => stageDraftChange(spec.key, spec.path, spec.isStored ? null : undefined, Date.now())}
            onChange={(value) => stageDraftChange(spec.key, spec.path, value, Date.now())}
          />
        ))}
        {expiryCheck.warn && (
          <Note severity="warning" title="This session will end immediately">
            <p>
              This browser has been signed in longer than {expiryCheck.label}. Saving will sign you out on the next
              request.
            </p>
          </Note>
        )}
      </InlineEdit>
    </section>
  );
}

function SessionLimitsSection() {
  const settingsQuery = useSettings();
  if (settingsQuery.isPending) {
    return (
      <section data-settings-loading="true">
        <h2>
          <Clock size={16} />
          Session limits
        </h2>
        <Loading layout="fields">Loading settings from Core…</Loading>
      </section>
    );
  }
  if (settingsQuery.isError && !settingsQuery.data) {
    return (
      <section>
        <h2>
          <Clock size={16} />
          Session limits
        </h2>
        <Note severity="critical" title="Could not load settings">
          <p>{errorMessage(settingsQuery.error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={() => void settingsQuery.refetch()}>
              Retry
            </button>
          </div>
        </Note>
      </section>
    );
  }
  return (
    <SessionLimitsEditor
      view={settingsQuery.data}
      refreshError={settingsQuery.isError ? settingsQuery.error : null}
      onRetryRefresh={() => void settingsQuery.refetch()}
    />
  );
}

export const ADMIN_ACCESS_FIELDS = [
  "HTTPS certificate",
  "Core hostnames",
  "Advertised addresses",
  "Encrypted DNS hostname",
] as const;

export const ADMIN_CORE_PORTS = [
  [
    "web",
    "Administration port",
    corePortDefaults.web,
    "The HTTPS port for the console and its API. Changing this requires restarting Core and reconnecting at the new URL.",
  ],
  [
    "downloads",
    "Downloads port",
    corePortDefaults.downloads,
    "Used by list subscriptions, browser downloads and LAN CA certificates. Update existing subscriptions if this changes.",
  ],
  [
    "edge_api",
    "Gateway connection port",
    corePortDefaults.edge_api,
    "The port on Core that Picket edges connect to. Existing gateways must be pointed to the new port after Core restarts.",
  ],
] as const;

export const ADMIN_CORE_BIND_FIELDS = [
  "Administration bind address",
  "Downloads bind address",
  "Plain-HTTP downloads port",
  "Gateway bind address",
] as const;

type CorePortKey = (typeof ADMIN_CORE_PORTS)[number][0];

export const ADMIN_EDGE_DNS_PORTS = [
  [
    "port",
    "Gateway DNS port",
    "Plain DNS. UniFi sends the DNS of every network with a DNS profile to this port, so devices need no change.",
  ],
  [
    "dot_port",
    "Gateway DNS over TLS port",
    "Many devices, Android phones among them, can use DNS over TLS on port 853 only.",
  ],
  [
    "doh_port",
    "Gateway DNS over HTTPS port",
    "For browsers with DNS over HTTPS, and for temporary allows from the browser extension.",
  ],
] as const;

type EdgeDnsPortKey = (typeof ADMIN_EDGE_DNS_PORTS)[number][0];

interface AccessDraft {
  tls?: "managed" | "file" | "off" | null;
  cert?: string;
  key?: string;
  names?: string | null;
  addresses?: string | null;
  dns?: string | null;
}

function isValidDnsName(raw: string): boolean {
  const name = raw.trim().toLowerCase().replace(/\.$/, "");
  return name.length > 0 && name.length <= 253 && name.split(".").every(isDnsLabel);
}

function isUnderZones(name: string, zones: readonly string[]): boolean {
  return zones.some((z) => name === z || name.endsWith(`.${z}`));
}

function parseWebNames(raw: string, zones: readonly string[]): string[] {
  const parts = raw
    .split(/[\s,]+/)
    .map((s) => s.trim().toLowerCase().replace(/\.$/, ""))
    .filter(Boolean);
  const unique: string[] = [];
  for (const name of parts) {
    if (!isValidDnsName(name) || !isUnderZones(name, zones)) {
      throw new Error(`Use hostnames under a permitted LAN CA zone (${zones.join(", ")}).`);
    }
    if (!unique.includes(name)) unique.push(name);
  }
  return unique;
}

function parseEncryptedDnsName(raw: string, zones: readonly string[], webNames: readonly string[]): string {
  const name = raw.trim().toLowerCase().replace(/\.$/, "");
  if (!name) return "";
  if (!isValidDnsName(name) || !isUnderZones(name, zones)) {
    throw new Error(`Use a DNS hostname under a permitted LAN CA zone (${zones.join(", ")}).`);
  }
  const effectiveWeb = webNames.length > 0 ? webNames : [`picket.${zones[0] ?? "home.arpa"}`];
  const collides =
    zones.includes(name) ||
    effectiveWeb.some((w) => w === name || w.slice(w.indexOf(".") + 1) === name);
  if (collides) {
    throw new Error("Choose a separate DNS hostname whose wildcard certificate cannot cover Core.");
  }
  return name;
}

export function normalizeBrowserHost(hostname: string): string {
  return hostname.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
}

export function computeNextConsoleOrigin(
  tls: string,
  names: readonly string[],
  port: number,
  currentLoc: Pick<Location, "protocol" | "hostname" | "port" | "origin">,
): string | null {
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  const scheme = tls === "off" ? "http:" : "https:";
  const host = names[0] || currentLoc.hostname;
  const formattedHost = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const defaultPort = scheme === "https:" ? 443 : 80;
  const suffix = port === defaultPort ? "" : `:${port}`;
  return `${scheme}//${formattedHost}${suffix}`;
}

function RecoveryGuidanceNote({
  title,
  note = "If Core cannot bind or you are locked out after changing listener ports or TLS, stop Core and run this on its host:",
  children,
}: Readonly<{
  title: string;
  note?: string;
  children: ReactNode;
}>) {
  return (
    <Note severity="warning" title={title}>
      {children}
      <p>
        {note} <OfflineCommand command={resetListenersCommand} />. Then start Core again.
      </p>
    </Note>
  );
}

function buildAccessWarnings({
  tlsChanged,
  namesChanged,
  addressesChanged,
  currentHostExcluded,
  immediateHostUrl,
  postRestartUrl,
  dnsTurningOff,
  usingFiles,
}: {
  tlsChanged: boolean;
  namesChanged: boolean;
  addressesChanged: boolean;
  currentHostExcluded: boolean;
  immediateHostUrl: string | null;
  postRestartUrl: string | null;
  dnsTurningOff: boolean;
  usingFiles: boolean;
}): ReactNode {
  if (!tlsChanged && !namesChanged && !addressesChanged && !dnsTurningOff) return null;
  return (
    <>
      {namesChanged && (
        <Note severity={currentHostExcluded ? "critical" : "warning"} title="Hostname changes take effect immediately">
          <p>
            {currentHostExcluded
              ? "The hostname this browser is currently using is not in the new list. Core's Host allowlist updates immediately on save, so this tab will be locked out on the next request."
              : "Core updates its Host allowlist immediately on save without a restart. Verify DNS resolution and certificate coverage before applying."}
          </p>
          {immediateHostUrl && (
            <div className="subscription">
              <small>Immediate replacement console address</small>
              <CopyValue key={immediateHostUrl} label="Copy replacement console URL" value={immediateHostUrl} />
            </div>
          )}
          <p>
            Browser list and LAN CA download URLs using Core's hostname will also change. Note that{" "}
            <code>picket-core reset-listeners</code> also resets <code>web.names</code> and{" "}
            <code>web.addresses</code>. If you are locked out by hostname, first try to connect by IP address.
          </p>
        </Note>
      )}
      {addressesChanged && (
        <Note title="Advertised address changes take effect immediately">
          <p>
            Core updates its Host allowlist and gateway DNS answers immediately on save without restarting. Listener
            binds are configured separately below. If Core refuses the address you use with “unknown Host”, stop Core
            and run{" "}
            <OfflineCommand
              command={(container) => offlineCommand(container, "reset-listeners", " --web-addresses <address>")}
            />
            . It also resets the listeners.
          </p>
        </Note>
      )}
      {tlsChanged && (
        <RecoveryGuidanceNote title="Restart and lockout warning">
          <p>
            Certificate mode and file changes take effect after Core restarts. Verify certificate files exist and are
            readable by the Core service user before restarting.
          </p>
          {postRestartUrl && (
            <div className="subscription">
              <small>Console address after restart</small>
              <CopyValue key={postRestartUrl} label="Copy post-restart console URL" value={postRestartUrl} />
            </div>
          )}
          {usingFiles && <p>Never paste a private key here — enter only the file path on Core.</p>}
        </RecoveryGuidanceNote>
      )}
      {dnsTurningOff && (
        <Note severity="warning" title="Encrypted DNS will turn off">
          <p>Devices using DoH or DoT and temporary access through the browser extension will stop working.</p>
        </Note>
      )}
    </>
  );
}

interface SavedAccessValues {
  tls: string;
  cert: string;
  key: string;
  namesStr: string;
  names: readonly string[];
  addressesStr: string;
  addresses: readonly string[];
  dns: string;
  port: number;
}

interface AccessDirtyFlags {
  tlsDirty: boolean;
  certDirty: boolean;
  keyDirty: boolean;
  namesDirty: boolean;
  addressesDirty: boolean;
  dnsDirty: boolean;
  dirty: boolean;
}

function readSavedAccess(view: SettingsView): SavedAccessValues {
  const web = view.settings.web;
  return {
    tls: web?.tls ?? "managed",
    cert: web?.cert_file ?? "",
    key: web?.key_file ?? "",
    namesStr: (web?.names ?? []).join(", "),
    names: web?.names ?? [],
    addressesStr: (web?.addresses ?? []).join(", "),
    addresses: web?.addresses ?? [],
    dns: view.settings.edge_dns?.name ?? "",
    port: web?.port ?? corePortDefaults.web,
  };
}

function computeAccessDirty(draft: AccessDraft, saved: SavedAccessValues, stored: ReadonlySet<string>): AccessDirtyFlags {
  const currentTls = draft.tls === null ? "managed" : (draft.tls ?? saved.tls);
  const tlsDirty =
    draft.tls === null ? stored.has("web.tls") : draft.tls !== undefined && draft.tls !== saved.tls;
  const certDirty = currentTls === "file" && draft.cert !== undefined && draft.cert !== saved.cert;
  const keyDirty = currentTls === "file" && draft.key !== undefined && draft.key !== saved.key;
  const namesDirty =
    draft.names === null ? stored.has("web.names") : draft.names !== undefined && draft.names !== saved.namesStr;
  const addressesDirty =
    draft.addresses === null
      ? stored.has("web.addresses")
      : draft.addresses !== undefined && draft.addresses !== saved.addressesStr;
  const dnsDirty = draft.dns === null ? stored.has("edge_dns.name") : draft.dns !== undefined && draft.dns !== saved.dns;
  return {
    tlsDirty,
    certDirty,
    keyDirty,
    namesDirty,
    addressesDirty,
    dnsDirty,
    dirty: tlsDirty || certDirty || keyDirty || namesDirty || addressesDirty || dnsDirty,
  };
}

function resolvePreviewWebNames(
  namesDirty: boolean,
  draftNames: AccessDraft["names"],
  currentNamesVal: string,
  savedNames: readonly string[],
): string[] {
  if (!namesDirty) return [...savedNames];
  if (draftNames === null) return [];
  return currentNamesVal
    .split(/[\s,]+/)
    .map((n) => n.trim().toLowerCase().replace(/\.$/, ""))
    .filter(Boolean);
}

function originEffectivePort(openedLoc: Pick<Location, "protocol" | "port">): number {
  if (openedLoc.port) return Number(openedLoc.port);
  return openedLoc.protocol === "http:" ? 80 : 443;
}

function computeAccessHostPreview({
  draft,
  saved,
  currentNamesVal,
  currentTls,
  namesDirty,
  tlsDirty,
  zones,
  openedLoc,
}: {
  draft: AccessDraft;
  saved: SavedAccessValues;
  currentNamesVal: string;
  currentTls: string;
  namesDirty: boolean;
  tlsDirty: boolean;
  zones: readonly string[];
  openedLoc: Pick<Location, "protocol" | "hostname" | "port" | "origin">;
}): { currentHostExcluded: boolean; immediateHostUrl: string | null; postRestartUrl: string | null } {
  if (!namesDirty && !tlsDirty) {
    return { currentHostExcluded: false, immediateHostUrl: null, postRestartUrl: null };
  }
  const parsed = resolvePreviewWebNames(namesDirty, draft.names, currentNamesVal, saved.names);
  const effectiveNextNames = parsed.length > 0 ? parsed : [`picket.${zones[0] ?? "home.arpa"}`];
  const browserHost = normalizeBrowserHost(openedLoc.hostname);
  const currentHostExcluded =
    namesDirty &&
    Boolean(browserHost) &&
    !isIpAddress(browserHost) &&
    browserHost !== "localhost" &&
    !effectiveNextNames.includes(browserHost);
  const runningPort = originEffectivePort(openedLoc);
  const runningTls = openedLoc.protocol === "http:" ? "off" : "managed";
  const immediateCandidate = namesDirty
    ? computeNextConsoleOrigin(runningTls, effectiveNextNames, runningPort, openedLoc)
    : null;
  const postRestartCandidate = tlsDirty
    ? computeNextConsoleOrigin(currentTls, effectiveNextNames, saved.port, openedLoc)
    : null;
  return {
    currentHostExcluded,
    immediateHostUrl: immediateCandidate && immediateCandidate !== openedLoc.origin ? immediateCandidate : null,
    postRestartUrl: postRestartCandidate && postRestartCandidate !== openedLoc.origin ? postRestartCandidate : null,
  };
}

function buildTlsWebPatch(
  webPatch: Record<string, unknown>,
  draftTls: AccessDraft["tls"],
  currentTls: string,
  currentCert: string,
  currentKey: string,
  savedTls: string,
  flags: AccessDirtyFlags,
) {
  if (flags.tlsDirty) webPatch.tls = draftTls === null ? null : currentTls;
  if (currentTls === "file" && (flags.tlsDirty || flags.certDirty || flags.keyDirty)) {
    const certPath = currentCert.trim();
    const keyPath = currentKey.trim();
    if (!certPath.startsWith("/") || !keyPath.startsWith("/") || certPath === keyPath) {
      throw new Error("Enter separate absolute certificate and private key file paths on Core.");
    }
    webPatch.cert_file = certPath;
    webPatch.key_file = keyPath;
  } else if (flags.tlsDirty && savedTls === "file") {
    webPatch.cert_file = null;
    webPatch.key_file = null;
  }
}

function applyWebAddressesPatch(
  draftAddresses: AccessDraft["addresses"],
  currentAddressesVal: string,
  webPatch: Record<string, unknown>,
  fieldErrors: Record<string, string>,
) {
  if (draftAddresses === null) {
    webPatch.addresses = null;
    return;
  }
  const addrRes = parseAndValidateWebAddresses(currentAddressesVal);
  if (!addrRes.ok) fieldErrors["web.addresses"] = addrRes.error;
  else webPatch.addresses = addrRes.addresses;
}

function resolvePatchWebNames(
  namesDirty: boolean,
  draftNames: AccessDraft["names"],
  currentNamesVal: string,
  zones: readonly string[],
  savedNames: readonly string[],
): readonly string[] {
  if (!namesDirty) return savedNames;
  return draftNames === null ? [] : parseWebNames(currentNamesVal, zones);
}

function buildAccessSettingsPatch(
  draft: AccessDraft,
  saved: SavedAccessValues,
  flags: AccessDirtyFlags,
  zones: readonly string[],
  currentNamesVal: string,
  currentAddressesVal: string,
  currentDnsVal: string,
): { patch: Record<string, unknown>; fieldErrors: Record<string, string> } {
  const webPatch: Record<string, unknown> = {};
  const patch: Record<string, unknown> = {};
  const fieldErrors: Record<string, string> = {};
  const currentTls = draft.tls === null ? "managed" : (draft.tls ?? saved.tls);
  const parsedNames = resolvePatchWebNames(flags.namesDirty, draft.names, currentNamesVal, zones, saved.names);

  buildTlsWebPatch(webPatch, draft.tls, currentTls, draft.cert ?? saved.cert, draft.key ?? saved.key, saved.tls, flags);
  if (flags.namesDirty) webPatch.names = draft.names === null ? null : parsedNames;
  if (flags.addressesDirty) applyWebAddressesPatch(draft.addresses, currentAddressesVal, webPatch, fieldErrors);
  if (Object.keys(webPatch).length > 0) patch.web = webPatch;
  if (flags.dnsDirty) {
    patch.edge_dns = {
      name: draft.dns === null ? null : parseEncryptedDnsName(currentDnsVal, zones, parsedNames),
    };
  }
  return { patch, fieldErrors };
}

function AccessRestartBanners({
  immediateHostUrl,
  showImmediateHost,
  webTlsPending,
  reconnectUrl,
}: Readonly<{
  immediateHostUrl: string | null;
  showImmediateHost: boolean;
  webTlsPending: boolean;
  reconnectUrl: string | null;
}>) {
  return (
    <>
      {showImmediateHost && immediateHostUrl && (
        <Note severity="warning" title="Updated console hostname active now">
          <p>
            Core updated its Host allowlist immediately. Open the console at the replacement address below if this tab
            loses access:
          </p>
          <div className="subscription">
            <small>Immediate replacement console address</small>
            <CopyValue key={immediateHostUrl} label="Copy replacement console URL" value={immediateHostUrl} />
          </div>
        </Note>
      )}
      {webTlsPending && (
        <RecoveryGuidanceNote title="Restart Core to apply certificate changes">
          <p>
            Core is still serving its previous TLS configuration until it restarts. After restarting, reconnect using
            the address below.
          </p>
          {reconnectUrl && (
            <div className="subscription">
              <small>Console address after restart</small>
              <CopyValue key={reconnectUrl} label="Copy post-restart console URL" value={reconnectUrl} />
            </div>
          )}
        </RecoveryGuidanceNote>
      )}
    </>
  );
}

function AccessTlsFileFields({
  currentCert,
  currentKey,
  certDirty,
  keyDirty,
  fieldErrors,
  onChangeCert,
  onChangeKey,
}: Readonly<{
  currentCert: string;
  currentKey: string;
  certDirty: boolean;
  keyDirty: boolean;
  fieldErrors: Record<string, string>;
  onChangeCert: (value: string) => void;
  onChangeKey: (value: string) => void;
}>) {
  return (
    <>
      <div className="field">
        <SettingLabel label="Certificate file" help="Absolute path to the PEM certificate chain on Core." />
        <input
          aria-label="Certificate file"
          required
          spellCheck={false}
          placeholder="/etc/picket/cert.pem"
          value={currentCert}
          {...editMark(certDirty)}
          onChange={(e) => onChangeCert(e.target.value)}
        />
        {fieldErrors["web.cert_file"] && (
          <span className="field-error" role="alert">
            {fieldErrors["web.cert_file"]}
          </span>
        )}
      </div>
      <div className="field">
        <SettingLabel
          label="Private key file"
          help="Absolute path on Core. Never paste private key contents here."
        />
        <input
          aria-label="Private key file"
          required
          spellCheck={false}
          placeholder="/etc/picket/key.pem"
          value={currentKey}
          {...editMark(keyDirty)}
          onChange={(e) => onChangeKey(e.target.value)}
        />
        {fieldErrors["web.key_file"] && (
          <span className="field-error" role="alert">
            {fieldErrors["web.key_file"]}
          </span>
        )}
      </div>
    </>
  );
}

function buildAccessRestartChanges(
  flags: AccessDirtyFlags,
  saved: SavedAccessValues,
  currentTls: string,
  currentCert: string,
  currentKey: string,
): RestartSettingChange[] {
  // Core reads the certificate and key files only in file mode, so a side outside it has none,
  // whatever path is stored. Recording both files on every mode change lets a switch back clear them.
  const filePath = (tls: string, path: string) => (tls === "file" ? path.trim() : "");
  const changes: RestartSettingChange[] = [];
  if (flags.tlsDirty) changes.push({ path: "web.tls", before: saved.tls, after: currentTls });
  if (flags.tlsDirty || flags.certDirty) {
    changes.push({
      path: "web.cert_file",
      before: filePath(saved.tls, saved.cert),
      after: filePath(currentTls, currentCert),
    });
  }
  if (flags.tlsDirty || flags.keyDirty) {
    changes.push({
      path: "web.key_file",
      before: filePath(saved.tls, saved.key),
      after: filePath(currentTls, currentKey),
    });
  }
  return changes;
}

function AccessHostAndDnsFields({
  draft,
  stored,
  zones,
  flags,
  currentNamesVal,
  currentAddressesVal,
  currentDnsVal,
  fieldErrors,
  onUpdateDraft,
}: Readonly<{
  draft: AccessDraft;
  stored: ReadonlySet<string>;
  zones: readonly string[];
  flags: AccessDirtyFlags;
  currentNamesVal: string;
  currentAddressesVal: string;
  currentDnsVal: string;
  fieldErrors: Record<string, string>;
  onUpdateDraft: (patch: Partial<AccessDraft>, errorKeys: readonly string[]) => void;
}>) {
  const primaryZone = zones[0] ?? "home.arpa";
  const resetHandler = (key: "names" | "addresses" | "dns", path: string, dirty: boolean) =>
    draft[key] !== null && (stored.has(path) || dirty)
      ? () => onUpdateDraft({ [key]: stored.has(path) ? null : undefined }, [path])
      : undefined;

  return (
    <>
      <div>
        <InheritedField
          inline
          label={ADMIN_ACCESS_FIELDS[1]}
          help="Comma-separated names under a permitted LAN CA zone. The first name is used for the console and gateways."
          baseline={`picket.${primaryZone}`}
          reset={resetHandler("names", "web.names", flags.namesDirty)}
        >
          <input
            aria-label={ADMIN_ACCESS_FIELDS[1]}
            spellCheck={false}
            placeholder={draft.names === null ? "Picket default" : `picket.${primaryZone}`}
            value={currentNamesVal}
            {...editMark(flags.namesDirty)}
            onChange={(e) => onUpdateDraft({ names: e.target.value }, ["web.names"])}
          />
        </InheritedField>
        {fieldErrors["web.names"] && (
          <span className="field-error" role="alert">
            {fieldErrors["web.names"]}
          </span>
        )}
      </div>
      <div>
        <InheritedField
          inline
          label={ADMIN_ACCESS_FIELDS[2]}
          help="Optional comma-separated IPv4 or IPv6 literals for forwarded hosts (e.g. container or WSL host IPs). Core accepts them in Host checks and edges answer Core's names with them; listener binds stay separate below."
          baseline="Core interface addresses"
          reset={resetHandler("addresses", "web.addresses", flags.addressesDirty)}
        >
          <input
            aria-label={ADMIN_ACCESS_FIELDS[2]}
            spellCheck={false}
            placeholder={draft.addresses === null ? "Core interface addresses" : "e.g. 192.0.2.50, fd00::50"}
            value={currentAddressesVal}
            {...editMark(flags.addressesDirty)}
            onChange={(e) => onUpdateDraft({ addresses: e.target.value }, ["web.addresses"])}
          />
        </InheritedField>
        {fieldErrors["web.addresses"] && (
          <span className="field-error" role="alert">
            {fieldErrors["web.addresses"]}
          </span>
        )}
      </div>
      <div>
        <InheritedField
          inline
          label={ADMIN_ACCESS_FIELDS[3]}
          help="All gateways share this name under a permitted LAN CA zone. Leave blank to turn off DoH and DoT."
          baseline={`dns.${primaryZone}`}
          reset={resetHandler("dns", "edge_dns.name", flags.dnsDirty)}
        >
          <input
            aria-label={ADMIN_ACCESS_FIELDS[3]}
            spellCheck={false}
            placeholder={draft.dns === null ? "Picket default" : "Off"}
            value={currentDnsVal}
            {...editMark(flags.dnsDirty)}
            onChange={(e) => onUpdateDraft({ dns: e.target.value }, ["edge_dns.name"])}
          />
        </InheritedField>
        {fieldErrors["edge_dns.name"] && (
          <span className="field-error" role="alert">
            {fieldErrors["edge_dns.name"]}
          </span>
        )}
      </div>
    </>
  );
}

function AccessEditor({ view }: Readonly<{ view: SettingsView }>) {
  const qc = useQueryClient();
  const { identity, notify } = useLiveSession();
  const saveSettings = useSaveSettings();
  const recorded = useRecordedRestartGuidance(identity?.boot_id);
  const {
    draft,
    setDraft,
    editBaseVersion,
    setEditBaseVersion,
    fieldErrors,
    setFieldErrors,
    saveError,
    setSaveError,
    conflict,
    setConflict,
    reloading,
    reloadError,
    reloadConflict,
    clearDraft,
  } = useDraftEditorState<AccessDraft>();
  const [openedLoc] = useState(() => ({
    protocol: window.location.protocol,
    hostname: window.location.hostname,
    port: window.location.port,
    origin: window.location.origin,
  }));

  const stored = new Set(view.stored);
  const saved = readSavedAccess(view);
  const zones = view.lanca.zones.length > 0 ? view.lanca.zones : (view.settings.lanca?.zones ?? ["home.arpa"]);
  const currentTls = draft.tls === null ? "managed" : (draft.tls ?? saved.tls);
  const currentCert = draft.cert ?? saved.cert;
  const currentKey = draft.key ?? saved.key;
  const currentNamesVal = draft.names === null ? "" : (draft.names ?? saved.namesStr);
  const currentAddressesVal = draft.addresses === null ? "" : (draft.addresses ?? saved.addressesStr);
  const currentDnsVal = draft.dns === null ? "" : (draft.dns ?? saved.dns);
  const flags = computeAccessDirty(draft, saved, stored);
  const { tlsDirty, certDirty, keyDirty, namesDirty, addressesDirty, dirty } = flags;

  const savedConsoleUrl = computeNextConsoleOrigin(saved.tls, saved.names, saved.port, openedLoc);
  const pendingRestart = computePendingRestartSummary(
    view,
    identity,
    recorded,
    savedConsoleUrl && savedConsoleUrl !== openedLoc.origin ? savedConsoleUrl : null,
  );

  function updateDraft(patch: Partial<AccessDraft>, errorKeys: readonly string[]) {
    setConflict(null);
    setSaveError("");
    setFieldErrors((prev) => errorKeys.reduce((acc, k) => removeErrorKey(acc, k), prev));
    const nextDraft = { ...draft, ...patch };
    const nextDirty = computeAccessDirty(nextDraft, saved, stored).dirty;
    setDraft(nextDraft);
    if (!nextDirty) setEditBaseVersion(null);
    else if (editBaseVersion === null) setEditBaseVersion(view.version);
  }

  const tlsChanged = tlsDirty || certDirty || keyDirty;
  const dnsTurningOff = Boolean(saved.dns) && draft.dns !== null && currentDnsVal.trim() === "";
  const { currentHostExcluded, immediateHostUrl, postRestartUrl } = computeAccessHostPreview({
    draft,
    saved,
    currentNamesVal,
    currentTls,
    namesDirty,
    tlsDirty,
    zones,
    openedLoc,
  });
  const warnings = buildAccessWarnings({
    tlsChanged,
    namesChanged: namesDirty,
    addressesChanged: addressesDirty,
    currentHostExcluded,
    immediateHostUrl,
    postRestartUrl,
    dnsTurningOff,
    usingFiles: currentTls === "file",
  });

  async function saveAccess(overwrite: boolean) {
    setSaveError("");
    const { patch, fieldErrors: localErrors } = buildAccessSettingsPatch(
      draft,
      saved,
      flags,
      zones,
      currentNamesVal,
      currentAddressesVal,
      currentDnsVal,
    );
    if (Object.keys(localErrors).length > 0) {
      setFieldErrors(localErrors);
      throw new Error(Object.values(localErrors)[0] ?? "Check the highlighted settings.");
    }
    setFieldErrors({});
    setConflict(null);
    try {
      await saveSettings.mutateAsync({
        patch,
        baseVersion: overwrite ? undefined : (editBaseVersion ?? view.version),
      });
      const changes = buildAccessRestartChanges(flags, saved, currentTls, currentCert, currentKey);
      const needsRestart = changes.length > 0;
      recordSavedRestartGuidance(qc, identity?.boot_id, {
        ...(namesDirty ? { immediateHostUrl: immediateHostUrl ?? null } : {}),
        changes,
      });
      clearDraft();
      notify(needsRestart ? "Changes saved · restart Core to apply certificate changes" : "Changes saved");
    } catch (e) {
      const mapped = mapWriteError(e);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      if (mapped.staleSettings) {
        setConflict(mapped.staleSettings);
        return;
      }
      throw new Error(mapped.message, { cause: e });
    }
  }

  const tlsOptions: { value: string; label: string }[] = [
    { value: "managed", label: "Managed by LAN CA" },
    { value: "file", label: "Certificate files on Core" },
    ...(saved.tls === "off" || currentTls === "off" ? [{ value: "off", label: "Off (plain HTTP)" }] : []),
  ];

  const handleOverwrite = () => {
    void saveAccess(true).catch((err: unknown) => {
      setSaveError(err instanceof Error ? err.message : String(err));
    });
  };

  return (
    <section className="access-fields">
      <h2>
        <Server size={16} />
        HTTPS and DNS
      </h2>
      <p>
        Configure Core's HTTPS certificate, console hostnames, advertised IP addresses and shared encrypted DNS
        hostname.
      </p>
      <AccessRestartBanners
        immediateHostUrl={pendingRestart.immediateHostUrl}
        showImmediateHost={!namesDirty}
        webTlsPending={pendingRestart.webTlsPending}
        reconnectUrl={pendingRestart.reconnectUrl}
      />
      <InlineEdit
        dirty={dirty}
        error={saveError}
        cancel={clearDraft}
        saving={saveSettings.isPending || reloading}
        apply={() => saveAccess(false)}
        footerNote={
          conflict && (
            <SettingsConflictBanner
              conflict={conflict}
              saving={saveSettings.isPending}
              reloading={reloading}
              reloadError={reloadError}
              warnings={warnings}
              onReload={reloadConflict}
              onOverwrite={handleOverwrite}
            />
          )
        }
      >
        <div>
          <InheritedField
            inline
            label={ADMIN_ACCESS_FIELDS[0]}
            help="Core uses this certificate for administration, downloads and HTTPS metrics. Certificate changes take effect after restart."
            baseline="Managed by LAN CA"
            reset={
              draft.tls !== null && (stored.has("web.tls") || tlsDirty)
                ? () =>
                    updateDraft({ tls: stored.has("web.tls") ? null : undefined }, [
                      "web.tls",
                      "web.cert_file",
                      "web.key_file",
                    ])
                : undefined
            }
          >
            <Choice
              label={ADMIN_ACCESS_FIELDS[0]}
              value={currentTls}
              edited={tlsDirty}
              options={tlsOptions}
              onChange={(next) => {
                if (next === "managed" || next === "file" || next === "off") {
                  updateDraft({ tls: next }, ["web.tls", "web.cert_file", "web.key_file"]);
                }
              }}
            />
          </InheritedField>
          {fieldErrors["web.tls"] && (
            <span className="field-error" role="alert">
              {fieldErrors["web.tls"]}
            </span>
          )}
        </div>
        {currentTls === "file" && (
          <AccessTlsFileFields
            currentCert={currentCert}
            currentKey={currentKey}
            certDirty={certDirty}
            keyDirty={keyDirty}
            fieldErrors={fieldErrors}
            onChangeCert={(value) => updateDraft({ cert: value }, ["web.cert_file"])}
            onChangeKey={(value) => updateDraft({ key: value }, ["web.key_file"])}
          />
        )}
        <AccessHostAndDnsFields
          draft={draft}
          stored={stored}
          zones={zones}
          flags={flags}
          currentNamesVal={currentNamesVal}
          currentAddressesVal={currentAddressesVal}
          currentDnsVal={currentDnsVal}
          fieldErrors={fieldErrors}
          onUpdateDraft={updateDraft}
        />
        {warnings}
      </InlineEdit>
    </section>
  );
}

interface PortDraft {
  web?: string | null;
  downloads?: string | null;
  downloadsHttp?: string | null;
  edge_api?: string | null;
  webBind?: string | null;
  downloadsBind?: string | null;
  edgeBind?: string | null;
}

type BindDraftKey = "webBind" | "downloadsBind" | "edgeBind";
type SettingsPatch = Record<string, Record<string, number | string | null>>;

const CORE_BIND_SPECS: ReadonlyArray<{
  draftKey: BindDraftKey;
  service: CorePortKey;
  path: string;
  label: string;
  help: string;
}> = [
  {
    draftKey: "webBind",
    service: "web",
    path: "web.bind",
    label: ADMIN_CORE_BIND_FIELDS[0],
    help: "Optional unicast IPv4 or IPv6 address for the administration listener. Leave blank to bind all addresses.",
  },
  {
    draftKey: "downloadsBind",
    service: "downloads",
    path: "downloads.bind",
    label: ADMIN_CORE_BIND_FIELDS[1],
    help: "Optional unicast IPv4 or IPv6 address for the downloads listener. Leave blank to bind all addresses.",
  },
  {
    draftKey: "edgeBind",
    service: "edge_api",
    path: "edge_api.bind",
    label: ADMIN_CORE_BIND_FIELDS[3],
    help: "Optional unicast IPv4 or IPv6 address for the gateway API listener. Leave blank to bind all addresses.",
  },
];

function parseCorePort(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed || !/^\d+$/.test(trimmed)) return null;
  const n = Number(trimmed);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : null;
}

function parseOptionalCorePort(raw: string): { ok: true; value: number | null } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: true, value: null };
  const parsed = parseCorePort(trimmed);
  if (parsed === null) {
    return { ok: false, error: "Plain-HTTP downloads port must be between 1 and 65535, or blank to turn off." };
  }
  return { ok: true, value: parsed };
}

function checkCorePortDuplicates(
  effective: Record<CorePortKey, number | null>,
  httpPortRes: { ok: true; value: number | null } | { ok: false; error: string },
  errors: Record<string, string>,
) {
  const seen = new Map<number, string>();
  for (const [key, label] of ADMIN_CORE_PORTS) {
    const port = effective[key];
    if (port === null) {
      errors[`${key}.port`] = `${label} must be between 1 and 65535.`;
      continue;
    }
    const existingLabel = seen.get(port);
    if (existingLabel) errors[`${key}.port`] = `${label} must differ from ${existingLabel.toLowerCase()}.`;
    else seen.set(port, label);
  }
  if (!httpPortRes.ok) {
    errors["downloads.http_port"] = httpPortRes.error;
  } else if (httpPortRes.value !== null) {
    const existingLabel = seen.get(httpPortRes.value);
    if (existingLabel) {
      errors["downloads.http_port"] = `Plain-HTTP downloads port must differ from ${existingLabel.toLowerCase()}.`;
    }
  }
}

function checkCoreMetricsPortCollisions(
  effective: Record<CorePortKey, number | null>,
  httpPortRes: { ok: true; value: number | null } | { ok: false; error: string },
  settings: SettingsView["settings"],
  errors: Record<string, string>,
) {
  if (!settings.metrics?.enabled || settings.metrics.port == null) return;
  const reserved = settings.metrics.port;
  for (const [key, label] of ADMIN_CORE_PORTS) {
    if (effective[key] === reserved && !errors[`${key}.port`]) {
      errors[`${key}.port`] = `${label} must differ from the metrics port (${reserved}).`;
    }
  }
  if (httpPortRes.ok && httpPortRes.value === reserved && !errors["downloads.http_port"]) {
    errors["downloads.http_port"] = `Plain-HTTP downloads port must differ from the metrics port (${reserved}).`;
  }
}

function validateCorePortsAndBinds(
  effective: Record<CorePortKey, number | null>,
  httpPortRes: { ok: true; value: number | null } | { ok: false; error: string },
  bindValues: Record<BindDraftKey, string>,
  settings: SettingsView["settings"],
): { errors: Record<string, string>; normalizedBinds: Record<BindDraftKey, string | null> } {
  const errors: Record<string, string> = {};
  checkCorePortDuplicates(effective, httpPortRes, errors);
  checkCoreMetricsPortCollisions(effective, httpPortRes, settings, errors);
  const normalizedBinds: Record<BindDraftKey, string | null> = {
    webBind: null,
    downloadsBind: null,
    edgeBind: null,
  };
  for (const spec of CORE_BIND_SPECS) {
    const res = validateBindAddress(bindValues[spec.draftKey]);
    if (!res.ok) errors[spec.path] = res.error;
    else normalizedBinds[spec.draftKey] = res.value;
  }
  return { errors, normalizedBinds };
}

function buildPortWarnings({
  webChanged,
  downloadsChanged,
  downloadsHttpEnabled,
  edgeChanged,
  reconnectUrl,
}: {
  webChanged: boolean;
  downloadsChanged: boolean;
  downloadsHttpEnabled: boolean;
  edgeChanged: boolean;
  reconnectUrl: string | null;
}): ReactNode {
  if (!webChanged && !downloadsChanged && !edgeChanged) return null;
  return (
    <>
      {webChanged && (
        <RecoveryGuidanceNote title="Reconnect after restart">
          <p>
            Administration port and bind changes take effect after Core restarts. Use the new console address below to
            sign in once Core comes back up.
          </p>
          {reconnectUrl && (
            <div className="subscription">
              <CopyValue key={reconnectUrl} label="Copy new console URL" value={reconnectUrl} />
            </div>
          )}
        </RecoveryGuidanceNote>
      )}
      {downloadsChanged && (
        <Note severity="warning" title="Update subscriptions after restart">
          <p>
            Browser lists, Suricata rules files and LAN CA download links use the downloads listeners. Update existing
            subscriptions after Core restarts.
          </p>
          {downloadsHttpEnabled && (
            <p>
              The plain-HTTP downloads port is unencrypted; verify the LAN CA root fingerprint over a trusted channel
              before installing a certificate downloaded over HTTP.
            </p>
          )}
        </Note>
      )}
      {edgeChanged && (
        <Note severity="warning" title="Update gateways after restart">
          <p>
            Existing Picket edges connect to the previous gateway port until reconfigured. Update gateways to use the
            new port when Core restarts. Note that <code>picket-core reset-listeners</code> keeps{" "}
            <code>edge_api.port</code> unchanged (while clearing listener binds) so enrolled gateways are not broken.
          </p>
        </Note>
      )}
    </>
  );
}

function appendCoreBindPatch(
  draft: PortDraft,
  settings: SettingsView["settings"],
  normalizedBinds: Record<BindDraftKey, string | null>,
  isBindDirty: (spec: (typeof CORE_BIND_SPECS)[number]) => boolean,
  patch: SettingsPatch,
  changes: RestartSettingChange[],
) {
  for (const spec of CORE_BIND_SPECS) {
    if (!isBindDirty(spec)) continue;
    const nextBind = draft[spec.draftKey] === null ? null : normalizedBinds[spec.draftKey];
    patch[spec.service] = { ...patch[spec.service], bind: nextBind };
    changes.push({
      path: spec.path,
      before: settings[spec.service]?.bind ?? null,
      after: nextBind,
    });
  }
}

function buildCorePortsPatchAndChanges({
  draft,
  settings,
  effectivePorts,
  httpPortRes,
  normalizedBinds,
  isPortDirty,
  httpPortDirty,
  isBindDirty,
}: {
  draft: PortDraft;
  settings: SettingsView["settings"];
  effectivePorts: Record<CorePortKey, number | null>;
  httpPortRes: { ok: true; value: number | null } | { ok: false; error: string };
  normalizedBinds: Record<BindDraftKey, string | null>;
  isPortDirty: (key: CorePortKey) => boolean;
  httpPortDirty: boolean;
  isBindDirty: (spec: (typeof CORE_BIND_SPECS)[number]) => boolean;
}): {
  patch: SettingsPatch;
  changes: RestartSettingChange[];
  anyPortChanged: boolean;
} {
  const patch: SettingsPatch = {};
  const changes: RestartSettingChange[] = [];
  let anyPortChanged = false;
  for (const [key] of ADMIN_CORE_PORTS) {
    if (!isPortDirty(key)) continue;
    anyPortChanged = true;
    const nextPort = draft[key] === null ? null : effectivePorts[key];
    patch[key] = { ...patch[key], port: nextPort };
    changes.push({
      path: `${key}.port`,
      before: settings[key]?.port ?? corePortDefaults[key],
      after: nextPort ?? corePortDefaults[key],
    });
  }
  if (httpPortDirty && httpPortRes.ok) {
    anyPortChanged = true;
    const nextHttp = draft.downloadsHttp === null ? null : httpPortRes.value;
    patch.downloads = { ...patch.downloads, http_port: nextHttp };
    changes.push({
      path: "downloads.http_port",
      before: settings.downloads?.http_port ?? null,
      after: nextHttp,
    });
  }
  appendCoreBindPatch(draft, settings, normalizedBinds, isBindDirty, patch, changes);
  return { patch, changes, anyPortChanged };
}

function CorePortsRestartBanners({
  pendingRestart,
}: Readonly<{
  pendingRestart: ReturnType<typeof computePendingRestartSummary>;
}>) {
  return (
    <>
      {(pendingRestart.webPortPending || pendingRestart.webBindPending) && (
        <RecoveryGuidanceNote title="Restart Core to apply administration listener changes">
          <p>
            Saved administration listener changes are not active until Core restarts.
            {pendingRestart.reconnectUrl ? " After Core restarts, open the console at this address:" : ""}
          </p>
          {pendingRestart.reconnectUrl && (
            <div className="subscription">
              <small>New console address after restart</small>
              <CopyValue
                key={pendingRestart.reconnectUrl}
                label="Copy new console URL"
                value={pendingRestart.reconnectUrl}
              />
            </div>
          )}
        </RecoveryGuidanceNote>
      )}
      {pendingRestart.downloadsPending && (
        <Note severity="warning" title="Restart Core to apply downloads listener changes">
          <p>
            Saved downloads port or bind changes are not in use yet. Restart Core and then update any list, browser
            extension or LAN CA root download URLs.
          </p>
        </Note>
      )}
      {pendingRestart.edgeApiPending && (
        <Note severity="warning" title="Restart Core to apply gateway listener changes">
          <p>
            Saved gateway port or bind changes are not in use yet. Restart Core and point enrolled gateways to the new
            address. Note that <code>picket-core reset-listeners</code> keeps <code>edge_api.port</code> unchanged.
          </p>
        </Note>
      )}
    </>
  );
}

function CoreServicePortRow({
  serviceKey,
  label,
  basePort,
  help,
  draft,
  stored,
  fieldErrors,
  savedPort,
  savedBind,
  savedHttpPort,
  bindValues,
  httpPortInputVal,
  isPortDirty,
  isBindDirty,
  httpPortDirty,
  onUpdateField,
}: Readonly<{
  serviceKey: CorePortKey;
  label: string;
  basePort: number;
  help: string;
  draft: PortDraft;
  stored: ReadonlySet<string>;
  fieldErrors: Record<string, string>;
  savedPort: string;
  savedBind: string;
  savedHttpPort: string;
  bindValues: Record<BindDraftKey, string>;
  httpPortInputVal: string;
  isPortDirty: boolean;
  isBindDirty: boolean;
  httpPortDirty: boolean;
  onUpdateField: (draftKey: keyof PortDraft, errorPath: string, nextVal: string | null | undefined, savedVal: string) => void;
}>) {
  const path = `${serviceKey}.port`;
  const isReset = draft[serviceKey] === null;
  const isStored = stored.has(path);
  const inputVal = isReset ? "" : (draft[serviceKey] ?? savedPort);
  const canReset = !isReset && (isStored || isPortDirty);
  const bindSpec = CORE_BIND_SPECS.find((b) => b.service === serviceKey);
  const bindStored = bindSpec ? stored.has(bindSpec.path) : false;
  const canResetBind = Boolean(bindSpec && draft[bindSpec.draftKey] !== null && (bindStored || isBindDirty));

  return (
    <Fragment>
      <div>
        <InheritedField
          inline
          label={label}
          help={help}
          baseline={String(basePort)}
          reset={canReset ? () => onUpdateField(serviceKey, path, isStored ? null : undefined, savedPort) : undefined}
        >
          <SettingInput
            aria-label={label}
            type="number"
            required={!isReset}
            min={1}
            max={65535}
            placeholder={isReset ? "Picket default" : undefined}
            value={inputVal}
            {...editMark(isPortDirty)}
            onChange={(e) => onUpdateField(serviceKey, path, e.target.value, savedPort)}
          />
        </InheritedField>
        {fieldErrors[path] && (
          <span className="field-error" role="alert">
            {fieldErrors[path]}
          </span>
        )}
      </div>
      {bindSpec && (
        <div>
          <InheritedField
            inline
            label={bindSpec.label}
            help={bindSpec.help}
            baseline="All addresses"
            reset={
              canResetBind
                ? () =>
                    onUpdateField(bindSpec.draftKey, bindSpec.path, bindStored ? null : undefined, savedBind)
                : undefined
            }
          >
            <SettingInput
              aria-label={bindSpec.label}
              spellCheck={false}
              placeholder="All addresses"
              value={bindValues[bindSpec.draftKey]}
              {...editMark(isBindDirty)}
              onChange={(e) => onUpdateField(bindSpec.draftKey, bindSpec.path, e.target.value, savedBind)}
            />
          </InheritedField>
          {fieldErrors[bindSpec.path] && (
            <span className="field-error" role="alert">
              {fieldErrors[bindSpec.path]}
            </span>
          )}
        </div>
      )}
      {serviceKey === "downloads" && (
        <div>
          <InheritedField
            inline
            label={ADMIN_CORE_BIND_FIELDS[2]}
            help="Optional unencrypted HTTP listener for list subscriptions and LAN CA root bootstrap. Leave blank to keep disabled."
            baseline="Off"
            reset={
              draft.downloadsHttp !== null && (stored.has("downloads.http_port") || httpPortDirty)
                ? () =>
                    onUpdateField(
                      "downloadsHttp",
                      "downloads.http_port",
                      stored.has("downloads.http_port") ? null : undefined,
                      savedHttpPort,
                    )
                : undefined
            }
          >
            <SettingInput
              aria-label={ADMIN_CORE_BIND_FIELDS[2]}
              type="number"
              min={1}
              max={65535}
              placeholder="Off"
              value={httpPortInputVal}
              {...editMark(httpPortDirty)}
              onChange={(e) => onUpdateField("downloadsHttp", "downloads.http_port", e.target.value, savedHttpPort)}
            />
          </InheritedField>
          {fieldErrors["downloads.http_port"] && (
            <span className="field-error" role="alert">
              {fieldErrors["downloads.http_port"]}
            </span>
          )}
        </div>
      )}
    </Fragment>
  );
}

function deriveCorePortsState(draft: PortDraft, view: SettingsView) {
  const stored = new Set(view.stored);
  const s = view.settings;
  const savedPort = (key: CorePortKey) => String(s[key]?.port ?? corePortDefaults[key]);
  const savedHttpPort = s.downloads?.http_port != null ? String(s.downloads.http_port) : "";
  const savedBind = (service: CorePortKey) => s[service]?.bind ?? "";

  const isPortDirty = (key: CorePortKey) => isFieldDirty(draft[key], savedPort(key), stored.has(`${key}.port`));
  const httpPortDirty = isFieldDirty(draft.downloadsHttp, savedHttpPort, stored.has("downloads.http_port"));
  const isBindDirty = (spec: (typeof CORE_BIND_SPECS)[number]) =>
    isFieldDirty(draft[spec.draftKey], savedBind(spec.service), stored.has(spec.path));
  const isServiceBindDirty = (service: CorePortKey) =>
    CORE_BIND_SPECS.some((spec) => spec.service === service && isBindDirty(spec));

  const effectivePorts: Record<CorePortKey, number | null> = {
    web: draft.web === null ? corePortDefaults.web : parseCorePort(draft.web ?? savedPort("web")),
    downloads: draft.downloads === null ? corePortDefaults.downloads : parseCorePort(draft.downloads ?? savedPort("downloads")),
    edge_api: draft.edge_api === null ? corePortDefaults.edge_api : parseCorePort(draft.edge_api ?? savedPort("edge_api")),
  };
  const httpPortInputVal = draft.downloadsHttp === null ? "" : (draft.downloadsHttp ?? savedHttpPort);
  const httpPortRes =
    draft.downloadsHttp === null ? ({ ok: true, value: null } as const) : parseOptionalCorePort(httpPortInputVal);
  const bindValues: Record<BindDraftKey, string> = {
    webBind: draft.webBind === null ? "" : (draft.webBind ?? savedBind("web")),
    downloadsBind: draft.downloadsBind === null ? "" : (draft.downloadsBind ?? savedBind("downloads")),
    edgeBind: draft.edgeBind === null ? "" : (draft.edgeBind ?? savedBind("edge_api")),
  };
  const dirty =
    ADMIN_CORE_PORTS.some(([key]) => isPortDirty(key)) ||
    httpPortDirty ||
    CORE_BIND_SPECS.some((spec) => isBindDirty(spec));

  return {
    stored,
    savedPort,
    savedHttpPort,
    savedBind,
    isPortDirty,
    httpPortDirty,
    isBindDirty,
    isServiceBindDirty,
    effectivePorts,
    httpPortInputVal,
    httpPortRes,
    bindValues,
    dirty,
    webChanged: isPortDirty("web") || isServiceBindDirty("web"),
    downloadsChanged: isPortDirty("downloads") || httpPortDirty || isServiceBindDirty("downloads"),
    edgeChanged: isPortDirty("edge_api") || isServiceBindDirty("edge_api"),
  };
}

function CorePortsEditor({ view }: Readonly<{ view: SettingsView }>) {
  const qc = useQueryClient();
  const { identity, notify } = useLiveSession();
  const saveSettings = useSaveSettings();
  const recorded = useRecordedRestartGuidance(identity?.boot_id);
  const {
    draft,
    setDraft,
    editBaseVersion,
    setEditBaseVersion,
    fieldErrors,
    setFieldErrors,
    saveError,
    setSaveError,
    conflict,
    setConflict,
    reloading,
    reloadError,
    reloadConflict,
    clearDraft,
  } = useDraftEditorState<PortDraft>();
  const [openedLoc] = useState(() => ({
    protocol: window.location.protocol,
    hostname: window.location.hostname,
    port: window.location.port,
    origin: window.location.origin,
  }));

  const s = view.settings;
  const state = deriveCorePortsState(draft, view);
  const {
    stored,
    savedPort,
    savedHttpPort,
    savedBind,
    isPortDirty,
    httpPortDirty,
    isBindDirty,
    isServiceBindDirty,
    effectivePorts,
    httpPortInputVal,
    httpPortRes,
    bindValues,
    dirty,
    webChanged,
    downloadsChanged,
    edgeChanged,
  } = state;

  const nextConsoleUrl =
    effectivePorts.web != null
      ? computeNextConsoleOrigin(s.web?.tls ?? "managed", s.web?.names ?? [], effectivePorts.web, openedLoc)
      : null;
  const savedConsoleUrl = computeNextConsoleOrigin(
    s.web?.tls ?? "managed",
    s.web?.names ?? [],
    s.web?.port ?? corePortDefaults.web,
    openedLoc,
  );
  const pendingRestart = computePendingRestartSummary(
    view,
    identity,
    recorded,
    savedConsoleUrl && savedConsoleUrl !== openedLoc.origin ? savedConsoleUrl : null,
  );
  const warnings = buildPortWarnings({
    webChanged,
    downloadsChanged,
    downloadsHttpEnabled: httpPortRes.ok && httpPortRes.value !== null,
    edgeChanged,
    reconnectUrl: nextConsoleUrl && nextConsoleUrl !== openedLoc.origin ? nextConsoleUrl : null,
  });

  function updateField(draftKey: keyof PortDraft, errorPath: string, nextVal: string | null | undefined, savedVal: string) {
    setConflict(null);
    setSaveError("");
    setFieldErrors((prev) => removeErrorKey(prev, errorPath));
    const next: PortDraft = { ...draft };
    if (nextVal === undefined || nextVal === savedVal) Reflect.deleteProperty(next, draftKey);
    else next[draftKey] = nextVal;
    setDraft(next);
    if (Object.keys(next).length === 0) setEditBaseVersion(null);
    else if (editBaseVersion === null) setEditBaseVersion(view.version);
  }

  async function savePorts(overwrite: boolean) {
    setSaveError("");
    const { errors, normalizedBinds } = validateCorePortsAndBinds(effectivePorts, httpPortRes, bindValues, s);
    if (Object.keys(errors).length > 0) {
      setFieldErrors(errors);
      throw new Error(Object.values(errors)[0] ?? "Check the highlighted ports and bind addresses.");
    }
    const { patch, changes, anyPortChanged } = buildCorePortsPatchAndChanges({
      draft,
      settings: s,
      effectivePorts,
      httpPortRes,
      normalizedBinds,
      isPortDirty,
      httpPortDirty,
      isBindDirty,
    });
    setFieldErrors({});
    setConflict(null);
    try {
      await saveSettings.mutateAsync({
        patch,
        baseVersion: overwrite ? undefined : (editBaseVersion ?? view.version),
      });
      recordSavedRestartGuidance(qc, identity?.boot_id, { changes });
      clearDraft();
      notify(
        anyPortChanged
          ? "Changes saved · restart Core to apply port changes"
          : "Changes saved · restart Core to apply bind address changes",
      );
    } catch (e) {
      const mapped = mapWriteError(e);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      if (mapped.staleSettings) {
        setConflict(mapped.staleSettings);
        return;
      }
      throw new Error(mapped.message, { cause: e });
    }
  }

  const handleOverwrite = () => {
    void savePorts(true).catch((err: unknown) => {
      setSaveError(err instanceof Error ? err.message : String(err));
    });
  };

  return (
    <section>
      <h2>
        <Server size={16} />
        Core ports and binds
      </h2>
      <p>
        Each active Core service needs its own port. Listener port and bind changes are saved now and take effect after
        Core restarts (advertised addresses above are separate).
      </p>
      <CorePortsRestartBanners pendingRestart={pendingRestart} />
      <InlineEdit
        dirty={dirty}
        error={saveError}
        cancel={clearDraft}
        saving={saveSettings.isPending || reloading}
        apply={() => savePorts(false)}
        footerNote={
          conflict && (
            <SettingsConflictBanner
              conflict={conflict}
              saving={saveSettings.isPending}
              reloading={reloading}
              reloadError={reloadError}
              warnings={warnings}
              onReload={reloadConflict}
              onOverwrite={handleOverwrite}
            />
          )
        }
      >
        {ADMIN_CORE_PORTS.map(([key, label, base, help]) => (
          <CoreServicePortRow
            key={key}
            serviceKey={key}
            label={label}
            basePort={base}
            help={help}
            draft={draft}
            stored={stored}
            fieldErrors={fieldErrors}
            savedPort={savedPort(key)}
            savedBind={savedBind(key)}
            savedHttpPort={savedHttpPort}
            bindValues={bindValues}
            httpPortInputVal={httpPortInputVal}
            isPortDirty={isPortDirty(key)}
            isBindDirty={isServiceBindDirty(key)}
            httpPortDirty={httpPortDirty}
            onUpdateField={updateField}
          />
        ))}
        {warnings}
      </InlineEdit>
    </section>
  );
}

/** The ports every gateway answers DNS on. Unlike Core's own, they change without a restart. */
function EdgeDnsPortsEditor({ view }: Readonly<{ view: SettingsView }>) {
  const { notify } = useLiveSession();
  const saveSettings = useSaveSettings();
  const editor = useDraftEditorState<Partial<Record<EdgeDnsPortKey, string | null>>>();
  const { draft, conflict, fieldErrors } = editor;
  const stored = new Set(view.stored);
  const dns = view.settings.edge_dns;
  const fields = ADMIN_EDGE_DNS_PORTS.map(([key, label, help]) => {
    const path = `edge_dns.${key}`;
    const saved = String(dns?.[key] ?? edgeDnsPortDefaults[key]);
    const next = draft[key] === null ? edgeDnsPortDefaults[key] : Number(draft[key] ?? saved);
    return { key, label, help, path, saved, next, dirty: isFieldDirty(draft[key], saved, stored.has(path)) };
  });
  const changed = fields.filter((f) => f.dirty);
  // A gateway can't keep the old port open for plain DNS when encrypted DNS takes it.
  const [plain, ...encrypted] = fields;
  const encryptedOn = Boolean(dns?.name?.trim());
  const taker = encryptedOn ? encrypted.find((f) => plain?.dirty && f.next === Number(plain.saved)) : undefined;

  function updateField(key: EdgeDnsPortKey, value: string | null | undefined, saved: string) {
    editor.setConflict(null);
    editor.setSaveError("");
    // A port can clash with another field's: Core's answer about either is out of date now.
    editor.setFieldErrors({});
    const next = { ...draft };
    if (value === undefined || value === saved) Reflect.deleteProperty(next, key);
    else next[key] = value;
    editor.setDraft(next);
    if (Object.keys(next).length === 0) editor.setEditBaseVersion(null);
    else if (editor.editBaseVersion === null) editor.setEditBaseVersion(view.version);
  }

  async function savePorts(overwrite: boolean) {
    editor.setSaveError("");
    const patch: Partial<Record<EdgeDnsPortKey, number | null>> = {};
    const errors: Record<string, string> = {};
    for (const { key, label, path } of changed) {
      const value = draft[key];
      const port = value == null ? null : parseCorePort(value);
      if (value != null && port === null) errors[path] = `${label} must be between 1 and 65535.`;
      patch[key] = port;
    }
    editor.setFieldErrors(errors);
    const [firstError] = Object.values(errors);
    if (firstError) throw new Error(firstError);
    editor.setConflict(null);
    try {
      await saveSettings.mutateAsync({
        patch: { edge_dns: patch },
        baseVersion: overwrite ? undefined : (editor.editBaseVersion ?? view.version),
      });
      editor.clearDraft();
      notify("Changes saved · gateways move to the new ports by themselves");
    } catch (e) {
      const mapped = mapWriteError(e);
      if (Object.keys(mapped.fields).length > 0) editor.setFieldErrors(mapped.fields);
      if (mapped.staleSettings) {
        editor.setConflict(mapped.staleSettings);
        return;
      }
      throw new Error(mapped.message, { cause: e });
    }
  }

  const warnings = (
    <>
      {taker && (
        <Note severity="critical" title="DNS stops during this change">
          <p>
            {taker.label} takes the port that plain DNS uses now, so the gateways can't keep it open for DNS. DNS stops
            until UniFi's redirect rules name the new port, and on a gateway that can't open the new port it stays off.
            To avoid this, first change only the Gateway DNS port, to a port that is free, and wait until the redirect
            rules in UniFi name it.
          </p>
        </Note>
      )}
      {plain?.dirty && !taker && (
        <Note title="DNS goes on during the change">
          <p>
            Each gateway answers on the old port too, until its redirect rules in UniFi name the new one. If a gateway
            can't open the new port, DNS goes on at the old one, and an alert names the gateway and the reason. If you
            made firewall or redirect (NAT) rules of your own for the old port, change them too.
          </p>
        </Note>
      )}
      {encryptedOn && changed.some((f) => f.key !== "port") && (
        <Note severity="warning" title="Update devices that use encrypted DNS">
          <p>
            Devices and browsers set up for it keep asking at the old port, which no longer answers, until you change it
            there. If a gateway can't open the new port, encrypted DNS stops on that gateway until it can, and an alert
            says so. If you made firewall rules of your own for the old port, change them too. Don't choose a port that
            plain DNS used until now before every gateway has moved off it.
          </p>
        </Note>
      )}
    </>
  );

  return (
    <section>
      <h2>
        <Server size={16} />
        Gateway DNS ports
      </h2>
      <p>
        Every gateway answers DNS on these ports. A change needs no restart. Choose ports that nothing else on the
        gateway uses: UniFi itself holds 53 and 443. The ports for DNS over TLS and HTTPS are open only while an encrypted
        DNS hostname is set.
      </p>
      <InlineEdit
        noValidate
        dirty={changed.length > 0}
        error={editor.saveError}
        cancel={editor.clearDraft}
        saving={saveSettings.isPending || editor.reloading}
        apply={() => savePorts(false)}
        footerNote={
          conflict && (
            <SettingsConflictBanner
              conflict={conflict}
              saving={saveSettings.isPending}
              reloading={editor.reloading}
              reloadError={editor.reloadError}
              warnings={warnings}
              onReload={editor.reloadConflict}
              onOverwrite={() => {
                void savePorts(true).catch((err: unknown) => {
                  editor.setSaveError(err instanceof Error ? err.message : String(err));
                });
              }}
            />
          )
        }
      >
        {fields.map(({ key, label, help, path, saved, dirty }) => (
          <div key={key}>
            <InheritedField
              inline
              label={label}
              help={help}
              description={`Default: ${edgeDnsPortDefaults[key]}`}
              baseline={String(edgeDnsPortDefaults[key])}
              reset={
                draft[key] !== null && (stored.has(path) || dirty)
                  ? () => updateField(key, stored.has(path) ? null : undefined, saved)
                  : undefined
              }
            >
              <SettingInput
                aria-label={label}
                type="number"
                required={draft[key] !== null}
                min={1}
                max={65535}
                placeholder={draft[key] === null ? "Picket default" : undefined}
                value={draft[key] === null ? "" : (draft[key] ?? saved)}
                {...editMark(dirty)}
                onChange={(e) => updateField(key, e.target.value, saved)}
              />
            </InheritedField>
            {fieldErrors[path] && (
              <span className="field-error" role="alert">
                {fieldErrors[path]}
              </span>
            )}
          </div>
        ))}
        {warnings}
      </InlineEdit>
    </section>
  );
}

function CoreAccessAndPortsSection() {
  const settingsQuery = useSettings();
  if (settingsQuery.isPending) {
    return (
      <section data-settings-loading="true">
        <h2>
          <Server size={16} />
          HTTPS, DNS and Core ports
        </h2>
        <Loading layout="fields">Loading Core settings…</Loading>
      </section>
    );
  }
  if (settingsQuery.isError && !settingsQuery.data) {
    return (
      <section>
        <h2>
          <Server size={16} />
          HTTPS, DNS and Core ports
        </h2>
        <Note severity="critical" title="Could not load Core access settings">
          <p>{errorMessage(settingsQuery.error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={() => void settingsQuery.refetch()}>
              Retry
            </button>
          </div>
        </Note>
      </section>
    );
  }
  const view = settingsQuery.data;
  return (
    <>
      <AccessEditor view={view} />
      <CorePortsEditor view={view} />
      <EdgeDnsPortsEditor view={view} />
    </>
  );
}

function IdentitySection({ go }: Readonly<{ go?: Go }>) {
  const { identity, identityQuery } = useLiveSession();
  const settingsQuery = useSettings();

  if (identityQuery.isPending && !identity) {
    return (
      <section data-settings-loading="true">
        <h2>
          <FingerprintPattern size={16} />
          Instance identity
        </h2>
        <Loading>Loading instance identity…</Loading>
      </section>
    );
  }
  if (!identity) {
    return (
      <section>
        <h2>
          <FingerprintPattern size={16} />
          Instance identity
        </h2>
        <Note severity="critical" title="Could not load instance identity">
          <p>{errorMessage(identityQuery.error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={() => void identityQuery.refetch()}>
              Retry
            </button>
          </div>
        </Note>
      </section>
    );
  }

  const releaseKeys = settingsQuery.data?.release_keys ?? [];

  return (
    <section data-settings-loading={settingsQuery.isPending ? "true" : undefined}>
      <h2>
        <FingerprintPattern size={16} />
        Instance identity
      </h2>
      {identityQuery.error && (
        <Note
          severity="warning"
          title="Could not refresh instance identity"
          action={
            <button type="button" className="text-link" onClick={() => void identityQuery.refetch()}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(identityQuery.error)}</p>
        </Note>
      )}
      {(
        [
          ["Core version", identity.version],
          ["Instance ID", identity.instance_id],
          ["Core fingerprint", identity.fingerprint],
          ...(identity.services.edge_api
            ? ([["Running gateway enrolment address", identity.services.edge_api]] as const)
            : []),
          ...(identity.services.downloads
            ? ([["Running downloads address", identity.services.downloads]] as const)
            : []),
          ...(identity.services.downloads_http
            ? ([["Running plain-HTTP downloads", identity.services.downloads_http]] as const)
            : []),
        ] as const
      ).map(([name, value]) => (
        <div key={name} className="subscription">
          <small>{name}</small>
          <CopyValue label={"Copy " + name} value={value} />
        </div>
      ))}
      {!identity.services.edge_api && (
        <Note title="Gateway enrolment address">
          <p>
            Edges require Core's literal IP address on port{" "}
            <code>{settingsQuery.data?.settings.edge_api?.port ?? corePortDefaults.edge_api}</code> (for example{" "}
            <code>
              https://&lt;core-ip&gt;:{settingsQuery.data?.settings.edge_api?.port ?? corePortDefaults.edge_api}
            </code>
            ). Configure{" "}
            {go ? (
              <a className="text-link" {...go.link("admin", undefined, undefined, undefined, "Advertised addresses")}>
                Advertised addresses
              </a>
            ) : (
              <strong>Advertised addresses</strong>
            )}{" "}
            (<code>web.addresses</code>) above or open the console by IP address to show a copyable enrolment URL.
          </p>
        </Note>
      )}
      {releaseKeys.length > 0 && (
        <details className="settings-group" aria-label="Release verification keys">
          <summary>Release verification keys</summary>
          {releaseKeys.map((key) => (
            <div className="subscription" key={key}>
              <CopyValue label="Copy public key" value={key} />
            </div>
          ))}
        </details>
      )}
    </section>
  );
}

export function LiveAdministration({ go }: Readonly<{ go?: Go }>) {
  return (
    <div className="live-scroll admin-scroll">
      <div className="browser-integration admin-page administration">
        <PasswordSection />
        <SessionSection />
        <SessionLimitsSection />
        <CoreAccessAndPortsSection />
        <IdentitySection go={go} />
      </div>
    </div>
  );
}
