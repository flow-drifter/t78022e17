import { Fragment, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Clock, FingerprintPattern, KeyRound, Server, ShieldCheck } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { StaleSettings, useSaveSettings, useSettings } from "@/api/queries/core";
import type { SettingsView } from "@/api/types";
import { formatSeconds, parseDuration } from "@/lib/format";
import { isDnsLabel } from "@/lib/ids";
import { isIpAddress } from "@/lib/ip";
import { PASSWORD_CONTROL_HINT, hasControlCharacter, validateNewPassword } from "@/lib/password";
import { escapeControl } from "@/lib/text";
import { CopyValue } from "../../console/copy";
import { corePortDefaults } from "./defaults";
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
import { timestamp } from "../../console/time";
import { useLiveSession } from "./provider";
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

function durationMinutesString(value: string | null | undefined): string {
  const secs = parseDuration(value);
  if (secs == null || secs <= 0) return "";
  return String(Math.max(1, Math.round(secs / 60)));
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
    body = <p>Refreshing session details…</p>;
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

function parseLimitDraftField(
  value: string | null | undefined,
  isDirty: boolean,
): { skip: true } | { skip: false; patch: string | null } | { skip: false; error: string } {
  if (!isDirty) return { skip: true };
  if (value === null) return { skip: false, patch: null };
  const trimmed = (value ?? "").trim();
  const parsed = Number(trimmed);
  if (!trimmed || !Number.isInteger(parsed) || parsed <= 0) {
    return { skip: false, error: "Enter a whole number of minutes." };
  }
  return { skip: false, patch: `${parsed}m` };
}

function buildSessionLimitsPatch(
  draft: LimitDraft,
  idleDirty: boolean,
  lifetimeDirty: boolean,
): { patch: Record<string, string | null>; errors: Record<string, string> } {
  const patch: Record<string, string | null> = {};
  const errors: Record<string, string> = {};
  const specs = [
    { key: "idle" as const, field: "session_idle", path: "web.session_idle", dirty: idleDirty },
    { key: "lifetime" as const, field: "session_lifetime", path: "web.session_lifetime", dirty: lifetimeDirty },
  ];
  for (const spec of specs) {
    const res = parseLimitDraftField(draft[spec.key], spec.dirty);
    if (res.skip) continue;
    if ("error" in res) errors[spec.path] = res.error;
    else patch[spec.field] = res.patch;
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

export function SettingsConflictBanner({
  conflict,
  saving,
  warnings,
  onReload,
  onOverwrite,
  onRetryRefresh,
  retrying = false,
  refreshError,
}: Readonly<{
  conflict: StaleSettings;
  saving: boolean;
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
        {!missingCurrent && warnings}
        <div className="live-conflict-actions">
          {missingCurrent ? (
            <button type="button" className="action secondary" disabled={retrying} onClick={onRetryRefresh}>
              {retrying ? "Retrying…" : "Retry refresh"}
            </button>
          ) : (
            <button type="button" className="action secondary" onClick={onReload}>
              Reload settings
            </button>
          )}
          <button
            type="button"
            className="action primary"
            disabled={saving || missingCurrent}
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
      <InheritedField inline label={spec.label} help={spec.help} reset={canReset ? onReset : undefined}>
        <SettingInput
          aria-label={spec.label}
          required={!spec.isReset}
          type="number"
          step={1}
          placeholder={spec.isReset ? "Picket default" : undefined}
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
  draftLifetime: string | null | undefined,
  lifetimeInputVal: string,
): { warn: boolean; minutes: number } {
  if (!createdAt || draftLifetime === null) return { warn: false, minutes: Number.NaN };
  const createdMs = Date.parse(createdAt);
  const proposed = Number(lifetimeInputVal);
  if (!Number.isFinite(createdMs) || !Number.isFinite(proposed) || proposed <= 0) {
    return { warn: false, minutes: Number.NaN };
  }
  const elapsedMin = Math.max(0, (checkedAt - createdMs) / 60_000);
  return { warn: elapsedMin > proposed, minutes: proposed };
}

function useDraftEditorState<T extends object>() {
  const [draft, setDraft] = useState<T>({} as T);
  const [editBaseVersion, setEditBaseVersion] = useState<string | null>(null);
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
    setConflict,
    clearDraft,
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
  // `null` stages a reset to Core's default; a string stages a minute override.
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
    clearDraft,
  } = useDraftEditorState<LimitDraft>();
  const [checkedAt, setCheckedAt] = useState(() => Date.now());

  const stored = new Set(view.stored);
  const savedIdleStr = durationMinutesString(view.settings.web?.session_idle);
  const savedLifetimeStr = durationMinutesString(view.settings.web?.session_lifetime);
  const idleStored = stored.has("web.session_idle");
  const lifetimeStored = stored.has("web.session_lifetime");
  const idleDirty = isFieldDirty(draft.idle, savedIdleStr, idleStored);
  const lifetimeDirty = isFieldDirty(draft.lifetime, savedLifetimeStr, lifetimeStored);
  const dirty = idleDirty || lifetimeDirty;

  function stageDraftChange(key: "idle" | "lifetime", path: string, nextValue: string | null | undefined) {
    setConflict(null);
    setSaveError("");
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
    const { patch, errors } = buildSessionLimitsPatch(draft, idleDirty, lifetimeDirty);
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
  const expiryCheck = sessionWouldExpireNow(sessionView?.created_at, checkedAt, draft.lifetime, lifetimeInputVal);

  const limitFields: LimitFieldSpec[] = [
    {
      key: "idle",
      path: "web.session_idle",
      label: "Idle timeout (minutes)",
      help: "Sign out after this many minutes without activity.",
      value: idleInputVal,
      isReset: draft.idle === null,
      isDirty: idleDirty,
      isStored: idleStored,
    },
    {
      key: "lifetime",
      path: "web.session_lifetime",
      label: "Maximum session (minutes)",
      help: "Require a new sign-in after this many minutes, even during active use.",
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
      <p>Sign out at the first limit reached. Changes apply immediately to open sessions.</p>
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
        apply={() => saveLimits(false)}
        footerNote={
          conflict && (
            <SettingsConflictBanner
              conflict={conflict}
              saving={saveSettings.isPending}
              onReload={clearDraft}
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
            onReset={() => stageDraftChange(spec.key, spec.path, spec.isStored ? null : undefined)}
            onChange={(value) => {
              setCheckedAt(Date.now());
              stageDraftChange(spec.key, spec.path, value);
            }}
          />
        ))}
        {expiryCheck.warn && (
          <Note severity="warning" title="This session will end immediately">
            <p>
              This browser has been signed in longer than {expiryCheck.minutes} minutes. Saving will sign you out on
              the next request.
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
        <p>Loading settings from Core…</p>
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

export const ADMIN_ACCESS_FIELDS = ["HTTPS certificate", "Core hostnames", "Encrypted DNS hostname"] as const;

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

type CorePortKey = (typeof ADMIN_CORE_PORTS)[number][0];

interface AccessDraft {
  tls?: "managed" | "file" | "off";
  cert?: string;
  key?: string;
  names?: string | null;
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
  note = "If Core cannot bind or you are locked out after changing listener ports or TLS, recover offline on the host with",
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
        {note} <code>picket-core reset-listeners --data-dir &lt;data-dir&gt;</code>.
      </p>
    </Note>
  );
}

function buildAccessWarnings({
  tlsChanged,
  namesChanged,
  currentHostExcluded,
  nextHostUrl,
  dnsTurningOff,
  usingFiles,
}: {
  tlsChanged: boolean;
  namesChanged: boolean;
  currentHostExcluded: boolean;
  nextHostUrl: string | null;
  dnsTurningOff: boolean;
  usingFiles: boolean;
}): ReactNode {
  if (!tlsChanged && !namesChanged && !dnsTurningOff) return null;
  return (
    <>
      {namesChanged && (
        <Note severity={currentHostExcluded ? "critical" : "warning"} title="Hostname changes take effect immediately">
          <p>
            {currentHostExcluded
              ? "The hostname this browser is currently using is not in the new list. Core's Host allowlist updates immediately on save, so this tab will be locked out on the next request."
              : "Core updates its Host allowlist immediately on save without a restart. Verify DNS resolution and certificate coverage before applying."}
          </p>
          {nextHostUrl && (
            <div className="subscription">
              <small>Replacement console address</small>
              <CopyValue key={nextHostUrl} label="Copy replacement console URL" value={nextHostUrl} />
            </div>
          )}
          <p>
            Browser list and LAN CA download URLs using Core's hostname will also change. Note that{" "}
            <code>picket-core reset-listeners</code> resets listener ports and TLS only; it does not reset{" "}
            <code>web.names</code> (reconnect by IP address or edit settings offline if locked out by hostname).
          </p>
        </Note>
      )}
      {tlsChanged && (
        <RecoveryGuidanceNote title="Restart and lockout warning">
          <p>
            Certificate mode and file changes take effect after Core restarts. Verify certificate files exist and are
            readable by the Core service user before restarting.
          </p>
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
  dns: string;
  port: number;
}

interface AccessDirtyFlags {
  tlsDirty: boolean;
  certDirty: boolean;
  keyDirty: boolean;
  namesDirty: boolean;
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
    dns: view.settings.edge_dns?.name ?? "",
    port: web?.port ?? corePortDefaults.web,
  };
}

function computeAccessDirty(draft: AccessDraft, saved: SavedAccessValues, stored: ReadonlySet<string>): AccessDirtyFlags {
  const currentTls = draft.tls ?? saved.tls;
  const tlsDirty = draft.tls !== undefined && draft.tls !== saved.tls;
  const certDirty = currentTls === "file" && draft.cert !== undefined && draft.cert !== saved.cert;
  const keyDirty = currentTls === "file" && draft.key !== undefined && draft.key !== saved.key;
  const namesDirty = draft.names === null ? stored.has("web.names") : draft.names !== undefined && draft.names !== saved.namesStr;
  const dnsDirty = draft.dns === null ? stored.has("edge_dns.name") : draft.dns !== undefined && draft.dns !== saved.dns;
  return { tlsDirty, certDirty, keyDirty, namesDirty, dnsDirty, dirty: tlsDirty || certDirty || keyDirty || namesDirty || dnsDirty };
}

function computeAccessHostPreview(
  draft: AccessDraft,
  currentNamesVal: string,
  currentTls: string,
  namesDirty: boolean,
  zones: readonly string[],
  port: number,
  openedLoc: Pick<Location, "protocol" | "hostname" | "port" | "origin">,
): { currentHostExcluded: boolean; nextHostUrl: string | null } {
  if (!namesDirty) return { currentHostExcluded: false, nextHostUrl: null };
  const parsed =
    draft.names === null
      ? []
      : currentNamesVal
          .split(/[\s,]+/)
          .map((n) => n.trim().toLowerCase().replace(/\.$/, ""))
          .filter(Boolean);
  const effectiveNextNames = parsed.length > 0 ? parsed : [`picket.${zones[0] ?? "home.arpa"}`];
  const browserHost = normalizeBrowserHost(openedLoc.hostname);
  const currentHostExcluded =
    Boolean(browserHost) &&
    !isIpAddress(browserHost) &&
    browserHost !== "localhost" &&
    !effectiveNextNames.includes(browserHost);
  const candidate = computeNextConsoleOrigin(currentTls, effectiveNextNames, port, openedLoc);
  return {
    currentHostExcluded,
    nextHostUrl: candidate && candidate !== openedLoc.origin ? candidate : null,
  };
}

function buildTlsWebPatch(
  webPatch: Record<string, unknown>,
  currentTls: string,
  currentCert: string,
  currentKey: string,
  savedTls: string,
  flags: AccessDirtyFlags,
) {
  if (flags.tlsDirty) webPatch.tls = currentTls;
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

function buildAccessSettingsPatch(
  draft: AccessDraft,
  saved: SavedAccessValues,
  flags: AccessDirtyFlags,
  zones: readonly string[],
  currentNamesVal: string,
  currentDnsVal: string,
): Record<string, unknown> {
  const webPatch: Record<string, unknown> = {};
  const patch: Record<string, unknown> = {};
  const currentTls = draft.tls ?? saved.tls;
  const currentCert = draft.cert ?? saved.cert;
  const currentKey = draft.key ?? saved.key;
  let parsedNames: readonly string[] = saved.names;
  if (draft.names === null) parsedNames = [];
  else if (flags.namesDirty) parsedNames = parseWebNames(currentNamesVal, zones);

  buildTlsWebPatch(webPatch, currentTls, currentCert, currentKey, saved.tls, flags);
  if (flags.namesDirty) webPatch.names = draft.names === null ? null : parsedNames;
  if (Object.keys(webPatch).length > 0) patch.web = webPatch;
  if (flags.dnsDirty) {
    patch.edge_dns = {
      name: draft.dns === null ? null : parseEncryptedDnsName(currentDnsVal, zones, parsedNames),
    };
  }
  return patch;
}

function AccessEditor({ view }: Readonly<{ view: SettingsView }>) {
  const { notify } = useLiveSession();
  const saveSettings = useSaveSettings();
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
    clearDraft,
  } = useDraftEditorState<AccessDraft>();
  const [savedRestartNotice, setSavedRestartNotice] = useState(false);
  const [openedLoc] = useState(() => ({
    protocol: window.location.protocol,
    hostname: window.location.hostname,
    port: window.location.port,
    origin: window.location.origin,
  }));

  const stored = new Set(view.stored);
  const saved = readSavedAccess(view);
  const zones = view.lanca.zones.length > 0 ? view.lanca.zones : (view.settings.lanca?.zones ?? ["home.arpa"]);
  const currentTls = draft.tls ?? saved.tls;
  const currentCert = draft.cert ?? saved.cert;
  const currentKey = draft.key ?? saved.key;
  const currentNamesVal = draft.names === null ? "" : (draft.names ?? saved.namesStr);
  const currentDnsVal = draft.dns === null ? "" : (draft.dns ?? saved.dns);
  const flags = computeAccessDirty(draft, saved, stored);
  const { tlsDirty, certDirty, keyDirty, namesDirty, dnsDirty, dirty } = flags;

  function updateDraft(patch: Partial<AccessDraft>, errorKeys: readonly string[]) {
    setConflict(null);
    setSaveError("");
    setSavedRestartNotice(false);
    setFieldErrors((prev) => errorKeys.reduce((acc, k) => removeErrorKey(acc, k), prev));
    const nextDraft = { ...draft, ...patch };
    const nextDirty = computeAccessDirty(nextDraft, saved, stored).dirty;
    setDraft(nextDraft);
    if (!nextDirty) setEditBaseVersion(null);
    else if (editBaseVersion === null) setEditBaseVersion(view.version);
  }

  const tlsChanged = tlsDirty || certDirty || keyDirty;
  const dnsTurningOff = Boolean(saved.dns) && draft.dns !== null && currentDnsVal.trim() === "";
  const { currentHostExcluded, nextHostUrl } = computeAccessHostPreview(
    draft,
    currentNamesVal,
    currentTls,
    namesDirty,
    zones,
    saved.port,
    openedLoc,
  );
  const warnings = buildAccessWarnings({
    tlsChanged,
    namesChanged: namesDirty,
    currentHostExcluded,
    nextHostUrl,
    dnsTurningOff,
    usingFiles: currentTls === "file",
  });

  async function saveAccess(overwrite: boolean) {
    setSaveError("");
    const patch = buildAccessSettingsPatch(draft, saved, flags, zones, currentNamesVal, currentDnsVal);
    setFieldErrors({});
    setConflict(null);
    try {
      await saveSettings.mutateAsync({
        patch,
        baseVersion: overwrite ? undefined : (editBaseVersion ?? view.version),
      });
      const needsRestart = tlsChanged;
      clearDraft();
      setSavedRestartNotice(needsRestart);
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
        Configure Core's HTTPS certificate, console hostnames and shared encrypted DNS hostname. Edge listener ports
        remain at their defaults.
      </p>
      {savedRestartNotice && (
        <RecoveryGuidanceNote title="Restart Core to apply certificate changes">
          <p>Core will serve the updated TLS certificate configuration after restarting.</p>
        </RecoveryGuidanceNote>
      )}
      <InlineEdit
        dirty={dirty}
        error={saveError}
        cancel={clearDraft}
        apply={() => saveAccess(false)}
        footerNote={
          conflict && (
            <SettingsConflictBanner
              conflict={conflict}
              saving={saveSettings.isPending}
              warnings={warnings}
              onReload={clearDraft}
              onOverwrite={handleOverwrite}
            />
          )
        }
      >
        <div className="field">
          <SettingLabel
            label={ADMIN_ACCESS_FIELDS[0]}
            help="Core uses this certificate for administration, downloads and HTTPS metrics. Certificate changes take effect after restart."
          />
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
          {fieldErrors["web.tls"] && (
            <span className="field-error" role="alert">
              {fieldErrors["web.tls"]}
            </span>
          )}
        </div>
        {currentTls === "file" && (
          <>
            <div className="field">
              <SettingLabel
                label="Certificate file"
                help="Absolute path to the PEM certificate chain on Core."
              />
              <input
                aria-label="Certificate file"
                required
                spellCheck={false}
                placeholder="/etc/picket/cert.pem"
                value={currentCert}
                {...editMark(certDirty)}
                onChange={(e) => updateDraft({ cert: e.target.value }, ["web.cert_file"])}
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
                onChange={(e) => updateDraft({ key: e.target.value }, ["web.key_file"])}
              />
              {fieldErrors["web.key_file"] && (
                <span className="field-error" role="alert">
                  {fieldErrors["web.key_file"]}
                </span>
              )}
            </div>
          </>
        )}
        <div>
          <InheritedField
            inline
            label={ADMIN_ACCESS_FIELDS[1]}
            help="Comma-separated names under a permitted LAN CA zone. The first name is used for the console and gateways."
            baseline={`picket.${zones[0] ?? "home.arpa"}`}
            reset={
              draft.names !== null && (stored.has("web.names") || namesDirty)
                ? () => updateDraft({ names: stored.has("web.names") ? null : undefined }, ["web.names"])
                : undefined
            }
          >
            <input
              aria-label={ADMIN_ACCESS_FIELDS[1]}
              spellCheck={false}
              placeholder={draft.names === null ? "Picket default" : `picket.${zones[0] ?? "home.arpa"}`}
              value={currentNamesVal}
              {...editMark(namesDirty)}
              onChange={(e) => updateDraft({ names: e.target.value }, ["web.names"])}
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
            help="All gateways share this name under a permitted LAN CA zone. Leave blank to turn off DoH and DoT."
            baseline={`dns.${zones[0] ?? "home.arpa"}`}
            reset={
              draft.dns !== null && (stored.has("edge_dns.name") || dnsDirty)
                ? () => updateDraft({ dns: stored.has("edge_dns.name") ? null : undefined }, ["edge_dns.name"])
                : undefined
            }
          >
            <input
              aria-label={ADMIN_ACCESS_FIELDS[2]}
              spellCheck={false}
              placeholder={draft.dns === null ? "Picket default" : "Off"}
              value={currentDnsVal}
              {...editMark(dnsDirty)}
              onChange={(e) => updateDraft({ dns: e.target.value }, ["edge_dns.name"])}
            />
          </InheritedField>
          {fieldErrors["edge_dns.name"] && (
            <span className="field-error" role="alert">
              {fieldErrors["edge_dns.name"]}
            </span>
          )}
        </div>
        {warnings}
      </InlineEdit>
    </section>
  );
}

type PortDraft = Partial<Record<CorePortKey, string | null>>;

function parseCorePort(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const n = Number(trimmed);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : null;
}

function markReservedPortCollisions(
  errors: Record<string, string>,
  effective: Record<CorePortKey, number | null>,
  reserved: number | null | undefined,
  description: string,
) {
  if (reserved == null) return;
  for (const [key, label] of ADMIN_CORE_PORTS) {
    if (effective[key] === reserved && !errors[`${key}.port`]) {
      errors[`${key}.port`] = `${label} must differ from the ${description} (${reserved}).`;
    }
  }
}

function validateCorePorts(
  effective: Record<CorePortKey, number | null>,
  settings: SettingsView["settings"],
): Record<string, string> {
  const errors: Record<string, string> = {};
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
  markReservedPortCollisions(errors, effective, settings.downloads?.http_port, "plain-HTTP downloads port");
  if (settings.metrics?.enabled) {
    markReservedPortCollisions(errors, effective, settings.metrics.port, "metrics port");
  }
  return errors;
}

function buildPortWarnings({
  webChanged,
  downloadsChanged,
  edgeChanged,
  reconnectUrl,
}: {
  webChanged: boolean;
  downloadsChanged: boolean;
  edgeChanged: boolean;
  reconnectUrl: string | null;
}): ReactNode {
  if (!webChanged && !downloadsChanged && !edgeChanged) return null;
  return (
    <>
      {webChanged && (
        <RecoveryGuidanceNote title="Reconnect after restart">
          <p>
            Port changes take effect after Core restarts. Use the new console address below to sign in once Core
            comes back up.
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
            Browser lists, Suricata archives and LAN CA download links use the downloads port. Update existing
            subscriptions after Core restarts.
          </p>
        </Note>
      )}
      {edgeChanged && (
        <Note severity="warning" title="Update gateways after restart">
          <p>
            Existing Picket edges connect to the previous gateway port until reconfigured. Update gateways to use the
            new port when Core restarts. Note that <code>picket-core reset-listeners</code> keeps{" "}
            <code>edge_api.port</code> unchanged so enrolled gateways are not broken.
          </p>
        </Note>
      )}
    </>
  );
}

function CorePortsEditor({ view }: Readonly<{ view: SettingsView }>) {
  const { notify } = useLiveSession();
  const saveSettings = useSaveSettings();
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
    clearDraft,
  } = useDraftEditorState<PortDraft>();
  const [savedReconnect, setSavedReconnect] = useState<string | null>(null);
  const [openedLoc] = useState(() => ({
    protocol: window.location.protocol,
    hostname: window.location.hostname,
    port: window.location.port,
    origin: window.location.origin,
  }));

  const stored = new Set(view.stored);
  const s = view.settings;
  const savedPort = (key: CorePortKey) => String(s[key]?.port ?? ADMIN_CORE_PORTS.find(([k]) => k === key)?.[2] ?? "");
  const isPortDirty = (key: CorePortKey) => {
    const val = draft[key];
    if (val === null) return stored.has(`${key}.port`);
    return val !== undefined && val !== savedPort(key);
  };
  const dirty = ADMIN_CORE_PORTS.some(([key]) => isPortDirty(key));

  const effectivePorts: Record<CorePortKey, number | null> = {
    web: draft.web === null ? corePortDefaults.web : parseCorePort(draft.web ?? savedPort("web")),
    downloads: draft.downloads === null ? corePortDefaults.downloads : parseCorePort(draft.downloads ?? savedPort("downloads")),
    edge_api: draft.edge_api === null ? corePortDefaults.edge_api : parseCorePort(draft.edge_api ?? savedPort("edge_api")),
  };

  const nextConsoleUrl =
    effectivePorts.web != null
      ? computeNextConsoleOrigin(s.web?.tls ?? "managed", s.web?.names ?? [], effectivePorts.web, openedLoc)
      : null;
  const webChanged = isPortDirty("web");
  const downloadsChanged = isPortDirty("downloads");
  const edgeChanged = isPortDirty("edge_api");
  const warnings = buildPortWarnings({
    webChanged,
    downloadsChanged,
    edgeChanged,
    reconnectUrl: nextConsoleUrl && nextConsoleUrl !== openedLoc.origin ? nextConsoleUrl : null,
  });

  function updatePort(key: CorePortKey, nextVal: string | null | undefined) {
    setConflict(null);
    setSaveError("");
    setFieldErrors((prev) => removeErrorKey(prev, `${key}.port`));
    const next: PortDraft = { ...draft };
    if (nextVal === undefined || nextVal === savedPort(key)) Reflect.deleteProperty(next, key);
    else next[key] = nextVal;
    setDraft(next);
    if (Object.keys(next).length === 0) setEditBaseVersion(null);
    else if (editBaseVersion === null) setEditBaseVersion(view.version);
  }

  async function savePorts(overwrite: boolean) {
    setSaveError("");
    const errors = validateCorePorts(effectivePorts, s);
    if (Object.keys(errors).length > 0) {
      setFieldErrors(errors);
      throw new Error(Object.values(errors)[0] ?? "Check the highlighted ports.");
    }
    const patch: Record<string, { port: number | null }> = {};
    for (const [key] of ADMIN_CORE_PORTS) {
      if (!isPortDirty(key)) continue;
      patch[key] = { port: draft[key] === null ? null : effectivePorts[key] };
    }
    setFieldErrors({});
    setConflict(null);
    try {
      await saveSettings.mutateAsync({
        patch,
        baseVersion: overwrite ? undefined : (editBaseVersion ?? view.version),
      });
      const reconnect = webChanged && nextConsoleUrl && nextConsoleUrl !== openedLoc.origin ? nextConsoleUrl : null;
      clearDraft();
      setSavedReconnect(reconnect);
      notify("Changes saved · restart Core to apply port changes");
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
        Core ports
      </h2>
      <p>Each Core service needs its own port. Port changes take effect after Core restarts.</p>
      {savedReconnect && (
        <RecoveryGuidanceNote title="New console address after restart">
          <p>After Core restarts, open the console at this address:</p>
          <div className="subscription">
            <CopyValue key={savedReconnect} label="Copy new console URL" value={savedReconnect} />
          </div>
        </RecoveryGuidanceNote>
      )}
      <InlineEdit
        dirty={dirty}
        error={saveError}
        cancel={clearDraft}
        apply={() => savePorts(false)}
        footerNote={
          conflict && (
            <SettingsConflictBanner
              conflict={conflict}
              saving={saveSettings.isPending}
              warnings={warnings}
              onReload={clearDraft}
              onOverwrite={handleOverwrite}
            />
          )
        }
      >
        {ADMIN_CORE_PORTS.map(([key, label, base, help]) => {
          const path = `${key}.port`;
          const isReset = draft[key] === null;
          const isDirty = isPortDirty(key);
          const isStored = stored.has(path);
          const inputVal = isReset ? "" : (draft[key] ?? savedPort(key));
          const canReset = !isReset && (isStored || isDirty);
          return (
            <Fragment key={key}>
              <div>
                <InheritedField
                  inline
                  label={label}
                  help={help}
                  baseline={String(base)}
                  reset={canReset ? () => updatePort(key, isStored ? null : undefined) : undefined}
                >
                  <SettingInput
                    aria-label={label}
                    type="number"
                    required={!isReset}
                    min={1}
                    max={65535}
                    placeholder={isReset ? "Picket default" : undefined}
                    value={inputVal}
                    {...editMark(isDirty)}
                    onChange={(e) => updatePort(key, e.target.value)}
                  />
                </InheritedField>
                {fieldErrors[path] && (
                  <span className="field-error" role="alert">
                    {fieldErrors[path]}
                  </span>
                )}
              </div>
            </Fragment>
          );
        })}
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
        <p>Loading Core settings…</p>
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
    </>
  );
}

function IdentitySection() {
  const { identity, identityQuery } = useLiveSession();
  const settingsQuery = useSettings();

  if (identityQuery.isPending && !identity) {
    return (
      <section data-settings-loading="true">
        <h2>
          <FingerprintPattern size={16} />
          Instance identity
        </h2>
        <p>Loading instance identity…</p>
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
            ? ([["Gateway enrolment address", identity.services.edge_api]] as const)
            : []),
          ...(identity.services.downloads
            ? ([["Downloads address", identity.services.downloads]] as const)
            : []),
          ...(identity.services.downloads_http
            ? ([["Plain-HTTP downloads", identity.services.downloads_http]] as const)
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
            </code>). Configure <code>web.addresses</code> or open the console by IP address to show a copyable enrolment URL.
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

export function LiveAdministration() {
  return (
    <div className="live-scroll admin-scroll">
      <div className="browser-integration admin-page administration">
        <PasswordSection />
        <SessionSection />
        <SessionLimitsSection />
        <CoreAccessAndPortsSection />
        <IdentitySection />
      </div>
    </div>
  );
}
