import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Clock, FingerprintPattern, KeyRound, Server, ShieldCheck } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { StaleSettings, useSaveSettings, useSettings } from "@/api/queries/core";
import { qk } from "@/api/queries/keys";
import type { SettingsView } from "@/api/types";
import { formatSeconds, parseDuration } from "@/lib/format";
import { PASSWORD_CONTROL_HINT, hasControlCharacter, validateNewPassword } from "@/lib/password";
import { escapeControl } from "@/lib/text";
import { CopyValue } from "../../console/copy";
import {
  FactList,
  InheritedField,
  InlineEdit,
  Note,
  SettingInput,
  editMark,
  type FactRow,
} from "../../console/primitives";
import { timestamp } from "../../console/time";
import { useLiveSession } from "./provider";
import { submitPasswordChange } from "./sign-in";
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
}: {
  fieldKey: PasswordFieldKey;
  label: string;
  autoComplete: string;
  value: string;
  onPasteRejected: () => void;
  onChange: (value: string) => void;
}) {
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

  async function applyPasswordChange() {
    if (!fields.current) throw new Error("Enter the current password.");
    const problem = validateNewPassword(fields.password);
    if (problem) throw new Error(problem);
    if (fields.password !== fields.repeat) throw new Error("The new passwords don't match.");
    try {
      const ran = await submitPasswordChange(fields.current, fields.password);
      if (!ran) return;
      setFields(BLANK_PASSWORD);
      setPasteError("");
      await Promise.all([
        qc.refetchQueries({ queryKey: qk.session, exact: true }),
        qc.refetchQueries({ queryKey: qk.account, exact: true }),
      ]);
      notify("Password changed");
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <section>
      <h2>
        <KeyRound size={16} />
        Admin password
      </h2>
      <p>Changing the administrator password ends every other active session and renews this browser's session.</p>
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
        }}
        submitDisabled={Boolean(pasteError)}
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
  const { sessionView } = useLiveSession();
  return (
    <section>
      <h2>
        <ShieldCheck size={16} />
        Current session
      </h2>
      {sessionView ? (
        <FactList
          rows={[
            { label: "Account", value: escapeControl(sessionView.user) },
            { label: "Provider", value: escapeControl(sessionView.provider) },
            { label: "Signed in", value: timestamp(sessionView.created_at) },
            { label: "Maximum end", value: timestamp(sessionView.expires_at) },
            { label: "Idle timeout", value: formatSeconds(sessionView.idle_timeout_s) },
          ]}
        />
      ) : (
        <p>Refreshing session details…</p>
      )}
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

function SettingsConflictBanner({
  conflict,
  saving,
  onReload,
  onOverwrite,
}: {
  conflict: StaleSettings;
  saving: boolean;
  onReload: () => void;
  onOverwrite: () => void;
}) {
  return (
    <div role="alert">
      <Note severity="warning" title="Settings changed elsewhere">
        <p>{conflict.message}</p>
        <div className="live-conflict-actions">
          <button type="button" className="action secondary" onClick={onReload}>
            Reload settings
          </button>
          <button type="button" className="action primary" disabled={saving} onClick={onOverwrite}>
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
}: {
  spec: LimitFieldSpec;
  fieldError: string | undefined;
  onReset: () => void;
  onChange: (value: string) => void;
}) {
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
  if (!createdAt || draftLifetime === null) return { warn: false, minutes: NaN };
  const createdMs = Date.parse(createdAt);
  const proposed = Number(lifetimeInputVal);
  if (!Number.isFinite(createdMs) || !Number.isFinite(proposed) || proposed <= 0) {
    return { warn: false, minutes: NaN };
  }
  const elapsedMin = Math.max(0, (checkedAt - createdMs) / 60_000);
  return { warn: elapsedMin > proposed, minutes: proposed };
}

function SessionLimitsEditor({
  view,
  refreshError,
  onRetryRefresh,
}: {
  view: SettingsView;
  refreshError: unknown;
  onRetryRefresh: () => void;
}) {
  const { notify, sessionView } = useLiveSession();
  const saveSettings = useSaveSettings();
  // `null` stages a reset to Core's default; a string stages a minute override.
  const [draft, setDraft] = useState<LimitDraft>({});
  const [editBaseVersion, setEditBaseVersion] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const [conflict, setConflict] = useState<StaleSettings | null>(null);
  const [checkedAt, setCheckedAt] = useState(() => Date.now());

  const stored = new Set(view.stored);
  const savedIdleStr = durationMinutesString(view.settings.web?.session_idle);
  const savedLifetimeStr = durationMinutesString(view.settings.web?.session_lifetime);
  const idleStored = stored.has("web.session_idle");
  const lifetimeStored = stored.has("web.session_lifetime");
  const idleDirty = isFieldDirty(draft.idle, savedIdleStr, idleStored);
  const lifetimeDirty = isFieldDirty(draft.lifetime, savedLifetimeStr, lifetimeStored);
  const dirty = idleDirty || lifetimeDirty;

  function clearDraft() {
    setDraft({});
    setEditBaseVersion(null);
    setFieldErrors({});
    setSaveError("");
    setConflict(null);
  }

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
      <section>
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

function coreAccessRows(s: SettingsView["settings"]): FactRow[] {
  const names = s.web?.names?.length ? s.web.names.map(escapeControl).join(", ") : "—";
  const dnsHost = s.edge_dns?.name ? escapeControl(s.edge_dns.name) : "Off";
  const portText = (port: number | null | undefined) => (port != null ? String(port) : "—");
  return [
    { label: "Core hostnames", value: names },
    { label: "Encrypted DNS hostname", value: dnsHost },
    { label: "Administration port", value: portText(s.web?.port) },
    { label: "Downloads port", value: portText(s.downloads?.port) },
    { label: "Gateway connection port", value: portText(s.edge_api?.port) },
  ];
}

function CoreAccessSummary() {
  const settingsQuery = useSettings();
  const s = settingsQuery.data?.settings;
  const fallbackText = settingsQuery.isPending ? "Loading Core settings…" : "Core settings unavailable.";
  return (
    <section>
      <h2>
        <Server size={16} />
        Core access and ports
      </h2>
      {s ? <FactList rows={coreAccessRows(s)} /> : <p>{fallbackText}</p>}
      <p>Editing HTTPS certificates, hostnames and Core ports is not connected yet.</p>
    </section>
  );
}

function IdentitySection() {
  const { identity, identityQuery } = useLiveSession();
  const settingsQuery = useSettings();

  if (identityQuery.isPending && !identity) {
    return (
      <section>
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
    <section>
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
        ] as const
      ).map(([name, value]) => (
        <div key={name} className="subscription">
          <small>{name}</small>
          <CopyValue label={"Copy " + name} value={value} />
        </div>
      ))}
      {releaseKeys.length > 0 && (
        <details className="settings-group">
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
        <CoreAccessSummary />
        <IdentitySection />
      </div>
    </div>
  );
}
