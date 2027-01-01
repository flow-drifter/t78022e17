import { RelatedList } from "./table";
import { EdgePerformance } from "./performance";
import { CopyValue } from "./copy";
import { NEW_GATEWAY_NOTE, NO_CONTROLLER_NOTE } from "../src/lib/terms";
import { escapeControl } from "../src/lib/text";
import { derFingerprint, pemProblem, rootCertificate } from "../src/lib/pem";
import { relativeTime, timestamp } from "./time";
import { KEY_RE } from "../src/features/edges/facts";
import { protocolName } from "./catalog";
import { icons } from "./icons";
import { useState, type ReactNode } from "react";
import {
  ArrowUpRight,
  Eraser,
  ServerCog,
  ChevronDown,
  Gauge,
  Database,
  BrickWallShield,
  ScrollText,
  MemoryStick,
  KeyRound,
} from "lucide-react";
import { at } from "../src/test/layers";
import { type GuardReport, type Data } from "./model";
import { diagEdgeRouteId } from "./routes";
import { DeviceArt } from "./art";
import { Action, QuickActions, NameField, InlineEdit, showRefused } from "./actions";
import {
  AlertLink,
  Choice,
  OfflineNotice,
  editMark,
  Identity,
  FactList,
  Section,
  LinkRow,
  State,
  Panels,
  Toggle,
  Note,
  OverrideFilter,
  InheritedField,
  SettingInput,
  withUniqueKeys,
} from "./shared";
import type { DetailProps } from "./inventory";
import { FieldError } from "./setting-focus";

type Edge = Data["edges"][number];
type Props = { edge: Edge; ctx: DetailProps };
type Setting = [key: string, label: string, help: string, min?: number, max?: number];
// Same numeric ranges as the edge settings form. Each row edits one leaf
// of the stored draft so the remaining settings continue to inherit.
const sections: Record<string, { icon: typeof ServerCog; description: string; settings: Setting[] }> = {
  General: {
    icon: ServerCog,
    description: "Only Picket releases offered by Core are eligible for automatic installation.",
    settings: [["auto_update", "Install Picket edge updates automatically", "The gateway installs eligible Picket releases from Core. This setting does not update UniFi firmware."]],
  },
  "Limits per device": {
    icon: Gauge,
    description: "Limit the traffic a single device can send to this edge.",
    settings: [
      ["limits.client_qps", "Queries per second", "The sustained request rate for one device. Short bursts, such as opening a web page, can exceed it.", 1, 100000],
      ["limits.client_inflight", "Simultaneous queries", "How many queries from one device can be waiting for an answer at once.", 1, 4096],
      ["limits.max_rrset_records", "Records per answer set", "Limits records with the same name and type in one upstream answer. The gateway rejects larger sets. Use 0 to disable this limit.", 0, 1024],
    ],
  },
  "Answer cache": {
    icon: Database,
    description: "Control how long saved answers stay available and when to refresh them.",
    settings: [
      ["cache.size_mib", "Cache size (MiB)", "Memory reserved for DNS answers. A larger cache can reduce requests to upstream servers.", 1, 1024],
      ["cache.stale_max_s", "Keep expired answers (seconds)", "How long an expired answer remains available if upstreams fail or optimistic caching is on.", 0, 604800],
      ["cache.stale_ttl_s", "Expired answer TTL (seconds)", "How long the client may cache an already expired answer before asking again.", 1, 3600],
      ["cache.prefetch_min_hits", "Uses before prefetch", "When an answer gets this many requests near expiry, the gateway refreshes it in the background.", 1, 1000000],
    ],
  },
  "Destination firewall": {
    icon: BrickWallShield,
    description: "Set how long DNS waits for the firewall before returning an answer.",
    settings: [["firewall.ack_wait_ms", "Wait for acknowledgement (ms)", "How long the gateway waits for the firewall to confirm access when a network requires confirmation before answering.", 0, 2000]],
  },
  "Query log delivery": {
    icon: ScrollText,
    description: "Choose how this edge batches records and buffers them when Core is unavailable.",
    settings: [
      ["logging.batch_max", "Records per batch", "The most query records the gateway sends to Core in one request.", 1, 1000],
      ["logging.spool_after_s", "Write to disk after (seconds)", "If Core stops accepting records for this long, the gateway writes pending records to disk.", 1, 3600],
      ["logging.spool_max_mib", "Spool limit (MiB)", "Disk space for undelivered records. When it fills, the oldest records are dropped, leaving a gap in the query log.", 1, 1048576],
      ["logging.ssd_spool_max_mib", "SSD limit (MiB)", "Limits pending records on gateways with an SSD. Leave blank to use the available space without a separate cap.", 1, 1048576],
      ["logging.query_waterfall", "Keep query timing details", "Save the time spent on each step of a logged query for its Timeline. This increases log size."],
    ],
  },
  Memory: {
    icon: MemoryStick,
    description: "Set the memory budget for filtering data on this edge.",
    settings: [
      ["bundle_budget_mib", "Bundles (MiB)", "Total memory available for bundles on this gateway. If a new build would exceed it, the gateway keeps its previous version.", 16, 65536],
      ["overlay_budget_mib", "Changes since build (MiB)", "Memory for changes to bundles and lookup verdicts since their last full build.", 1, 4096],
      ["verdict_budget_mib", "Lookup verdicts (MiB)", "Memory budget for cached verdicts from providers that check names before the gateway answers.", 1, 4096],
    ],
  },
  "Replace the key": {
    icon: KeyRound,
    description: "Replace the gateway’s registered key fingerprint after a reinstall.",
    settings: [],
  },
};
const fields = Object.values(sections).flatMap((s) => s.settings);

export const edgeLabels = fields.map(([, label]) => label);

function fieldText(value: unknown, fallback = "") {
  return typeof value === "string" || typeof value === "number" || typeof value === "boolean" ? String(value) : fallback;
}

function formatEdgeBaseline(baseline: unknown) {
  if (typeof baseline === "boolean") return baseline ? "On" : "Off";
  return fieldText(baseline, "No cap");
}

function applyNumericEdgeSetting(
  root: Record<string, unknown>,
  draft: unknown,
  item: (typeof sections)[keyof typeof sections]["settings"][number],
) {
  const [key, label, , min, max] = item;
  const raw = at(draft, key);
  if (raw === undefined || min === undefined || max === undefined) return;
  const n = Number(raw);
  const unlimited = key === "logging.ssd_spool_max_mib" && (raw === "" || raw === null);
  if (!unlimited && (raw === "" || !Number.isInteger(n) || n < min || n > max)) {
    throw new FieldError(label, `${label} must be a whole number from ${min} to ${max}.`);
  }
  const [parent, leaf] = key.split(".") as [string, string?];
  const group = leaf ? (root[parent] as Record<string, unknown>) : root;
  group[leaf ?? parent] = unlimited ? null : n;
}

function applyNumericEdgeSettings(draft: unknown, next: unknown) {
  const root = next as Record<string, unknown>;
  for (const { settings: items } of Object.values(sections)) {
    for (const item of items) applyNumericEdgeSetting(root, draft, item);
  }
}

function guardTone(status: GuardReport["status"]) {
  if (status === "Enforcing" || status === "Repaired") return "green";
  if (status === "Not installed" || status === "Failed") return "amber";
  return "gray";
}

interface ControllerDraft {
  url: string;
  secret: string;
  trustMode: "pin" | "store";
  trustStore: string;
  pinSha256: string;
  refreshS: string;
  maxAgeS: string;
}

type ExistingController = NonNullable<Edge["connection"]>["controller"];
type ControllerPayload = NonNullable<Parameters<DetailProps["demo"]["connect"]>[1]>;

function initialControllerDraft(existing?: ExistingController | ControllerPayload): ControllerDraft {
  return {
    url: existing?.url ?? "",
    secret: existing?.api_key_secret ?? "",
    trustMode: existing?.trust_store ? "store" : "pin",
    trustStore: existing?.trust_store ?? "",
    pinSha256: existing?.pin_sha256 ?? "",
    refreshS: String(existing?.refresh_s ?? 300),
    maxAgeS: String(existing?.max_age_s ?? 86400),
  };
}

function controllerTrustChanged(draft: ControllerDraft, existing: ExistingController) {
  const nextStore = draft.trustMode === "store" ? draft.trustStore || null : null;
  const nextPin = draft.trustMode === "pin" ? draft.pinSha256.trim().toLowerCase() || null : null;
  return (
    draft.url.trim() !== existing.url ||
    draft.secret !== existing.api_key_secret ||
    nextStore !== (existing.trust_store ?? null) ||
    nextPin !== (existing.pin_sha256 ?? null)
  );
}

function controllerDraftChanged(draft: ControllerDraft, existing?: ExistingController) {
  if (!existing) return Boolean(draft.url.trim() || draft.secret);
  if (controllerTrustChanged(draft, existing)) return true;
  return (
    draft.refreshS.trim() !== String(existing.refresh_s) ||
    draft.maxAgeS.trim() !== String(existing.max_age_s)
  );
}

function parseControllerPin(raw: string): string {
  if (raw.includes("-----BEGIN")) {
    const problem = pemProblem(raw, false);
    if (problem) throw new Error(problem);
  }
  const hexPin = raw
    .replace(/^sha-?256[:=]\s*/i, "")
    .replaceAll(":", "")
    .toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(hexPin)) {
    throw new Error("Console certificate fingerprint must be 64 hexadecimal digits (or paste one PEM certificate).");
  }
  return hexPin;
}

function parseControllerPayload(draft: ControllerDraft, hasExisting: boolean): ControllerPayload | undefined {
  if (!hasExisting && !draft.secret && !draft.url.trim()) return undefined;
  const parsedUrl = URL.parse(draft.url.trim());
  if (parsedUrl?.protocol !== "https:" || parsedUrl.href !== parsedUrl.origin + "/") {
    throw new FieldError("Console URL", "Console URL must be https://host[:port] with no path, query, or credentials.");
  }
  if (!draft.secret) throw new FieldError("API key secret", "Select an API key secret for the UniFi controller.");
  let normalizedPin: string | null = null;
  let normalizedStore: string | null = null;
  if (draft.trustMode === "store") {
    if (!draft.trustStore) throw new Error("Select a trust store for the UniFi controller certificate.");
    normalizedStore = draft.trustStore;
  } else if (draft.pinSha256.trim()) {
    normalizedPin = parseControllerPin(draft.pinSha256.trim());
  }
  const rSec = Number(draft.refreshS.trim() || "300");
  if (!Number.isInteger(rSec) || rSec < 60 || rSec > 3600) {
    throw new FieldError("Refresh interval (seconds)", "Refresh interval must be a whole number from 60 to 3600 seconds.");
  }
  const mSec = Number(draft.maxAgeS.trim() || "86400");
  if (!Number.isInteger(mSec) || mSec < 900 || mSec > 604800 || mSec < 2 * rSec) {
    throw new FieldError("Assignment max age (seconds)", `Assignment max age must be from ${Math.max(900, 2 * rSec)} to 604800 seconds.`);
  }
  return {
    url: parsedUrl.origin,
    api_key_secret: draft.secret,
    trust_store: normalizedStore,
    pin_sha256: normalizedPin,
    refresh_s: rSec,
    max_age_s: mSec,
  };
}

function ControllerConnectionFields({
  id,
  data,
  ctx,
  existingCtl,
  ctl,
  setCtl,
  connectionChanged,
  trustOrOriginChanged,
  secretDisabled,
  lastRead,
  missing,
}: Readonly<{
  id: string;
  data: Data;
  ctx: DetailProps;
  existingCtl?: ExistingController;
  ctl: ControllerDraft;
  setCtl: (updater: (prev: ControllerDraft) => ControllerDraft) => void;
  connectionChanged: boolean;
  trustOrOriginChanged: boolean;
  secretDisabled: boolean;
  lastRead?: NonNullable<NonNullable<Edge["connection"]>["last_read"]> | null;
  missing: string[];
}>) {
  const secretChoices = data.secrets.filter((s) => !s.owner);
  const storeChoices = data.stores.filter((s) => !s.owner);
  const hasControllerInput = Boolean(existingCtl || ctl.url.trim() || ctl.secret);
  const secretLabel = ctl.secret ? "Edit secret" : "Manage secrets";
  const secretLink = ctx.go.link("secrets", ctl.secret || undefined, "", ctl.secret ? "Settings" : undefined);
  function updatePin(raw: string) {
    setCtl((cur) => ({ ...cur, pinSha256: raw }));
    if (raw.includes("-----BEGIN") && !pemProblem(raw, false)) {
      const certificate = rootCertificate(raw);
      if ("der" in certificate && certificate.der[0] === 0x30) {
        void derFingerprint(certificate.der).then((hash) => {
          if (hash) {
            setCtl((cur) => (cur.pinSha256 === raw ? { ...cur, pinSha256: hash.slice("SHA256:".length) } : cur));
          }
        });
      }
    }
  }
  return (
    <>
      <div className="field">
        <div className="meta-row">
          <span>UniFi controller (single-site)</span>
          {existingCtl && !connectionChanged && (
            <State tone={data.active(id) ? "green" : "gray"}>{data.active(id) ? "Connected" : "Unavailable"}</State>
          )}
        </div>
        <label className="field">
          <span>Console URL</span>
          <input
            {...editMark(ctl.url !== (existingCtl?.url ?? ""))}
            type="url"
            placeholder="https://192.168.1.1"
            value={ctl.url}
            onChange={(e) => setCtl((cur) => ({ ...cur, url: e.target.value }))}
          />
        </label>
        <span>API key secret</span>
        <Choice
          label="API key secret"
          create={{ page: "secrets", open: ctx.createDependency }}
          value={ctl.secret}
          edited={ctl.secret !== (existingCtl?.api_key_secret ?? "")}
          onChange={(secret) =>
            setCtl((cur) => (secret === cur.secret ? cur : { ...cur, secret, ...(secret ? {} : { url: "" }) }))
          }
          options={[
            ...(existingCtl ? [] : [{ value: "", label: "Not connected" }]),
            ...secretChoices.map((s) => ({ value: s.id, label: s.name })),
          ]}
        />
        {secretDisabled ? (
          <button type="button" className="text-link secret-link" disabled>
            {secretLabel} <ArrowUpRight />
          </button>
        ) : (
          <a className="text-link secret-link" {...secretLink}>
            {secretLabel} <ArrowUpRight />
          </a>
        )}
      </div>
      {hasControllerInput && (
        <>
          <div className="field">
            <div className="source-heading">
              <span>Console certificate</span>
              <fieldset className="segments" aria-label="Certificate type">
                <button
                  type="button"
                  aria-pressed={ctl.trustMode === "pin"}
                  onClick={() => setCtl((cur) => ({ ...cur, trustMode: "pin" }))}
                >
                  PEM
                </button>
                <button
                  type="button"
                  aria-pressed={ctl.trustMode === "store"}
                  onClick={() => setCtl((cur) => ({ ...cur, trustMode: "store" }))}
                >
                  CA
                </button>
              </fieldset>
            </div>
            {ctl.trustMode === "store" ? (
              <Choice
                label="Trust store"
                create={{ page: "stores", open: ctx.createDependency }}
                value={ctl.trustStore}
                edited={ctl.trustStore !== (existingCtl?.trust_store ?? "")}
                onChange={(trustStore) => setCtl((cur) => ({ ...cur, trustStore }))}
                options={[{ value: "", label: "Select a trust store" }, ...storeChoices.map((s) => ({ value: s.id, label: s.name }))]}
              />
            ) : (
              <textarea
                aria-label="Console certificate fingerprint"
                placeholder="Paste 64-hex SHA-256 fingerprint or PEM certificate"
                value={ctl.pinSha256}
                onChange={(e) => updatePin(e.target.value)}
              />
            )}
          </div>
          <div className="field">
            <span>Refresh interval</span>
            <SettingInput
              aria-label="Refresh interval (seconds)"
              type="number"
              min={60}
              max={3600}
              placeholder="300"
              value={ctl.refreshS}
              onChange={(e) => setCtl((cur) => ({ ...cur, refreshS: e.target.value }))}
            />
            <small>60–3600 s, default 300 s</small>
          </div>
          <div className="field">
            <span>Assignment lease max age</span>
            <SettingInput
              aria-label="Assignment max age (seconds)"
              type="number"
              min={900}
              max={604800}
              placeholder="86400"
              value={ctl.maxAgeS}
              onChange={(e) => setCtl((cur) => ({ ...cur, maxAgeS: e.target.value }))}
            />
            <small>900–604800 s, default 86400 s, at least twice the refresh interval</small>
          </div>
        </>
      )}
      {trustOrOriginChanged && (
        <Note severity="warning">
          Confirm assignments and policies in Networks after the controller origin, secret, or trust changes.
        </Note>
      )}
      {!connectionChanged && lastRead?.error && (
        <Note severity="warning">{escapeControl(lastRead.error.detail || lastRead.error.code || "Controller read failed.")}</Note>
      )}
      {!connectionChanged && !lastRead?.error && missing.length > 0 && (
        <Note severity="warning">UniFi could not provide {missing.join(", ")}.</Note>
      )}
    </>
  );
}

function ConnectToCore({ data }: Readonly<{ data: Data }>) {
  return (
    <Section title="Connect to Core" icon={ServerCog}>
      <p>Use this address during setup and verify the fingerprint before trusting Core.</p>
      <div className="subscription"><strong>Core address</strong><CopyValue label="Copy Core address" value={data.gatewayUrl} /></div>
      <div className="subscription"><strong>Core fingerprint</strong><CopyValue label="Copy Core fingerprint" value={data.identity.fingerprint} /></div>
    </Section>
  );
}

export function NewEdge({ ctx, cancel }: Readonly<{ ctx: DetailProps; cancel: () => void }>) {
  const { demo, changed, go } = ctx;
  const [name, setName] = useState("");
  const [key, setKey] = useState("");
  const pending = demo.pendingEdges();
  const fingerprint = key.trim().replace(/=$/, "");
  const request = pending.find((p) => p.key === fingerprint);
  function add() {
    if (!name.trim()) throw new FieldError("Name", "Enter the gateway name.");
    if (!KEY_RE.test(key.trim()))
      throw new FieldError("Key fingerprint", "Enter SHA256: followed by the 43-character fingerprint printed by picket-edge key.");
    const id = demo.addEdge(name.trim(), fingerprint);
    changed("Gateway registered");
    go("unifi", id);
  }
  return (
    <>
      <InlineEdit
        dirty
        unsaved={request ? name !== (request.claimed_name) : !!(name || key)}
        submit={request ? "Approve gateway" : "Register gateway"}
        cancel={cancel}
        apply={add}
        footerNote={request && <small className="footer-note">Core replaces this gateway’s settings. It refuses DNS queries until you finish setup here.</small>}
      >
        <Section title="Picket edge" icon={ServerCog}>
          {!!pending.length && (
            <div className="field">
              Registration
              <Choice
                label="Registration"
                value={request?.key ?? ""}
                options={[
                  { value: "", label: "Enter fingerprint" },
                  ...pending.map((p) => ({ value: p.key, label: p.claimed_name || p.addr || p.key })),
                ]}
                onChange={(value) => {
                  if (value === (request?.key ?? "")) return;
                  const selected = pending.find((p) => p.key === value);
                  setName(selected?.claimed_name ?? "");
                  setKey(selected?.key ?? "");
                }}
              />
            </div>
          )}
          <NameField name={name} set={setName} />
          {request ? (
            <>
              <FactList
                rows={[
                  { label: "Reported address", value: request.addr || "Unknown" },
                  { label: "Last request", value: relativeTime(request.last_seen) },
                ]}
              />
              <code className="rule">{request.key}</code>
            </>
          ) : (
            <NameField label="Key fingerprint" name={key} set={setKey} />
          )}
          <p>
            Check the fingerprint against <code>/data/picket/bin/current/picket-edge key</code> on the gateway. A new gateway
            inherits Picket defaults.
          </p>
        </Section>
      </InlineEdit>
      <Note title="Before you add a gateway">
        <p>{NEW_GATEWAY_NOTE}</p>
      </Note>
      <ConnectToCore data={ctx.data} />
      {request && (
        <div className="delete-row">
          <Action
            label="Dismiss request"
            danger
            title="Dismiss registration request?"
            submit="Dismiss"
            apply={() => {
              demo.dismissEdge(request.key);
              changed("Registration request dismissed");
              cancel();
            }}
          >
            <p>This removes the pending request without registering the gateway.</p>
          </Action>
        </div>
      )}
    </>
  );
}
function PendingEdgeChanges({
  nameChanged,
  nameField,
  connectionChanged,
  controllerFields,
}: Readonly<{
  nameChanged: boolean;
  nameField: ReactNode;
  connectionChanged: boolean;
  controllerFields: ReactNode;
}>) {
  if (!nameChanged && !connectionChanged) return null;
  return (
    <Section title="Pending change" icon={ServerCog}>
      {nameChanged && nameField}
      {connectionChanged && controllerFields}
    </Section>
  );
}

export function EdgeSettings({
  edge,
  ctx,
  device,
  children,
}: Props & {
  device?: { dirty: boolean; apply: () => void; cancel: () => void };
  children?: ReactNode;
}) {
  const { data, demo, changed, overridesOnly } = ctx;
  const { id } = edge;
  const view = demo.edgeView(edge.id);
  const { stored, inherited } = view;

  const [draft, setDraft] = useState(stored);
  // A controller-managed gateway has an independent UniFi alias.
  const [edgeName, setEdgeName] = useState(stored.name ?? "");
  const [name, setName] = edge.gateway ? ([edgeName, setEdgeName] as const) : ctx.nameDraft;
  const [clear, setClear] = useState(false);
  const [newKey, setNewKey] = useState("");
  const policyCount = stored.unifi?.networks?.length ?? 0;
  const policyLabel = `${policyCount} network ${policyCount === 1 ? "policy" : "policies"}`;
  const existingCtl = edge.connection?.controller;
  const [ctl, setCtl] = useState<ControllerDraft>(() => initialControllerDraft(existingCtl));
  const connectionChanged = controllerDraftChanged(ctl, existingCtl);
  const trustOrOriginChanged = Boolean(existingCtl && controllerTrustChanged(ctl, existingCtl));
  const lastRead = edge.connection?.last_read;
  const missing = Object.entries(lastRead?.capabilities ?? {})
    .filter(([, available]) => !available)
    .map(([key]) => key.replaceAll("_", " "));
  const overrides = Object.entries(sections)
    .map(([title, { settings }]) => ({
      title,
      settings: settings.filter(([key]) => at(draft, key) !== undefined || at(stored, key) !== undefined),
    }))
    .filter((group) => group.settings.length > 0);
  const count = overrides.reduce((total, group) => total + group.settings.filter(([key]) => at(draft, key) !== undefined).length, 0);
  function edit(key: string, value?: string | boolean) {
    const next = structuredClone(draft);
    const [parent, leaf] = key.split(".") as [string, string?];
    const root = next as Record<string, unknown>;
    let group = root;
    if (leaf) {
      root[parent] ??= {};
      group = root[parent] as Record<string, unknown>;
    }
    if (value === undefined) {
      Reflect.deleteProperty(group, leaf ?? parent);
      if (leaf && !Object.keys(group).length) Reflect.deleteProperty(root, parent);
    } else group[leaf ?? parent] = value;
    setDraft(next);
  }
  function save() {
    const next = structuredClone(draft);
    next.name = name.trim();
    if (!next.name) throw new FieldError("Gateway name", "Enter the gateway name.");
    applyNumericEdgeSettings(draft, next);
    const controllerPayload = connectionChanged ? parseControllerPayload(ctl, Boolean(existingCtl)) : undefined;
    if (clear) next.unifi = { ...next.unifi, networks: [] };
    const replacedKey = newKey.trim().replace(/=$/, "");
    if (replacedKey) {
      if (!KEY_RE.test(newKey.trim())) {
        throw new Error("Enter SHA256: followed by the 43-character fingerprint printed by picket-edge key.");
      }
      next.key = replacedKey;
    }
    if (dirty) demo.saveEdge(edge.id, next, device?.dirty ? device.apply : undefined);
    else if (device?.dirty) device.apply();
    if (controllerPayload) {
      demo.connect(id, controllerPayload);
      setCtl(initialControllerDraft(controllerPayload));
    }
    setDraft(next);
    setName(next.name);
    setClear(false);
    setNewKey("");
    changed("Changes saved");
  }
  function renderSetting([key, label, help, min, max]: Setting) {
    const override = at(draft, key);
    const baseline = at(inherited, key);
    const value = override === undefined ? baseline : override;
    const edited = isEdited(key);
    const placeholder = key === "logging.ssd_spool_max_mib" ? "No cap" : undefined;
    return (
      <InheritedField
        inline
        key={key}
        label={label}
        help={help}
        source={view.source(key)}
        baseline={formatEdgeBaseline(baseline)}
        reset={override !== undefined ? () => edit(key) : undefined}
      >
        {min === undefined ? (
          <Toggle inline label={label} edited={edited} value={Boolean(value)} onChange={(v) => edit(key, v)} />
        ) : (
          <SettingInput
            aria-label={label}
            {...editMark(edited)}
            type="number"
            min={min}
            max={max}
            placeholder={placeholder}
            value={fieldText(value)}
            onChange={(e) => edit(key, e.target.value)}
          />
        )}
      </InheritedField>
    );
  }
  function isEdited(key: string) {
    const before = at(stored, key);
    const after = at(draft, key);
    if (before === undefined || after === undefined) return before !== after;
    return fieldText(before) !== fieldText(after);
  }
  const nameChanged = name !== stored.name;
  const dirty = clear || Boolean(newKey.trim()) || nameChanged || fields.some(([key]) => isEdited(key));
  const secretDisabled = connectionChanged || dirty || !!device?.dirty;
  const nameField = <NameField label="Gateway name" saved={stored.name ?? ""} name={name} set={setName} />;
  const controllerFields = (
    <ControllerConnectionFields
      id={id}
      data={data}
      ctx={ctx}
      existingCtl={existingCtl}
      ctl={ctl}
      setCtl={setCtl}
      connectionChanged={connectionChanged}
      trustOrOriginChanged={trustOrOriginChanged}
      secretDisabled={secretDisabled}
      lastRead={lastRead}
      missing={missing}
    />
  );
  return (
    <>
      <InlineEdit
        dirty={dirty || connectionChanged || !!device?.dirty}
        cancel={() => {
          device?.cancel();
          setCtl(initialControllerDraft(existingCtl));
          setDraft(stored);
          setName(stored.name ?? "");
          setClear(false);
          setNewKey("");
        }}
        apply={() => showRefused(ctx, save)}
      >
        {(!overridesOnly || device?.dirty) && children}
        <OverrideFilter title="Gateway settings" count={count} pending={overrides.length > 0 || nameChanged || connectionChanged} ctx={ctx} />
        {overridesOnly &&
          overrides.map(({ title, settings }) => (
            <Section key={title} title={title} icon={sections[title]?.icon}>
              {settings.map(renderSetting)}
            </Section>
          ))}
        {overridesOnly && (
          <PendingEdgeChanges
            nameChanged={nameChanged}
            nameField={nameField}
            connectionChanged={connectionChanged}
            controllerFields={controllerFields}
          />
        )}
        {Object.entries(sections).map(([title, { icon: Icon, description, settings }]) => (
          <details key={title} hidden={overridesOnly} className="section edge-group" open={!device && title === "General"}>
            <summary>
              <Icon size={16} />
              <span className="group-heading">{title}</span>
              <ChevronDown size={15} />
            </summary>
            <p>{description}</p>
            <div className="edge-fields">
              {!overridesOnly && title === "General" && nameField}
              {!overridesOnly && settings.map(renderSetting)}
              {title === "General" && (
                <>
                  {!overridesOnly && controllerFields}
                  {policyCount > 0 && (
                    <label className="risk">
                      <input type="checkbox" checked={clear} onChange={(e) => setClear(e.target.checked)} />
                      <span>Clear {policyLabel} on save</span>
                    </label>
                  )}
                  {clear && (
                    <Note severity="warning">
                      Networks will stop destination access. UniFi blocks stay in place.
                    </Note>
                  )}
                </>
              )}
              {title === "Query log delivery" && (
                <div className="meta-row">
                  <span>Retention set by Core</span>
                  {edge.logging?.retention_h} hours
                </div>
              )}
              {title === "Replace the key" && (
                <>
                  <small>Current key fingerprint</small>
                  <code className="rule">{edge.key}</code>
                  <label className="field">
                    <span>New key fingerprint</span>
                    <input
                      {...editMark(Boolean(newKey))}
                      value={newKey}
                      onChange={(e) => setNewKey(e.target.value)}
                    />
                  </label>
                  <small>
                    Paste the SHA256:... fingerprint printed by <code>/data/picket/bin/current/picket-edge key</code> on the
                    reinstalled gateway.
                  </small>
                </>
              )}
            </div>
          </details>
        ))}
        {(clear || Boolean(newKey.trim())) && (
          <p className="settings-error red">
            Saving will{" "}
            {[clear && "clear " + policyLabel, newKey.trim() && "replace the gateway key fingerprint"].filter(Boolean).join(" and ")}.
          </p>
        )}
      </InlineEdit>
      {!overridesOnly && <EdgeActions edge={edge} ctx={ctx} />}
    </>
  );
}
function EdgeActions({ edge, ctx }: Readonly<Props>) {
  const edgePolicies = ctx.data.policies.filter((p) => p.edge === edge.id);
  const redirected = edgePolicies.filter((p) => p.redirect);
  const pendingCleanup = edgePolicies.filter((p) => p.nat.some((n) => n.state !== "verified"));
  const leaseExpiresAt = edge.connection?.lease_expires_at ?? edge.connection?.site.expires_at ?? null;
  return (
    <div className="delete-row">
      <Action
        label="Delete gateway"
        deletesRecord
        danger
        title={"Delete " + edge.name + "?"}
        submit="Delete gateway"
        apply={() => {
          ctx.demo.removeEdge(edge.id);
          ctx.go.list();
          ctx.changed("Gateway removed");
        }}
      >
        <p>Core will forget the gateway and its controller inventory. Recorded queries stay in the log.</p>
        <FactList
          rows={[
            { label: "Active DNS redirects", value: redirected.length ? redirected.map((p) => p.name || p.network).join(", ") : "None" },
            { label: "Cleanup status", value: pendingCleanup.length ? `${pendingCleanup.length} network(s) with pending NAT changes` : "No pending NAT cleanup" },
            {
              label: "Assignment lease deadline",
              value: leaseExpiresAt ? <>{timestamp(leaseExpiresAt)} ({relativeTime(leaseExpiresAt)})</> : "No active lease",
            },
          ]}
        />
        {redirected.length > 0 && (
          <p>
            Remove or unmanage redirects on {redirected.map((p) => p.name || p.network).join(", ")} before removing the gateway. A running gateway refuses DNS once its assignment lease expires.
          </p>
        )}
      </Action>
    </div>
  );
}
export function GuardStatus({ report }: Readonly<{ report: GuardReport }>) {
  const attention = report.status === "Not installed" || report.status === "Failed";
  return (
    <State attention={attention} tone={guardTone(report.status)}>
      {report.status}
    </State>
  );
}

function GuardDetails({ edge, ctx }: Readonly<Props>) {
  const report = edge.guard;
  const alert = ctx.data.alerts.find((a) => a.edge === edge.id && a.kind === "guard_missing" && a.state === "open");
  if (report.status === "Not installed")
    return (
      <Note severity="warning" title="Picket Guard · Not installed" action={<AlertLink alert={alert} go={ctx.go} />}>
        <p>Install Picket Guard on this gateway to enforce outbound traffic rules.</p>
      </Note>
    );
  const missingReport = edge.online
    ? "Guard installation could not be confirmed from the last report."
    : "Guard status cannot be verified while offline.";
  const hasDetails = report.status === "Enforcing" || report.status === "Repaired" || report.status === "Failed";
  return (
    <Section title="Picket Guard" action={<GuardStatus report={report} />}>
      {hasDetails ? (
        <>
          <FactList
            rows={[
              { label: "Mode", value: report.mode },
              { label: "Version", value: report.version },
              { label: "Last self-test", value: relativeTime(report.checkedAt / 1000) },
              { label: "Repairs", value: report.repairs },
              ...(report.summary ? [{ label: "Summary", value: escapeControl(report.summary) }] : []),
            ]}
          />
          {report.failures && report.failures.length > 0 && (
            <Note severity="warning" title="Guard self-test failures">
              <ul>
                {withUniqueKeys(report.failures, (f) => f).map(({ item: failure, key }) => (
                  <li key={key}>{escapeControl(failure)}</li>
                ))}
              </ul>
            </Note>
          )}
          {report.repairedIssues && report.repairedIssues.length > 0 && (
            <p>Repaired: {report.repairedIssues.map(escapeControl).join(", ")}</p>
          )}
        </>
      ) : (
        <p>{missingReport}</p>
      )}
    </Section>
  );
}

function EdgeConnectivity({ edge, ctx }: Readonly<Props>) {
  if (edge.online) {
    return (
      <Section title="Picket edge" action={<State tone="green">Online</State>}>
        <FactList
          rows={[
            ...(edge.gateway && edge.gateway.name !== edge.name ? [{ label: "Gateway name", value: edge.name }] : []),
            { label: "Version", value: edge.edgeVersion },
            { label: "Last seen", value: relativeTime(edge.lastSeen / 1000) },
            ...(edge.dnsEndpoints.length > 0
              ? [{
                  label: "DNS endpoints",
                  value: edge.dnsEndpoints.map((ep) => (
                    <span key={ep.id} className="endpoint-line">
                      {protocolName(ep.proto)} {ep.addresses[0] ?? ep.bind}{ep.bound ? "" : " (not bound)"}
                    </span>
                  )),
                }]
              : []),
          ]}
        />
      </Section>
    );
  }
  if (edge.lastSeen) {
    const staleNote = edge.connection?.site ? "UniFi inventory may be out of date." : "Settings may be out of date.";
    return (
      <OfflineNotice edge={edge.id} ctx={ctx}>
        Picket edge {edge.edgeVersion} last reported {relativeTime(edge.lastSeen / 1000)}. {staleNote}
      </OfflineNotice>
    );
  }
  return (
    <>
      <Note>Waiting for the first report from this edge.</Note>
      <ConnectToCore data={ctx.data} />
    </>
  );
}

export function EdgeDetails({ edge, ctx }: Readonly<Props>) {
  const networks = ctx.data.networks.filter((n) => n.edge === edge.id);
  const { delay } = edge;
  return (
    <>
      {delay && (
        <Note severity="warning" title="Late firewall confirmations" action={<AlertLink alert={delay} go={ctx.go} />}>
          Some devices may need to retry their connections.
        </Note>
      )}
      <EdgeConnectivity edge={edge} ctx={ctx} />
      <QuickActions>
        <a className="action secondary" {...ctx.go.link("diagnostics", diagEdgeRouteId(edge.id))}>
          <ScrollText /> Gateway logs
        </a>
        {edge.online && (
          <Action
            icon={<Eraser />}
            label="Flush cache"
            hint="Forget this gateway’s stored DNS answers, so that it asks the upstream servers again."
            title="Flush the DNS answer cache?"
            submit="Flush cache"
            apply={() => {
              ctx.demo.flushCache(edge.id);
              ctx.changed("DNS answer cache flushed on " + edge.name + " · Demo");
            }}
          >
            {edge.name} will fetch fresh answers on the next request. Recorded queries and lookup provider caches are unchanged.
          </Action>
        )}
      </QuickActions>
      <GuardDetails edge={edge} ctx={ctx} />
      {networks.length > 0 && (
        <Section title="Networks">
          <RelatedList noun="networks">
            {networks.map((n) => (
              <LinkRow key={n.id} go={ctx.go} page="networks" id={n.id} label={n.name} disabled={n.enabled === false} icon={<icons.networks />} />
            ))}
          </RelatedList>
        </Section>
      )}
    </>
  );
}
export function StandaloneGateway({ edge, ctx }: Readonly<Props>) {
  return (
    <Panels
      tab={ctx.tab}
      setTab={ctx.setTab}
      items={[
        {
          label: "Overview",
          content: (
            <>
              <Identity icon={<DeviceArt device={{ name: edge.name, model: "Gateway" }} size={66} />} title="Gateway">
                No UniFi controller
              </Identity>
              <Note severity="warning">
                <p>{NO_CONTROLLER_NOTE}</p>
              </Note>
              <EdgeDetails edge={edge} ctx={ctx} />
            </>
          ),
        },
        { label: "Performance", content: <EdgePerformance edge={edge} demo={ctx.demo} range={ctx.range} /> },
        { label: "Settings", content: <EdgeSettings edge={edge} ctx={ctx} /> },
      ]}
    />
  );
}
