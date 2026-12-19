import { RelatedList } from "./table";
import { EdgePerformance } from "./performance";
import { CopyValue } from "./copy";
import { escapeControl } from "../src/lib/text";
import { relativeTime } from "./time";
import { KEY_RE } from "../src/features/edges/facts";
import { icons } from "./icons";
import { useState, type ReactNode, type ComponentProps } from "react";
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
import { DeviceArt } from "./art";
import { Action, QuickActions, NameField, InlineEdit } from "./actions";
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
} from "./shared";
import type { DetailProps } from "./inventory";

type Edge = Data["edges"][number];
type Props = { edge: Edge; ctx: DetailProps };
type Setting = [key: string, label: string, help: string, min?: number, max?: number];
// Same numeric ranges as the edge settings form. Each row edits one leaf
// of the stored draft so the remaining settings continue to inherit.
const sections: Record<string, { icon: typeof ServerCog; description: string; settings: Setting[] }> = {
  General: {
    icon: ServerCog,
    description: "Only Picket releases offered by core are eligible for automatic installation.",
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
    description: "Choose how this edge batches records and buffers them when core is unavailable.",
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
    description: "Replace the demo fingerprint when a machine has been reinstalled.",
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
    throw Error(`${label} must be a whole number from ${min} to ${max}.`);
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
  if (status === "Enforcing") return "green";
  if (status === "Not installed") return "amber";
  return "gray";
}

function ConnectToCore({ data }: { data: Data }) {
  return (
    <Section title="Connect to Core" icon={ServerCog}>
      <p>Use this address during setup and verify the fingerprint before trusting Core.</p>
      <div className="subscription"><strong>Core address</strong><CopyValue label="Copy Core address" value={data.gatewayUrl} /></div>
      <div className="subscription"><strong>Core fingerprint</strong><CopyValue label="Copy Core fingerprint" value={data.identity.fingerprint} /></div>
    </Section>
  );
}

export function NewEdge({ ctx, cancel }: { ctx: DetailProps; cancel: () => void }) {
  const { demo, changed, go } = ctx;
  const [name, setName] = useState("");
  const [key, setKey] = useState("");
  const pending = demo.pendingEdges();
  const fingerprint = key.trim().replace(/=$/, "");
  const request = pending.find((p) => p.key === fingerprint);
  function add() {
    if (!name.trim()) throw Error("Enter the edge name.");
    if (!KEY_RE.test(key.trim()))
      throw Error("Enter SHA256: followed by the 43-character fingerprint printed by picket-edge key.");
    const id = demo.addEdge(name.trim(), fingerprint);
    changed("Edge registered");
    go("unifi", id);
  }
  return (
    <>
      <InlineEdit
        dirty
        unsaved={request ? name !== (request.claimed_name) : !!(name || key)}
        submit={request ? "Approve edge" : "Add edge"}
        cancel={cancel}
        apply={add}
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
            Check the fingerprint against <code>picket-edge key</code> on the gateway. A new edge inherits Picket defaults.
          </p>
        </Section>
      </InlineEdit>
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
export function EdgeSettings({
  edge,
  ctx,
  device,
  children,
}: Props & {
  device?: Pick<ComponentProps<typeof InlineEdit>, "dirty" | "apply" | "cancel">;
  children?: ReactNode;
}) {
  const { data, demo, changed, overridesOnly } = ctx;
  const { id } = edge;
  const view = demo.edgeView(edge.id);
  const { stored, inherited } = view;

  const [draft, set] = useState(stored);
  // A controller-managed gateway has an independent UniFi alias.
  const [edgeName, setEdgeName] = useState(stored.name ?? "");
  const [name, setName] = edge.gateway ? ([edgeName, setEdgeName] as const) : ctx.nameDraft;
  const [clear, setClear] = useState(false);
  const [replace, setReplace] = useState(false);
  const policyCount = stored.unifi?.networks?.length ?? 0;
  const policyLabel = `${policyCount} network ${policyCount === 1 ? "policy" : "policies"}`;
  const current = edge.connection?.controller.api_key_secret ?? "";
  const [secret, selectSecret] = useState(current);
  const choices = data.secrets.filter(
    (s) => s.values.kind === "UniFi" && !data.edges.some((e) => e.id !== id && e.connection?.controller.api_key_secret === s.id),
  );
  const connectionChanged = secret !== current;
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
    set(next);
  }
  function save() {
    const next = structuredClone(draft);
    next.name = name.trim();
    if (!next.name) throw Error("Enter the edge name.");
    applyNumericEdgeSettings(draft, next);
    if (clear) next.unifi = { ...next.unifi, networks: [] };
    if (replace) next.key = "SHA256:" + btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).slice(0, 43);
    if (dirty) demo.saveEdge(edge.id, next, device?.dirty ? device.apply : undefined);
    else if (device?.dirty) device.apply();
    if (connectionChanged) {
      demo.connect(id, choices.find((s) => s.id === secret));
    }
    set(next);
    setName(next.name);
    setClear(false);
    setReplace(false);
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
  const dirty = clear || replace || name !== stored.name || fields.some(([key]) => isEdited(key));
  const secretLabel = secret ? "Edit secret" : "Manage secrets";
  const secretLink = ctx.go.link("secrets", secret || undefined, "", secret ? "Settings" : undefined);
  const secretDisabled = connectionChanged || dirty || !!device?.dirty;
  const nameField = <NameField label="Edge name" saved={stored.name ?? ""} name={name} set={setName} />;
  return (
    <>
      <InlineEdit
        dirty={dirty || connectionChanged || !!device?.dirty}
        cancel={() => {
          device?.cancel();
          selectSecret(current);
          set(stored);
          setName(stored.name ?? "");
          setClear(false);
          setReplace(false);
        }}
        apply={save}
      >
        {(!overridesOnly || device?.dirty) && children}
        <OverrideFilter title="Picket edge" count={count} pending={!!overrides.length} ctx={ctx} />
        {overridesOnly &&
          overrides.map(({ title, settings }) => (
            <Section key={title} title={title} icon={sections[title]?.icon}>
              {settings.map(renderSetting)}
            </Section>
          ))}
        {overridesOnly && name !== stored.name && (
          <Section title="Pending change" icon={ServerCog}>
            {nameField}
          </Section>
        )}
        {Object.entries(sections).map(([title, { icon: Icon, description, settings }]) => (
          <details key={title} hidden={overridesOnly} className="section edge-group" open={!device && title === "General"}>
            <summary>
              <Icon size={16} />
              {title}
              <ChevronDown size={15} />
            </summary>
            <p>{description}</p>
            <div className="edge-fields">
              {!overridesOnly && title === "General" && nameField}
              {!overridesOnly && settings.map(renderSetting)}
              {title === "General" && (
                <>
                  <div className="field">
                    <div className="meta-row">
                      <span>UniFi controller</span>
                      {current && !connectionChanged && (
                        <State tone={data.active(id) ? "green" : "gray"}>{data.active(id) ? "Connected" : "Unavailable"}</State>
                      )}
                    </div>
                    <Choice
                      label="UniFi controller"
                      create={{ page: "secrets", open: ctx.createDependency, unifi: true }}
                      value={secret}
                      edited={connectionChanged}
                      onChange={selectSecret}
                      options={[{ value: "", label: "Not connected" }, ...choices.map((s) => ({ value: s.id, label: s.name }))]}
                    />
                    {secretDisabled ? (
                      <button type="button" className="text-link" disabled>
                        {secretLabel} <ArrowUpRight />
                      </button>
                    ) : (
                      <a className="text-link" {...secretLink}>
                        {secretLabel} <ArrowUpRight />
                      </a>
                    )}
                  </div>
                  {connectionChanged && current && (
                    <Note severity="warning">
                      {secret
                        ? "Confirm assignments and policies in Networks after the controller changes."
                        : "Disconnecting removes this controller’s inventory from view. Reconnecting requires confirmation in Networks."}
                    </Note>
                  )}
                  {!connectionChanged && lastRead?.error && (
                    <Note severity="warning">{escapeControl(lastRead.error.detail || lastRead.error.code || "Controller read failed.")}</Note>
                  )}
                  {!connectionChanged && !lastRead?.error && missing.length > 0 && (
                    <Note severity="warning">UniFi could not provide {missing.join(", ")}.</Note>
                  )}
                  {policyCount > 0 && (
                    <label className="risk">
                      <input type="checkbox" checked={clear} onChange={(e) => setClear(e.target.checked)} />
                      <span>Clear {policyLabel} on save</span>
                    </label>
                  )}
                  {clear && (
                    <Note severity="warning">
                      Redirected networks will reject IPv6 DNS and stop destination access. UniFi blocks stay in place.
                    </Note>
                  )}
                </>
              )}
              {title === "Query log delivery" && (
                <div className="meta-row">
                  <span>Retention set by core</span>
                  {edge.logging?.retention_h} hours
                </div>
              )}
              {title === "Replace the key" && (
                <>
                  <small>Current demo fingerprint</small>
                  <code className="rule">{edge.key}</code>
                  <label className="risk">
                    <input type="checkbox" checked={replace} onChange={(e) => setReplace(e.target.checked)} />
                    <span>Replace with a new demo fingerprint on save</span>
                  </label>
                </>
              )}
            </div>
          </details>
        ))}
        {(clear || replace) && (
          <p className="settings-error red">
            Saving will{" "}
            {[clear && "clear " + policyLabel, replace && "replace the demo fingerprint"].filter(Boolean).join(" and ")}.
          </p>
        )}
      </InlineEdit>
      {!overridesOnly && <EdgeActions edge={edge} ctx={ctx} />}
    </>
  );
}
function EdgeActions({ edge, ctx }: Props) {
  const networks = ctx.data.networks.filter((n) => n.edge === edge.id);
  return (
    <div className="delete-row">
      <Action
        label="Delete edge"
        deletesRecord
        danger
        title={"Delete " + edge.name + "?"}
        submit="Delete edge"
        apply={() => {
          ctx.demo.removeEdge(edge.id);
          ctx.go("unifi");
          ctx.changed("Edge removed");
        }}
      >
        <p>The demo will forget the edge and its controller inventory. Recorded queries stay in the log.</p>
        {networks.length > 0 && (
          <p>
            Check for redirects on {networks.map((n) => n.name).join(", ")} before removing the edge. A running edge refuses DNS
            when its assignment expires.
          </p>
        )}
      </Action>
    </div>
  );
}
export function GuardStatus({ report }: { report: GuardReport }) {
  return (
    <State attention={report.status === "Not installed"} tone={guardTone(report.status)}>
      {report.status}
    </State>
  );
}

function GuardDetails({ edge, ctx }: Props) {
  const report = edge.guard;
  const alert = ctx.data.alerts.find((a) => a.edge === edge.id && a.kind === "guard_missing" && a.state === "open");
  if (report.status === "Not installed")
    return (
      <Note severity="warning" title="Picket Guard · Not installed" action={<AlertLink alert={alert} go={ctx.go} />}>
        <p>Install Picket Guard on this gateway to enforce outbound traffic rules.</p>
      </Note>
    );
  const missingReport = edge.online ? "No Guard report received." : "Guard status cannot be verified.";
  return (
    <Section title="Picket Guard" action={<GuardStatus report={report} />}>
      {report.status === "Enforcing" ? (
        <FactList
          rows={[
            { label: "Version", value: report.version },
            { label: "Last self-test", value: relativeTime(report.checkedAt / 1000) },
            { label: "Repairs", value: report.repairs },
          ]}
        />
      ) : (
        <p>{missingReport}</p>
      )}
    </Section>
  );
}

function EdgeConnectivity({ edge, ctx }: Props) {
  if (edge.online) {
    return (
      <Section title="Picket edge" action={<State tone="green">Online</State>}>
        <FactList
          rows={[
            ...(edge.gateway && edge.gateway.name !== edge.name ? [{ label: "Edge name", value: edge.name }] : []),
            { label: "Version", value: edge.edgeVersion },
            { label: "Last seen", value: relativeTime(edge.lastSeen / 1000) },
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

export function EdgeDetails({ edge, ctx }: Props) {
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
        <a className="action secondary" {...ctx.go.link("diagnostics", edge.id)}>
          <ScrollText /> Gateway logs
        </a>
        {edge.online && (
          <Action
            icon={<Eraser />}
            label="Flush cache"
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
              <LinkRow key={n.id} go={ctx.go} page="networks" id={n.id} label={n.name} icon={<icons.networks />} />
            ))}
          </RelatedList>
        </Section>
      )}
    </>
  );
}
export function StandaloneGateway({ edge, ctx }: Props) {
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
