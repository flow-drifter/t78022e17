// The settings tabs that share the draft (DESIGN §6.3, §6.8): Access, Retention, Alerts, Audits,
// Downloads and lookups, Edges. Each setting says what it does, where its value comes from and
// when a change takes effect; a control that does not apply to the other choices is not shown.
import { Link } from "@tanstack/react-router";
import { useEntities, useSession } from "@/api/queries";
import type { ControlProps } from "@/components/patterns/field";
import { Field } from "@/components/patterns/field";
import { FormSection, When } from "@/components/patterns/form";
import { AddressListInput, DurationInput } from "@/components/patterns/inputs";
import { Explain } from "@/components/patterns/page";
import { IdSelect } from "@/components/patterns/select";
import { SettingField } from "@/components/patterns/setting-field";
import { AttentionCallout } from "@/components/patterns/attention";
import { useNow } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { formatSeconds, parseDuration, parseTime } from "@/lib/format";
import { schemaDefault } from "@/lib/provenance";
import { delayRows } from "./alert-delays";
import { NumberInput, Setting, type SettingsFormApi } from "./settings-form";
import { SETTING, firmwareVersion, isAddress, isDefault, type Crosscheck, type CrosscheckResolver, type FirmwareMin, type ResolverUpstream, type ResolverValue } from "./model";

/** A choice between a few named values, each with what it means said under the control. */
function Choice<T extends string>({ value, onChange, options, ...control }: { value: T; onChange: (v: T) => void; options: { value: T; label: string }[] } & ControlProps) {
  return (
    <Select value={value} onValueChange={v => onChange(v as T)}>
      <SelectTrigger {...control} className="w-full max-w-md"><SelectValue /></SelectTrigger>
      <SelectContent>
        {options.map(o => <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>)}
      </SelectContent>
    </Select>
  );
}

const TLS: Record<string, { label: string; help: string }> = {
  managed: { label: "Certificate from the LAN CA", help: "Picket issues and renews the certificate itself, for the names and private addresses of this server. Devices that trust the LAN CA see a valid certificate." },
  file: { label: "Certificate from files", help: "Core serves the certificate and key in the two files below. Renewing them is up to you." },
  off: { label: "No encryption (HTTP)", help: "The admin password, the session cookie and everything on this page cross the network in clear." },
};

/** Whether the longest sign-in in the draft would end this browser's session at its next request. */
function useLifetimeWarning(lifetime: unknown): string | null {
  const session = useSession();
  const now = useNow();
  const secs = parseDuration(lifetime as string);
  const began = parseTime(session.data?.created_at)?.getTime();
  if (secs === null || began === undefined) return null;
  const lasted = (now - began) / 1000;
  return lasted > secs ? `This browser has been signed in for ${formatSeconds(Math.floor(lasted))}, longer than that: saving signs it out at its next request.` : null;
}

export function AccessTab({ api }: { api: SettingsFormApi }) {
  const tls = String(api.v["web.tls"]);
  const lifetime = useLifetimeWarning(api.v["web.session_lifetime"]);
  const advanced = ["lists.allow_cidrs", "web.http_port", "metrics.allow_cidrs", "edge_api.port"];
  return (
    <>
      <FormSection title="This page" description="How this page and the API are reached and secured. A wrong value here can cut this browser off: the save asks before it sends such a change.">
        <Setting api={api} k="web.names" help={<>The zones are set on the <Link to="/lan-ca" className="underline underline-offset-2">LAN CA</Link> page.</>} />
        <Setting api={api} k="web.addresses" />
        <Setting api={api} k="web.tls" effective={TLS[tls]?.help}>
          {(control) => <Choice {...control} value={tls} onChange={(x) => api.set("web.tls", x)} options={Object.entries(TLS).map(([value, t]) => ({ value, label: t.label }))} />}
        </Setting>
        {tls === "off" && (
          <AttentionCallout item={{ tone: "attention", title: "Without encryption, anyone on the network path can read the admin password", effect: "The password, the session cookie and everything on this page cross the network in clear. Use it only on a network you fully control, or behind a proxy that adds HTTPS." }} />
        )}
        <When applies={tls === "file"}>
          <Setting api={api} k="web.cert_file" />
          <Setting api={api} k="web.key_file" />
        </When>
        <Setting api={api} k="web.port" />
        <Setting api={api} k="web.allow_cidrs" />
      </FormSection>
      <FormSection title="Sign-in" description="How long a sign-in lasts. Core also ends every sign-in when the password changes and when it restarts.">
        <Setting api={api} k="web.session_idle" />
        <Setting api={api} k="web.session_lifetime" />
        {lifetime && <AttentionCallout item={{ tone: "attention", title: "Saving this signs this browser out", effect: lifetime }} />}
      </FormSection>
      <FormSection
        title="Other services"
        description="Who may download lists, the plain HTTP port, the metrics export and the port edges connect to."
        advanced
        errors={advanced.filter((k) => api.field(k).error).length}
        notes={advanced
          .filter((k) => !isDefault(k, api.v[k]))
          .map((k) => {
            const val = api.v[k];
            const text = Array.isArray(val) ? (val.join(", ") || "none") : typeof val === "string" || typeof val === "number" || typeof val === "boolean" ? String(val) : "none";
            return { label: SETTING[k]?.label ?? k, value: text };
          })}
      >
        {advanced.map((k) => (
          <Setting key={k} api={api} k={k} />
        ))}
      </FormSection>
    </>
  );
}

export function RetentionTab({ api }: { api: SettingsFormApi }) {
  const keys = Object.keys(SETTING).filter((k) => k.startsWith("retention."));
  return (
    <FormSection title="How long data is kept" description="Each kind of recorded data is deleted when it is older than its time here. Shortening a time deletes the older data at the next clean-up; it cannot be brought back. Alerts and their evidence are not covered: they stay until an alert is deleted.">
      {keys.map((k) => (
        <Setting key={k} api={api} k={k} />
      ))}
    </FormSection>
  );
}

function delayWords(value: string | null | undefined): string {
  const s = parseDuration(value);
  if (s === null) return "No time entered: enter one, or Reset to the default.";
  return s === 0 ? "Alert immediately: the alert opens as soon as the condition is seen." : `The alert opens once the condition has held for ${formatSeconds(s)}.`;
}

/**
 * The delays before alerting (#127). One row per kind core states a default delay for; core
 * stores them as one map, so a change to any row sends the whole map.
 */
function AlertDelays({ api }: { api: SettingsFormApi }) {
  const delays = (api.v["alerts.delays"] as Record<string, string> | null) ?? {};
  const { rows, others } = delayRows(delays);
  const { id, error } = api.field("alerts.delays");
  const write = (kind: string, value: string | null | undefined) => {
    const next = { ...delays };
    if (value === undefined) Reflect.deleteProperty(next, kind);
    else next[kind] = value ?? "";
    api.set("alerts.delays", next);
  };
  return (
    <FormSection
      title="Delay before alerting"
      description="How long a condition must hold before its alert opens. A short interruption that ends within the delay opens no alert. The condition itself is shown on Status and on the object's page from the moment it is seen."
      errors={error ? 1 : 0}
    >
      <div id={id} tabIndex={-1} className="space-y-4 outline-none">
        {error && (
          <p role="alert" className="text-small text-critical-foreground">
            {error}
          </p>
        )}
        {rows.map((r) => {
          const def = `${r.defaultS / 60}m`;
          return (
            <SettingField
              key={r.kind}
              id={`${id}-${r.kind}`}
              label={r.label}
              provenance={r.stored === undefined ? { source: "default" } : { source: "override", inherited: formatSeconds(r.defaultS) }}
              onReset={() => write(r.kind, undefined)}
              effective={delayWords(r.stored ?? def)}
            >
              {(control) => <DurationInput {...control} value={r.stored ?? def} onChange={(x) => write(r.kind, x)} units={["s", "m", "h", "d"]} unitLabel={`${r.label}, unit`} />}
            </SettingField>
          );
        })}
      </div>
      <Explain>
        Every other kind of alert opens as soon as its condition is seen. Which kinds can wait is not served by core yet, so this list is the kinds core's API document states a delay for.
      </Explain>
      {others.length > 0 && (
        <div className="space-y-2 rounded-md border border-dashed p-3" data-slot="other-delays">
          <p className="text-body font-medium">Stored delays for other kinds</p>
          <p className="text-small text-muted-foreground">These were stored earlier. Whether core waits this long for these kinds is not known; core's document lists them as alerting at once.</p>
          <ul className="space-y-1.5">
            {others.map((o) => (
              <li key={o.kind} className="flex flex-wrap items-center gap-x-3 gap-y-1 text-body">
                <span className="font-mono">{o.kind}</span>
                <span>{formatSeconds(parseDuration(o.stored)) || o.stored}</span>
                <Button type="button" variant="outline" size="sm" onClick={() => write(o.kind, undefined)} aria-label={`Remove the delay for ${o.kind}`}>
                  Remove
                </Button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </FormSection>
  );
}

export function AlertsTab({ api }: { api: SettingsFormApi }) {
  return (
    <>
      <AlertDelays api={api} />
      <FormSection title="Evidence" description="An alert about a request keeps copies of the query records that caused it, so they can be read after the query log has dropped them.">
        <Setting api={api} k="alerts.evidence_per_alert" />
        <Setting api={api} k="alerts.evidence_total_mib" help={<>How full it is now is on <Link to="/system" className="underline underline-offset-2">Status</Link>.</>} />
      </FormSection>
      <FormSection title="Feeds that stop changing">
        <Setting api={api} k="alerts.feed_stale_days" />
      </FormSection>
    </>
  );
}

const QUAD9 = {
  dot: { protocol: "dot", ip: "9.9.9.10", port: 853, tls_host: "dns10.quad9.net", path: null, operator: "quad9" },
  doh: { protocol: "doh", ip: "9.9.9.10", port: 443, tls_host: "dns10.quad9.net", path: "/dns-query", operator: "quad9" },
} satisfies Record<"dot" | "doh", CrosscheckResolver>;

/** The address of an encrypted resolver: protocol, IP, port, TLS name, and the path for DoH. */
function EndpointFields<T extends { protocol: "dot" | "doh"; ip: string; port?: number; tls_host: string; path?: string | null }>({ id, value, onChange }: { id: string; value: T; onChange: (v: T) => void }) {
  return (
    <div className="grid gap-3 sm:grid-cols-2">
      <Field label="Protocol" id={`${id}-protocol`}>
        {(c) => (
          <Choice
            {...c}
            value={value.protocol}
            onChange={(protocol) => onChange({ ...value, protocol, port: protocol === "doh" ? 443 : 853, path: protocol === "doh" ? (value.path ?? "/dns-query") : null })}
            options={[
              { value: "dot", label: "DNS over TLS (DoT)" },
              { value: "doh", label: "DNS over HTTPS (DoH)" },
            ]}
          />
        )}
      </Field>
      <Field label="IP address" id={`${id}-ip`} help="By address, so the lookup does not depend on another resolver.">
        {(c) => <Input {...c} value={value.ip} onChange={(e) => onChange({ ...value, ip: e.target.value.trim() })} placeholder="9.9.9.10" />}
      </Field>
      <Field label="Port" id={`${id}-port`}>
        {(c) => <NumberInput {...c} value={value.port ?? 853} onChange={(port) => onChange({ ...value, port: port ?? 0 })} min={1} max={65_535} />}
      </Field>
      <Field label="TLS name" id={`${id}-tls-host`} help="The name the resolver's certificate must be valid for.">
        {(c) => <Input {...c} value={value.tls_host} onChange={(e) => onChange({ ...value, tls_host: e.target.value.trim() })} placeholder="dns10.quad9.net" />}
      </Field>
      {value.protocol === "doh" && (
        <Field label="Path" id={`${id}-path`}>
          {(c) => <Input {...c} value={value.path ?? ""} onChange={(e) => onChange({ ...value, path: e.target.value === "" ? null : e.target.value })} placeholder="/dns-query" />}
        </Field>
      )}
    </div>
  );
}

function CrosscheckFields({ api }: { api: SettingsFormApi }) {
  const cc = api.v.crosscheck as Crosscheck;
  const set = (patch: Partial<Crosscheck>) => api.set("crosscheck", { ...cc, ...patch });
  const def = schemaDefault("Settings", "crosscheck") as Crosscheck;
  const { id, error } = api.field("crosscheck");
  const part = <K extends keyof Crosscheck>(key: K, words: (v: Crosscheck[K]) => string) =>
    JSON.stringify(cc[key]) === JSON.stringify(def[key]) ? ({ source: "default" } as const) : ({ source: "override", inherited: words(def[key]) } as const);
  const onOff = (v: boolean) => (v ? "on" : "off");
  return (
    <FormSection title="Cross-check" description="A second opinion on answers DNSSEC cannot check. What it finds opens an alert.">
      <Setting api={api} k="crosscheck" effective={cc.enabled ? "On." : "Off: no name is sent to another resolver."}>
        {(control) => <Switch {...control} checked={cc.enabled} onCheckedChange={(enabled) => set({ enabled })} />}
      </Setting>
      {/* Core checks the cross-check's values whether it is on or off; while it is off they are not shown. */}
      {!cc.enabled && error && (
        <p role="note" className="text-body text-attention-foreground" data-slot="hidden-problem">
          The values this is about are shown while the cross-check is on: turn it on to see and correct them, then turn it off again if you want it off.
        </p>
      )}
      <When applies={cc.enabled}>
        <AttentionCallout
          item={{
            tone: "attention",
            title: "The cross-check resolver sees every name it checks",
            effect: "Names that were answered as not existing, with an error or with no address, and names answered with a sinkhole or private address, are sent to it. Choose a resolver you would trust with those names.",
          }}
        />
        <div className="space-y-3 rounded-md border p-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-body font-medium">Resolver</span>
            <span className="text-small text-muted-foreground">Fill in Quad9 (unfiltered):</span>
            <Button type="button" size="sm" variant="outline" onClick={() => set({ resolver: { ...QUAD9.dot } })}>
              DoT
            </Button>
            <Button type="button" size="sm" variant="outline" onClick={() => set({ resolver: { ...QUAD9.doh } })}>
              DoH
            </Button>
          </div>
          <p className="text-small text-muted-foreground">It must be run by someone other than your upstreams: core refuses a resolver whose operator or address is an upstream's, or whose TLS name belongs to the same domain as an upstream's.</p>
          <EndpointFields id={`${id}-resolver`} value={cc.resolver ?? { protocol: "dot", ip: "", port: 853, tls_host: "", path: null, operator: "" }} onChange={(resolver) => set({ resolver })} />
          <Field label="Operator" id={`${id}-operator`} help="Who runs the resolver, as one word (quad9). Core compares it with the operator of each upstream.">
            {(c) => <Input {...c} className="max-w-xs" value={cc.resolver?.operator ?? ""} onChange={(e) => set({ resolver: { ...(cc.resolver ?? { protocol: "dot", ip: "", port: 853, tls_host: "", path: null }), operator: e.target.value } })} />}
          </Field>
        </div>
        <SettingField label="Check answers that say a name does not exist" help="Answers of no such name, an error or no address are compared. This check also needs the DNSSEC audit to be on." provenance={part("negative", onOff)} onReset={() => set({ negative: def.negative })} effective={cc.negative ? "On." : "Off."}>
          {(c) => <Switch {...c} checked={cc.negative} onCheckedChange={(negative) => set({ negative })} />}
        </SettingField>
        <SettingField label="Check answers that point to a sinkhole or private address" help="Answers with an address such as 0.0.0.0, a private address, or one of the block page addresses below are compared." provenance={part("sinkhole", onOff)} onReset={() => set({ sinkhole: def.sinkhole })} effective={cc.sinkhole ? "On." : "Off."}>
          {(c) => <Switch {...c} checked={cc.sinkhole} onCheckedChange={(sinkhole) => set({ sinkhole })} />}
        </SettingField>
        <SettingField label="Block page addresses" help="Addresses your upstreams answer with when they block a name. An answer with one of them is treated like a sinkhole answer." provenance={part("block_page_ips", () => "none")} onReset={() => set({ block_page_ips: def.block_page_ips })}>
          {(c) => (
            <div className="space-y-1.5">
              <AddressListInput {...c} value={cc.block_page_ips} onChange={(block_page_ips) => set({ block_page_ips })} placeholder="146.112.61.104" />
              {cc.block_page_ips.some((x) => x.includes("/") && !isAddress(x)) && <p className="text-small text-critical-foreground">Each entry must be one address: a range is not accepted here.</p>}
            </div>
          )}
        </SettingField>
        <SettingField label="Check the same answer again after" help="An answer already checked is not sent again within this time." provenance={part("dedupe_window", (d) => formatSeconds(parseDuration(d)))} onReset={() => set({ dedupe_window: def.dedupe_window })}>
          {(c) => <DurationInput {...c} value={cc.dedupe_window} onChange={(x) => set({ dedupe_window: x ?? "" })} units={["m", "h", "d"]} unitLabel="Check the same answer again after, unit" />}
        </SettingField>
        <SettingField label="Cross-check lookup limit" help="The most lookups per minute sent to the cross-check resolver." provenance={part("max_per_minute", (n) => `${n} requests per minute`)} onReset={() => set({ max_per_minute: def.max_per_minute })}>
          {(c) => <NumberInput {...c} value={cc.max_per_minute} onChange={(n) => set({ max_per_minute: n ?? 0 })} unit="requests per minute" min={1} max={100_000} />}
        </SettingField>
      </When>
    </FormSection>
  );
}

/** The DNSSEC audit's settings that are shown only while the audit is on. */
export const AUDIT_KEYS = ["dnssec.listener", "dnssec.source_ips", "dnssec.dedupe_window", "dnssec.max_per_minute"];

export function AuditsTab({ api }: { api: SettingsFormApi }) {
  const listeners = useEntities("listeners");
  const on = api.v["dnssec.audit.enabled"] === true;
  const source = api.v["dnssec.source_ips"] as string[] | null;
  const doh = (listeners.data ?? []).filter((l) => l.proto === "doh");
  return (
    <>
      <FormSection title="DNSSEC audit" description={<>Results are on the <Link to="/dnssec" className="underline underline-offset-2">DNSSEC audit</Link> page.</>}>
        <Setting api={api} k="dnssec.audit.enabled" effective={on ? "Audit on." : "Audit off: answers are not checked, and no DNSSEC alert can open."}>
          {(control) => <Switch {...control} checked={on} onCheckedChange={(x) => api.set("dnssec.audit.enabled", x)} />}
        </Setting>
        {/* Core checks the audit's values whether it is on or off; while it is off they are not shown. */}
        {!on && AUDIT_KEYS.some((k) => api.field(k).error) && (
          <p role="note" className="text-body text-attention-foreground" data-slot="hidden-problem">
            A value of the audit keeps the settings from being saved ({AUDIT_KEYS.filter((k) => api.field(k).error).map((k) => SETTING[k]?.label ?? k).join(", ")}). It is shown while the audit is on: turn it on to see and correct it, then turn it off again if you want it off.
          </p>
        )}
        <When applies={on}>
          <Setting api={api} k="dnssec.listener" effective={listeners.error ? "The listeners could not be read, so only the stored choice is shown." : undefined}>
            {(control) => (
              <IdSelect
                {...control}
                className="w-full max-w-md"
                value={api.v["dnssec.listener"] as string | null}
                onChange={(x) => api.set("dnssec.listener", x)}
                nullable
                noneLabel="The first DoH listener of a connected edge"
                options={doh.map((l) => ({ value: l.id ?? "", label: l.name || l.id }))}
              />
            )}
          </Setting>
          <Setting api={api} k="dnssec.source_ips" controlId={`${api.field("dnssec.source_ips").id}-mode`} effective={source === null ? "Core's own addresses." : undefined}>
            {(control) => (
              <div className="space-y-2">
                <Choice
                  {...control}
                  aria-invalid={undefined}
                  value={source === null ? "own" : "listed"}
                  onChange={(m) => api.set("dnssec.source_ips", m === "own" ? null : [])}
                  options={[
                    { value: "own", label: "Core's own addresses" },
                    { value: "listed", label: "These addresses" },
                  ]}
                />
                {source !== null && (
                  <Field label="Source addresses" id={api.field("dnssec.source_ips").id}>
                    {addresses => <AddressListInput {...control} {...addresses} value={source} onChange={x => api.set("dnssec.source_ips", x)} placeholder="192.168.1.10" />}
                  </Field>
                )}
              </div>
            )}
          </Setting>
          <Setting api={api} k="dnssec.dedupe_window" />
          <Setting api={api} k="dnssec.max_per_minute" />
        </When>
      </FormSection>
      <CrosscheckFields api={api} />
    </>
  );
}

const NEW_UPSTREAM: ResolverUpstream = { protocol: "dot", ip: "", port: 853, tls_host: "", path: null, trust_store: null };

export function DownloadsTab({ api }: { api: SettingsFormApi }) {
  const resolver = api.v.resolver as ResolverValue;
  const upstream = resolver === "system" ? null : resolver;
  const { id } = api.field("resolver");
  return (
    <>
      <FormSection title="Picket's own lookups" description="Core looks up the servers of feeds and lookup providers itself. This is separate from the upstreams your devices' queries go to.">
        <Setting
          api={api}
          k="resolver"
          effective={upstream ? "Core asks this resolver directly, encrypted." : "Core uses the resolver of the machine it runs on. If that resolver is an edge of this Picket, feeds cannot be downloaded while the edge is down."}
        >
          {(control) => (
            <Choice
              {...control}
              value={upstream ? "upstream" : "system"}
              onChange={(m) => api.set("resolver", m === "system" ? "system" : { ...NEW_UPSTREAM })}
              options={[
                { value: "system", label: "The host's resolver" },
                { value: "upstream", label: "An encrypted resolver, by address" },
              ]}
            />
          )}
        </Setting>
        {upstream && (
          <div className="space-y-3 rounded-md border p-3">
            <EndpointFields id={`${id}-upstream`} value={upstream} onChange={(u) => api.set("resolver", u)} />
            <Field label="Certificate authorities" id={`${id}-trust`} help="PEM certificates the resolver's certificate must chain to. Leave empty to use the public certificate authorities.">
              {(c) => <Textarea {...c} className="font-mono text-small" rows={3} value={upstream.trust_store ?? ""} onChange={(e) => api.set("resolver", { ...upstream, trust_store: e.target.value === "" ? null : e.target.value })} />}
            </Field>
          </div>
        )}
      </FormSection>
      <FormSection title="Feeds">
        <Setting api={api} k="feeds.max_download_mib" />
        <Setting api={api} k="feeds.max_per_provider" />
      </FormSection>
      <FormSection title="Lookups and browser lists">
        <Setting api={api} k="lookups.verdict_delta_s" />
        <Setting api={api} k="lists.profile_recheck_interval" />
      </FormSection>
    </>
  );
}

/** `a` newer than `b`, by dotted version numbers (a leading `v` aside, as core reads them). A version that is not one is never newer. */
function newer(a: string, b: string): boolean {
  const x = firmwareVersion(a) ?? [];
  const y = firmwareVersion(b) ?? [];
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) > (y[i] ?? 0);
  }
  return false;
}

export function EdgesTab({ api, defaultProfile }: { api: SettingsFormApi; defaultProfile: string | null | undefined }) {
  const rows = (api.v["edges.min_firmware"] as FirmwareMin[] | null) ?? [];
  const release = schemaDefault("Settings", "edges.min_firmware") as FirmwareMin[];
  const set = (next: FirmwareMin[]) => api.set("edges.min_firmware", next);
  const { id } = api.field("edges.min_firmware");
  return (
    <>
      <FormSection title="Supported devices">
        <Setting api={api} k="edges.min_firmware">
          {() => (
            <div className="space-y-2" id={id} tabIndex={-1}>
              {rows.map((r, i) => {
                const rel = release.find((x) => x.target === r.target);
                const inEffect = rel && newer(rel.min, r.min) ? rel.min : r.min;
                return (
                  <div key={i} className="flex flex-wrap items-end gap-2">
                    <Field label="Device model" id={`${id}-target-${i}`} className="w-32">
                      {(c) => <Input {...c} className="font-mono" value={r.target} onChange={(e) => set(rows.map((x, j) => (j === i ? { ...x, target: e.target.value.trim() } : x)))} placeholder="UCGF" />}
                    </Field>
                    <Field label="Oldest version" id={`${id}-min-${i}`} className="w-36">
                      {(c) => <Input {...c} className="font-mono" value={r.min} onChange={(e) => set(rows.map((x, j) => (j === i ? { ...x, min: e.target.value.trim() } : x)))} placeholder="6.0.17" />}
                    </Field>
                    <span className="pb-2 text-small text-muted-foreground">
                      In effect: {inEffect}
                      {rel ? ` (this release needs at least ${rel.min})` : ""}
                    </span>
                    <Button type="button" variant="ghost" size="sm" className="mb-0.5" onClick={() => set(rows.filter((_, j) => j !== i))} aria-label={`Remove ${r.target || "this row"}`}>
                      Remove
                    </Button>
                  </div>
                );
              })}
              <Button type="button" variant="outline" size="sm" onClick={() => set([...rows, { target: "", min: "" }])}>
                Add a device model
              </Button>
            </div>
          )}
        </Setting>
      </FormSection>
      <FormSection title="Default profile">
        <SettingField
          label="Default profile"
          help="The profile for devices that no client entry, DoH path or DoT name assigns one to."
          provenance={{ source: "managed", reason: "Which profile a device gets is an assignment: it is changed under Devices, where its effect on every device is shown first." }}
          effective={
            <span className="flex flex-wrap items-center gap-x-3">
              <span className="font-medium">{defaultProfile ?? "None: such devices are refused"}</span>
              <Link to="/devices" search={{ tab: "clients" } as never} className="underline underline-offset-2">
                Change under Devices
              </Link>
            </span>
          }
        />
      </FormSection>
    </>
  );
}
