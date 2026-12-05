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
import { escapeControl } from "@/lib/text";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { formatSeconds, parseDuration, parseTime } from "@/lib/format";
import { schemaDefault } from "@/lib/provenance";
import { delayRows } from "./alert-delays";
import { NumberInput, Setting, type SettingsFormApi } from "./settings-form";
import { SETTING, firmwareVersion, isDefault, valueWords, type Crosscheck, type FirmwareMin, type ResolverGroup, type ResolverValue } from "./model";
import { MAX_ASKED_MEMBERS, crosscheckConflicts, encryptedGroupProblem, forwardingUpstreams } from "@/features/network/references";
import { GroupPicker } from "@/features/upstreams/group-picker";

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


/** A setting's value in words, for a closed section's notes: a list joined, a scalar as it is, else none. */
function noteWords(val: unknown): string {
  if (Array.isArray(val)) return val.join(", ") || "none";
  if (typeof val === "string" || typeof val === "number" || typeof val === "boolean") return String(val);
  return "none";
}
export function AccessTab({ api }: { api: SettingsFormApi }) {
  const tls = String(api.v["web.tls"]);
  const lifetime = useLifetimeWarning(api.v["web.session_lifetime"]);
  const advanced = ["lists.allow_networks", "web.http_port", "metrics.allow_networks", "edge_api.port"];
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
        <Setting api={api} k="web.allow_networks" />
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
            const words = SETTING[k]?.control.kind === "networks" ? valueWords(k, val) : undefined;
            return { label: SETTING[k]?.label ?? k, value: words ?? noteWords(val) };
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

/** The cross-check's independence rule in words (config/validate.rs `crosscheck_independence`). */
const INDEPENDENT =
  "Each of its upstreams must be independent of the upstreams that forward your devices' queries (those of every profile's upstream group and of the groups its forward zones use): not one of them, and run by another operator, at another IP address and under another registrable TLS domain. Upstreams that only sit under Upstreams, in no such group, don't count. Core refuses a group that breaks this, naming the upstreams.";

/** The cross-check's conflicts in words: the first few, and how many more. */
function conflictWords(conflicts: string[], shown = 5): string {
  const rest = conflicts.length - shown;
  return rest > 0 ? `${conflicts.slice(0, shown).join("; ")}; and ${rest} more` : conflicts.join("; ");
}

function CrosscheckFields({ api }: { api: SettingsFormApi }) {
  const cc = api.v.crosscheck as Crosscheck;
  const set = (patch: Partial<Crosscheck>) => api.set("crosscheck", { ...cc, ...patch });
  const def = schemaDefault("Settings", "crosscheck") as Crosscheck;
  const { id, error } = api.field("crosscheck");
  const profiles = useEntities("profiles");
  const zones = useEntities("forward-zones");
  const groups = useEntities("upstream-groups");
  const forwarding = profiles.data && zones.data && groups.data ? forwardingUpstreams(profiles.data, zones.data, groups.data) : null;
  const part = <K extends keyof Crosscheck>(key: K, words: (v: Crosscheck[K]) => string) =>
    JSON.stringify(cc[key]) === JSON.stringify(def[key]) ? ({ source: "default" } as const) : ({ source: "override", inherited: words(def[key]) } as const);
  const onOff = (v: boolean) => (v ? "on" : "off");
  return (
    <FormSection title="Cross-check" description="A second opinion on answers DNSSEC cannot check. What it finds opens an alert.">
      {/* While it is on, a problem of the cross-check is about its group mostly: the summary's link lands on the group (46a3f83's convention). */}
      <Setting api={api} k="crosscheck" controlId={cc.enabled ? `${id}-switch` : undefined} effective={cc.enabled ? "On." : "Off: no name is sent to another resolver."}>
        {(control) => <Switch {...control} checked={cc.enabled} onCheckedChange={(enabled) => set({ enabled })} />}
      </Setting>
      {/* Core checks the cross-check's values whether it is on or off; while it is off they are not shown. */}
      {!cc.enabled && error && (
        <p role="note" className="text-body text-attention-foreground" data-slot="hidden-problem">
          The values this is about are shown while the cross-check is on: turn it on to see and correct them, then turn it off again if you want it off.
        </p>
      )}
      {/* Core checks the group while it is off too: it can be taken out without resetting the rest. */}
      {!cc.enabled && cc.group && (
        <p className="flex flex-wrap items-center gap-2 text-small">
          <span>
            The upstream group <span className="font-mono">{escapeControl(cc.group)}</span> is still chosen.
          </span>
          <Button type="button" variant="outline" size="sm" onClick={() => set({ group: null })}>
            Clear the group
          </Button>
        </p>
      )}
      <When applies={cc.enabled}>
        <AttentionCallout
          item={{
            tone: "attention",
            title: "The cross-check's upstreams see every name it checks",
            effect: "Names that were answered as not existing, with an error or with no address, and names answered with a sinkhole or private address, are sent to them. Choose upstreams you would trust with those names.",
          }}
        />
        <GroupPicker
          label="Upstream group that answers the cross-check"
          help={
            <>
              Core asks its upstreams in the group&apos;s order, all over DNS over TLS or DNS over HTTPS, at most {MAX_ASKED_MEMBERS} of them; one that timed out is passed over for 30 s. {INDEPENDENT}
            </>
          }
          purpose={`The cross-check asks its upstreams for a second opinion. Only groups of DNS over TLS or DNS over HTTPS upstreams, at most ${MAX_ASKED_MEMBERS}, are offered; each upstream must also be independent of the ones that forward your devices' queries.`}
          field={{ id, error: null }}
          value={cc.group ?? null}
          onChange={(group) => set({ group })}
          problem={encryptedGroupProblem}
          operators
        >
          {(g, upstreams) => {
            const conflicts = forwarding ? crosscheckConflicts(g.upstreams ?? [], upstreams, forwarding) : [];
            return conflicts.length > 0 ? (
              <AttentionCallout item={{ tone: "critical", title: "Core refuses this group for the cross-check", effect: `Its upstreams are not independent of the ones that forward queries: ${conflictWords(conflicts)}.` }} />
            ) : null;
          }}
        </GroupPicker>
        <SettingField label="Check answers that say a name does not exist" help="Answers of no such name, an error or no address are compared. This check also needs the DNSSEC audit to be on." provenance={part("negative", onOff)} onReset={() => set({ negative: def.negative })} effective={cc.negative ? "On." : "Off."}>
          {(c) => <Switch {...c} checked={cc.negative} onCheckedChange={(negative) => set({ negative })} />}
        </SettingField>
        <SettingField label="Check answers that point to a sinkhole or private address" help="Answers with an address such as 0.0.0.0, a private address, or one of the block page addresses an upstream names (on its page under Upstreams) are compared." provenance={part("sinkhole", onOff)} onReset={() => set({ sinkhole: def.sinkhole })} effective={cc.sinkhole ? "On." : "Off."}>
          {(c) => <Switch {...c} checked={cc.sinkhole} onCheckedChange={(sinkhole) => set({ sinkhole })} />}
        </SettingField>
        <SettingField label="Check the same answer again after" help="An answer already checked is not sent again within this time." provenance={part("dedupe_window", (d) => formatSeconds(parseDuration(d)))} onReset={() => set({ dedupe_window: def.dedupe_window })}>
          {(c) => <DurationInput {...c} value={cc.dedupe_window} onChange={(x) => set({ dedupe_window: x ?? "" })} units={["m", "h", "d"]} unitLabel="Check the same answer again after, unit" />}
        </SettingField>
        <SettingField label="Cross-check lookup limit" help="The most lookups per minute sent to the cross-check's upstreams." provenance={part("max_per_minute", (n) => `${n} requests per minute`)} onReset={() => set({ max_per_minute: def.max_per_minute })}>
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
                    {addresses => <AddressListInput {...control} {...addresses} value={source} onChange={x => api.set("dnssec.source_ips", x)} />}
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

export function DownloadsTab({ api }: { api: SettingsFormApi }) {
  const resolver = api.v.resolver as ResolverValue;
  const group = resolver === "system" ? null : resolver.group;
  const { id } = api.field("resolver");
  return (
    <>
      <FormSection title="Picket's own lookups" description="Core looks up the servers of feeds and lookup providers itself. This is separate from the upstreams your devices' queries go to.">
        <Setting
          api={api}
          k="resolver"
          controlId={`${id}-mode`}
          effective={
            group !== null
              ? `Core asks the group's upstreams directly, encrypted: in the group's order (In order) or the fastest first (Fastest), skipping one that failed for 30 s. When none answers, the lookup fails: core never falls back to the host's resolver.`
              : "Core uses the resolver of the machine it runs on. If that resolver is an edge of this Picket, feeds cannot be downloaded while the edge is down."
          }
        >
          {(control) => (
            <div className="space-y-2">
              <Choice
                {...control}
                aria-invalid={undefined}
                value={group !== null ? "group" : "system"}
                onChange={(m) => api.set("resolver", m === "system" ? "system" : ({ group: group ?? "" } satisfies ResolverGroup))}
                options={[
                  { value: "system", label: "The host's resolver" },
                  { value: "group", label: "A shared upstream group" },
                ]}
              />
              {group !== null && (
                // The error summary lands here (46a3f83's convention for a choice with a field under it).
                <GroupPicker
                  label="Upstream group core asks"
                  help={`Only a group of DNS over TLS or DNS over HTTPS upstreams, at most ${MAX_ASKED_MEMBERS} of them, is taken: core never sends these names in clear. A change to the group's upstreams reaches core's lookups at once.`}
                  purpose={`Core looks up the servers of feeds and lookup providers through it. Only groups of DNS over TLS or DNS over HTTPS upstreams, at most ${MAX_ASKED_MEMBERS}, are offered.`}
                  field={{ id, error: null }}
                  value={group || null}
                  onChange={(g) => api.set("resolver", { group: g ?? "" } satisfies ResolverGroup)}
                  problem={encryptedGroupProblem}
                />
              )}
            </div>
          )}
        </Setting>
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
