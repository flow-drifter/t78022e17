import * as React from "react";
import { Link } from "@tanstack/react-router";
import { Trash2Icon } from "lucide-react";
import type { usePageDraftGuard } from "@/components/patterns/drafts";
import { Field } from "@/components/patterns/field";
import { FormSection, When, type SectionNote } from "@/components/patterns/form";
import { FormShell, useFormState, type FormApi } from "@/components/patterns/form-shell";
import { ConfirmImpact, ImpactNote, type Consumer } from "@/components/patterns/impact";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { IdSelect } from "@/components/patterns/select";
import { SettingField, type Provenance } from "@/components/patterns/setting-field";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { client, unwrap } from "@/api/http";
import { edgeDef, saveEdge, useEdgeInterfaceCheck, useEdgeMutation, useEntities, useSettings } from "@/api/queries";
import type { EdgeDef, EdgeStatusView, EdgeView, ListenerDef, NetworkRef } from "@/api/types";
import { schemaDefault } from "@/lib/provenance";
import { FW_MODE, PLATFORM, label, options } from "@/lib/terms";
import { endFollow, followEffects } from "@/features/rollout/follow";
import { followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { Choice } from "@/features/network/choice";
import { inventorySignature } from "@/features/network/freshness";
import { SettingsInterfaceCheck } from "@/features/network/interface-inventory";
import { InterfacePicker, type InterfaceSource } from "@/features/network/interface-picker";
import { inventoryOf, isInterfaceName } from "@/features/network/inventory";
import { UnitInput, rangeText, wholeNumber } from "@/features/network/unit-input";
import { NetworkPicker } from "@/features/networks/network-picker";
import { KEY_RE, overlayDefault, verdictTotal } from "./facts";
import { edgeFollowKey } from "./search";

type Platform = NonNullable<EdgeView["platform"]>;
type FwMode = "enforce" | "monitor" | "off";
const MAX_INTERFACES_PER_SETTING = 64; // picket_api::edge_limits::FIREWALL_INTERFACES
const TOO_MANY_INTERFACES = `Choose at most ${MAX_INTERFACES_PER_SETTING} interfaces.`;

/** A number setting: its range as core checks it, and its unit. Keyed by core's field path. */
const NUMBERS = {
  bundle_budget_mib: { min: 16, max: 65_536, unit: "MiB" },
  verdict_budget_mib: { min: 1, max: 4096, unit: "MiB" },
  "firewall.ack_wait_ms": { min: 0, max: 2000, unit: "ms" },
  "cache.size_mib": { min: 1, max: 1024, unit: "MiB" },
  "cache.stale_ttl_s": { min: 1, max: 3600, unit: "seconds" },
  "cache.stale_max_s": { min: 0, max: 604_800, unit: "seconds" },
  "cache.prefetch_min_hits": { min: 1, max: 1_000_000, unit: "uses" },
  "logging.spool_after_s": { min: 1, max: 3600, unit: "seconds" },
  "logging.spool_max_mib": { min: 1, max: 1_048_576, unit: "MiB" },
  "logging.batch_max": { min: 1, max: 1000, unit: "records" },
  "limits.client_qps": { min: 1, max: 100_000, unit: "queries a second" },
  "limits.client_inflight": { min: 1, max: 4096, unit: "queries" },
  "limits.max_rrset_records": { min: 0, max: 1024, unit: "records" },
} as const;
type NumberField = keyof typeof NUMBERS;
const NUMBER_FIELDS = Object.keys(NUMBERS) as NumberField[];

/** The form's values: numbers as typed, keyed by the path core names a problem by. */
type EdgeValues = Record<NumberField, string> & {
  name: string;
  key: string;
  platform: Platform;
  auto_update: boolean;
  "logging.query_waterfall": boolean;
  /** Empty: the platform's own default. */
  overlay_budget_mib: string;
  "firewall.interfaces": { name: string; mode: FwMode }[];
  /** References to networks (decision record 0220, "Networks"). */
  "firewall.always_reachable": NetworkRef[];
  "firewall.exempt_sources": NetworkRef[];
  redirect: boolean;
  "unifi.redirect.interfaces": string[];
  redirect_ipv6: boolean;
  /** Empty: no limit beyond the SSD's free space. */
  "logging.ssd_spool_max_mib": string;
};

const LABELS: Record<string, string> = {
  name: "Name",
  key: "Key fingerprint",
  platform: "Platform",
  auto_update: "Software updates",
  bundle_budget_mib: "Memory for bundles",
  overlay_budget_mib: "Memory for recent changes",
  verdict_budget_mib: "Memory planned for lookup verdicts",
  "firewall.interfaces": "Networks the destination firewall covers",
  "firewall.always_reachable": "Destinations always reachable",
  "firewall.exempt_sources": "Devices the firewall does not check",
  "firewall.ack_wait_ms": "Wait for the firewall before answering",
  "unifi.redirect": "Port-53 redirect check",
  "unifi.redirect.interfaces": "Networks the redirect covers",
  cache: "Answer cache",
  "cache.size_mib": "Answer cache size",
  "cache.stale_ttl_s": "Lifetime of an expired answer given to a device",
  "cache.stale_max_s": "Keep expired answers for",
  "cache.prefetch_min_hits": "Refresh ahead after",
  logging: "Query log delivery",
  "logging.spool_after_s": "Write to disk after",
  "logging.spool_max_mib": "Disk space for waiting log records",
  "logging.ssd_spool_max_mib": "SSD space for waiting log records",
  "logging.batch_max": "Records sent at once",
  limits: "Limits per device",
  "limits.client_qps": "Queries a second per device",
  "limits.client_inflight": "Queries in progress per device",
  "limits.max_rrset_records": "Records in one answer set",
};

const num = (path: NumberField, v: unknown): string => {
  if (typeof v === "number") return String(v);
  const d = schemaDefault("EdgeDef", path);
  return typeof d === "number" || typeof d === "string" ? String(d) : "";
};

function valuesOf(e: EdgeView): EdgeValues {
  return {
    name: e.name ?? "",
    key: e.key ?? "",
    platform: e.platform ?? "unifi",
    auto_update: e.auto_update ?? true,
    "logging.query_waterfall": e.logging?.query_waterfall ?? false,
    bundle_budget_mib: num("bundle_budget_mib", e.bundle_budget_mib),
    overlay_budget_mib: typeof e.overlay_budget_mib === "number" ? String(e.overlay_budget_mib) : "",
    verdict_budget_mib: num("verdict_budget_mib", e.verdict_budget_mib),
    "firewall.interfaces": (e.firewall?.interfaces ?? []).map((i) => ({ name: i.name ?? "", mode: i.mode ?? "monitor" })),
    "firewall.always_reachable": (e.firewall?.always_reachable ?? []).map((r) => ({ network: r.network })),
    "firewall.exempt_sources": (e.firewall?.exempt_sources ?? []).map((r) => ({ network: r.network })),
    "firewall.ack_wait_ms": num("firewall.ack_wait_ms", e.firewall?.ack_wait_ms),
    redirect: !!e.unifi?.redirect,
    "unifi.redirect.interfaces": e.unifi?.redirect?.interfaces ?? [],
    redirect_ipv6: e.unifi?.redirect?.ipv6 ?? true,
    "cache.size_mib": num("cache.size_mib", e.cache?.size_mib),
    "cache.stale_ttl_s": num("cache.stale_ttl_s", e.cache?.stale_ttl_s),
    "cache.stale_max_s": num("cache.stale_max_s", e.cache?.stale_max_s),
    "cache.prefetch_min_hits": num("cache.prefetch_min_hits", e.cache?.prefetch_min_hits),
    "logging.spool_after_s": num("logging.spool_after_s", e.logging?.spool_after_s),
    "logging.spool_max_mib": num("logging.spool_max_mib", e.logging?.spool_max_mib),
    "logging.ssd_spool_max_mib": typeof e.logging?.ssd_spool_max_mib === "number" ? String(e.logging.ssd_spool_max_mib) : "",
    "logging.batch_max": num("logging.batch_max", e.logging?.batch_max),
    "limits.client_qps": num("limits.client_qps", e.limits?.client_qps),
    "limits.client_inflight": num("limits.client_inflight", e.limits?.client_inflight),
    "limits.max_rrset_records": num("limits.max_rrset_records", e.limits?.max_rrset_records),
  };
}

/** The plain-DNS listeners on an edge whose accepted networks cover every redirected interface. */
export function redirectCovered(edge: string, interfaces: string[], listeners: ListenerDef[]): boolean {
  return listeners.some((l) => l.proto === "dns" && (l.edges ?? []).includes(edge) && interfaces.every((i) => (l.interfaces ?? []).includes(i)));
}

/** The form's own checks, by core's field paths (config/validate.rs `edge_rules`). */
export function validateEdge(v: EdgeValues, edge: string, listeners: ListenerDef[] | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (v.name.trim() === "") out.name = "Give the edge a name.";
  if (!KEY_RE.test(v.key.trim())) out.key = "Not a key fingerprint: SHA256: followed by 43 letters, digits, + or /.";
  for (const f of NUMBER_FIELDS) {
    const r = NUMBERS[f];
    if (wholeNumber(v[f], r.min, r.max) === null) out[f] = rangeText(r.min, r.max, r.unit);
  }
  if (v.overlay_budget_mib.trim() !== "" && wholeNumber(v.overlay_budget_mib, 1, 4096) === null) out.overlay_budget_mib = `${rangeText(1, 4096, "MiB")} Leave it empty for the platform's default.`;
  if (v["logging.ssd_spool_max_mib"].trim() !== "" && wholeNumber(v["logging.ssd_spool_max_mib"], 1, 1_048_576) === null) out["logging.ssd_spool_max_mib"] = `${rangeText(1, 1_048_576, "MiB")} Leave it empty for no limit.`;
  const names = v["firewall.interfaces"].map((i) => i.name);
  const bad = names.filter((n) => !isInterfaceName(n));
  if (names.length > MAX_INTERFACES_PER_SETTING) out["firewall.interfaces"] = TOO_MANY_INTERFACES;
  else if (bad.length > 0) out["firewall.interfaces"] = `Not an interface name: ${bad.join(", ")}. A name has 1 to 15 characters without spaces, / or :.`;
  else if (new Set(names).size !== names.length) out["firewall.interfaces"] = "An interface is listed twice.";
  if (v.platform === "unifi" && v.redirect) {
    const on = v["unifi.redirect.interfaces"];
    const wrong = on.filter((n) => !isInterfaceName(n));
    if (names.length === 0) out["unifi.redirect"] = "The check is made by the edge's firewall helper, which runs only when the destination firewall covers a network. Add a network above (its mode can be Off), or turn the check off.";
    if (on.length === 0) out["unifi.redirect.interfaces"] = "List the networks whose port-53 traffic the gateway redirects to this edge.";
    else if (on.length > MAX_INTERFACES_PER_SETTING) out["unifi.redirect.interfaces"] = TOO_MANY_INTERFACES;
    else if (wrong.length > 0) out["unifi.redirect.interfaces"] = `Not an interface name: ${wrong.join(", ")}.`;
    else if (listeners && !redirectCovered(edge, on, listeners)) out["unifi.redirect.interfaces"] = "One plain-DNS listener on this edge must accept queries from all of these networks: the redirect sends their port-53 traffic to it. Add them to that listener's networks first.";
  }
  return out;
}

function bodyOf(v: EdgeValues, edge: EdgeView): EdgeDef {
  const def = edgeDef(edge);
  const n = (f: NumberField) => wholeNumber(v[f], NUMBERS[f].min, NUMBERS[f].max) ?? 0;
  return {
    ...def,
    name: v.name.trim(),
    key: v.key.trim(),
    platform: v.platform,
    auto_update: v.auto_update,
    bundle_budget_mib: n("bundle_budget_mib"),
    overlay_budget_mib: v.overlay_budget_mib.trim() === "" ? null : wholeNumber(v.overlay_budget_mib, 1, 4096),
    verdict_budget_mib: n("verdict_budget_mib"),
    firewall: { interfaces: v["firewall.interfaces"], always_reachable: v["firewall.always_reachable"], exempt_sources: v["firewall.exempt_sources"], ack_wait_ms: n("firewall.ack_wait_ms") },
    // The redirect check exists on UniFi only; on another platform it is not sent.
    unifi: { redirect: v.platform === "unifi" && v.redirect ? { interfaces: v["unifi.redirect.interfaces"], ipv6: v.redirect_ipv6 } : null },
    cache: { size_mib: n("cache.size_mib"), stale_ttl_s: n("cache.stale_ttl_s"), stale_max_s: n("cache.stale_max_s"), prefetch_min_hits: n("cache.prefetch_min_hits") },
    logging: {
      ...def.logging,
      query_waterfall: v["logging.query_waterfall"],
      spool_after_s: n("logging.spool_after_s"),
      spool_max_mib: n("logging.spool_max_mib"),
      ssd_spool_max_mib: v["logging.ssd_spool_max_mib"].trim() === "" ? null : wholeNumber(v["logging.ssd_spool_max_mib"], 1, 1_048_576),
      batch_max: n("logging.batch_max"),
    },
    limits: { client_qps: n("limits.client_qps"), client_inflight: n("limits.client_inflight"), max_rrset_records: n("limits.max_rrset_records") },
  };
}

const withUnit = (n: number, unit: string) => `${n.toLocaleString("en-US")} ${unit}`;

/**
 * Where an edge setting's value comes from: the one place the Settings form asks. Core does not
 * say which fields were set by a person (API-NEEDS A-11), so "Default" means "equal to the default
 * core's document states". What the document cannot tell is decided here: the overlay budget's
 * default depends on the platform, and the log retention is managed from Settings.
 */
export function edgeProvenance(path: NumberField | "overlay_budget_mib" | "logging.ssd_spool_max_mib" | "auto_update", text: string, platform: Platform): Provenance | undefined {
  if (path === "overlay_budget_mib") {
    return text.trim() === "" ? { source: "default" } : { source: "override", inherited: withUnit(overlayDefault(platform), "MiB"), inheritedFrom: `The ${label(PLATFORM, platform)} default` };
  }
  if (path === "logging.ssd_spool_max_mib") return text.trim() === "" ? { source: "default" } : { source: "override", inherited: "no limit beyond the SSD's free space" };
  if (path === "auto_update") return text === "true" ? { source: "default" } : { source: "override", inherited: "on" };
  const d = schemaDefault("EdgeDef", path);
  if (typeof d !== "number") return undefined;
  return text.trim() === String(d) ? { source: "default" } : { source: "override", inherited: withUnit(d, NUMBERS[path].unit) };
}

function NumberSetting({ form, name, help, platform }: { form: FormApi<EdgeValues>; name: NumberField; help: React.ReactNode; platform: Platform }) {
  const d = schemaDefault("EdgeDef", name);
  const fallback = typeof d === "number" || typeof d === "string" ? String(d) : "";
  return (
    <SettingField label={LABELS[name] ?? name} help={help} provenance={edgeProvenance(name, form.values[name], platform)} onReset={() => form.set(name, fallback)} {...form.field(name)}>
      {(control) => <UnitInput {...control} value={form.values[name]} onChange={(x) => form.set(name, x)} unit={NUMBERS[name].unit} />}
    </SettingField>
  );
}

/** A problem core names for a group of settings as a whole (`cache`, `logging`, `limits`). */
function GroupError({ form, name }: { form: FormApi<EdgeValues>; name: string }) {
  const error = form.errors[name];
  if (!error) return null;
  return (
    <p role="alert" id={form.field(name).id} tabIndex={-1} className="text-small text-critical-foreground">
      {error}
    </p>
  );
}

/** The settings of a section that are not at their default, for its collapsed summary. */
function changed(v: EdgeValues, fields: (NumberField | "overlay_budget_mib" | "logging.ssd_spool_max_mib")[], platform: Platform): SectionNote[] {
  return fields.filter((f) => edgeProvenance(f, v[f], platform)?.source === "override").map((f) => ({ label: LABELS[f] ?? f, value: Object.hasOwn(NUMBERS, f) ? withUnit(Number(v[f]) || 0, NUMBERS[f as NumberField].unit) : `${v[f]} MiB` }));
}

const errorsIn = (form: FormApi<EdgeValues>, prefix: string) => Object.keys(form.errors).filter((k) => k === prefix || k.startsWith(`${prefix}.`)).length;

/** Check both interface settings together, then show each picker its own result. */
function useSettingsInterfaceCheck(id: string, v: EdgeValues, firewallNames: string[], status: EdgeStatusView | undefined, enabled: boolean) {
  const redirectNames = v.platform === "unifi" && v.redirect ? v["unifi.redirect.interfaces"] : [];
  const checkable = [firewallNames, redirectNames].filter((names) => names.length <= MAX_INTERFACES_PER_SETTING).flat();
  const check = useEdgeInterfaceCheck(id, checkable, inventorySignature(status), enabled);
  const inventory = inventoryOf(status);
  const checkNames = (names: string[]) => {
    if (names.length > MAX_INTERFACES_PER_SETTING) return <p className="text-small text-attention-foreground">{TOO_MANY_INTERFACES}</p>;
    return <SettingsInterfaceCheck check={check} names={names} reportState={inventory.state} />;
  };
  return { inventory, checkNames };
}

function edgeImpact(v: EdgeValues, edge: EdgeView) {
  const fw = v["firewall.interfaces"];
  const enforcing = fw.filter((i) => i.mode === "enforce").map((i) => i.name);
  return [
    v.key.trim() !== (edge.key ?? "") && "The machine that holds the old key can no longer connect as this edge; the one that holds the new key can.",
    v.platform !== edge.platform && `The platform changes to ${label(PLATFORM, v.platform)}: ${v.platform === "unifi" ? "the UniFi options apply" : "the UniFi options no longer apply, and the port-53 redirect check is removed"}.`,
    enforcing.length > 0 && `On ${enforcing.join(", ")} devices whose profile uses the destination firewall can connect only to addresses a DNS answer gave them.`,
    fw.length === 0 && (edge.firewall?.interfaces ?? []).length > 0 && "The destination firewall is no longer in effect on any network of this edge.",
    "The edge gets the change with its next configuration; an offline edge follows when it reconnects. This page then shows whether it applied it.",
  ];
}

/**
 * An edge's settings: who it is, what its destination firewall covers, and its budgets and
 * limits. Sections for UniFi are shown on UniFi only. Saving is followed to the edge with the
 * shared rollout chain; deleting says which listeners lose this edge.
 */
export function EdgeSettings({ edge, status, statusLoading, active, guard, onDeleted }: Readonly<{ edge: EdgeView; status: EdgeStatusView | undefined; statusLoading?: boolean; active: boolean; guard: ReturnType<typeof usePageDraftGuard>; onDeleted: () => void }>) {
  const id = edge.id ?? "";
  const listeners = useEntities("listeners");
  const profiles = useEntities("profiles");
  const providers = useEntities("lookup-providers");
  const settings = useSettings();
  const statuses = useEdgeStatuses();
  const save = useEdgeMutation(({ body, base }: { body: EdgeDef; base?: EdgeView }) => saveEdge(id, body, base));
  const remove = useEdgeMutation(() => unwrap(client.DELETE("/api/ui/v1/edges/{id}", { params: { path: { id } } })), { removes: true });
  const out = useOutcome();
  const [deleting, setDeleting] = React.useState(false);
  const start = React.useMemo(() => valuesOf(edge), [edge]);
  const form = useFormState<EdgeValues, EdgeView>({
    initial: start,
    // The edge the draft was started from: a save checks that its settings are still the ones
    // core has (its status and listeners change by themselves and are not compared), so a change
    // made elsewhere is asked about instead of written over.
    source: edge,
    validate: (v) => validateEdge(v, id, listeners.data),
    save: async (v, { overwrite, base }) => {
      const key = edgeFollowKey(id);
      const followId = followConfigChange(key, "Edge settings saved", statuses);
      try {
        const outcome = await save.mutateAsync({ body: bodyOf(v, edge), base: overwrite ? undefined : base });
        followEffects(key, (outcome as { effects?: Parameters<typeof followEffects>[1] }).effects, followId);
      } catch (e) {
        endFollow(key, followId);
        throw e;
      }
    },
  });
  const v = form.values;
  const unifi = v.platform === "unifi";
  const fw = v["firewall.interfaces"];
  const firewallNames = fw.map((i) => i.name);
  const { inventory, checkNames } = useSettingsInterfaceCheck(id, v, firewallNames, status, active && !statusLoading);
  const source: InterfaceSource[] = [{ edge: id, name: edge.name || id, inventory, loading: statusLoading, online: status ? status.online : (edge.status?.online ?? null) }];
  // Names the configuration already uses on this edge: offered while typing, not a report.
  const mine = (listeners.data ?? []).filter((l) => (l.edges ?? []).includes(id));
  const known = [...new Set([...mine.flatMap((l) => l.interfaces ?? []), ...fw.map((i) => i.name)])];
  const total = verdictTotal(profiles.data, providers.data);
  const budget = wholeNumber(v.verdict_budget_mib, 1, 4096);
  const over = total !== null && budget !== null && total > budget;
  const retention = settings.data?.settings.retention?.query_logs;
  const assigned: Consumer[] = mine.map((l) => ({
    kind: "Listener",
    label: l.name || l.id || "",
    to: "/listeners/$listenerId" as const,
    params: { listenerId: l.id ?? "" },
    effect: (l.edges ?? []).length === 1 ? "no edge runs it afterwards" : "stays on its other edges",
  }));
  const setFw = (names: string[]) =>
    form.set(
      "firewall.interfaces",
      names.map((n) => fw.find((i) => i.name === n) ?? { name: n, mode: "monitor" }),
    );
  const budgetNotes = changed(v, ["bundle_budget_mib", "overlay_budget_mib", "verdict_budget_mib"], v.platform);
  const cacheNotes = changed(v, ["cache.size_mib", "cache.stale_ttl_s", "cache.stale_max_s", "cache.prefetch_min_hits"], v.platform);
  const limitNotes = changed(v, ["limits.client_qps", "limits.client_inflight", "limits.max_rrset_records"], v.platform);
  const logNotes = changed(v, ["logging.spool_after_s", "logging.spool_max_mib", "logging.ssd_spool_max_mib", "logging.batch_max"], v.platform);
  if (v["logging.query_waterfall"]) logNotes.push({ label: "Request waterfalls", value: "On" });
  return (
    <>
      <FormShell
        form={form}
        label="Edge settings"
        labels={LABELS}
        saveLabel="Save settings"
        guard={guard}
        actions={
          <Button type="button" variant="outline" className="text-critical-foreground" onClick={() => setDeleting(true)} disabled={out.busy}>
            <Trash2Icon /> Delete edge
          </Button>
        }
      >
        <FormSection title="The edge">
          <Field label="Name" required help="How the edge is shown in lists, alerts and the query log's scope." {...form.field("name")}>
            {(control) => <Input {...control} value={v.name} onChange={(e) => form.set("name", e.target.value)} autoComplete="off" className="max-w-md" />}
          </Field>
          <Choice<Platform>
            legend="Platform"
            help="What the edge runs on. It decides which settings apply and some defaults."
            options={[
              { value: "unifi", label: label(PLATFORM, "unifi"), help: "A UniFi gateway. Adds the check of the gateway's port-53 redirect." },
              { value: "debian", label: label(PLATFORM, "debian"), help: "A Debian server or virtual machine." },
            ]}
            value={v.platform}
            onChange={(p) => form.set("platform", p)}
            field={form.field("platform")}
          />
          {status?.hello?.platform && status.hello.platform !== v.platform && (
            <p role="status" className="text-small text-attention-foreground">
              The edge itself reports the platform <SafeText mono>{status.hello.platform}</SafeText>.
            </p>
          )}
          <SettingField
            label="Software updates"
            help="Whether the edge installs a new Picket release by itself when core offers one. When off, the update waits for the Install button on this page."
            provenance={edgeProvenance("auto_update", String(v.auto_update), v.platform)}
            onReset={() => form.set("auto_update", true)}
            {...form.field("auto_update")}
          >
            {(control) => (
              <span className="flex items-center gap-2 text-body">
                <Checkbox {...control} checked={v.auto_update} onCheckedChange={(c) => form.set("auto_update", c === true)} />
                <span aria-hidden>{v.auto_update ? "Installed automatically" : "Wait for me"}</span>
              </span>
            )}
          </SettingField>
        </FormSection>

        <FormSection
          title="Destination firewall"
          description="On the networks listed here the edge lets a device connect only to addresses a DNS answer gave it, for profiles that use the destination firewall. With no network listed the edge runs without its firewall helper."
        >
          <Field
            label={LABELS["firewall.interfaces"]}
            help="The interfaces of those networks on the edge, for example br0. Each has its own mode below."
            {...form.field("firewall.interfaces")}
          >
            {(control) => <InterfacePicker selectionCheck={checkNames(firewallNames)} value={firewallNames} onChange={setFw} sources={source} suggestions={known} control={control} />}
          </Field>
          {fw.length > 0 && (
            <fieldset className="grid gap-1.5">
              <legend className="mb-1.5 text-body font-medium">Mode of each network</legend>
              <ul className="divide-y rounded-md border">
                {fw.map((i) => (
                  <li key={i.name} className="flex flex-wrap items-center gap-x-3 gap-y-1.5 px-3 py-2">
                    <label htmlFor={`${form.field("firewall.interfaces").id}-mode-${i.name}`} className="min-w-24 text-body">
                      <Mono>{i.name}</Mono>
                    </label>
                    <IdSelect
                      id={`${form.field("firewall.interfaces").id}-mode-${i.name}`}
                      value={i.mode}
                      onChange={(m) => form.set("firewall.interfaces", fw.map((x) => (x.name === i.name ? { ...x, mode: (m ?? "monitor") as FwMode } : x)))}
                      options={options(FW_MODE).map((o) => ({ value: o.value, label: o.label }))}
                      className="w-40"
                    />
                    <span className="text-small text-muted-foreground">{FW_MODE[i.mode]?.help ?? "The firewall does nothing on this network."}</span>
                  </li>
                ))}
              </ul>
            </fieldset>
          )}
          <Field label={LABELS["firewall.always_reachable"]} help="Networks every device may reach without a DNS answer, such as a local server reached by address." {...form.field("firewall.always_reachable")}>
            {(control) => (
              <NetworkPicker
                {...control}
                addressOnly
                label={LABELS["firewall.always_reachable"]}
                title="Destinations always reachable"
                purpose="Devices may connect to the addresses of these networks without a DNS answer opening the firewall for them."
                value={v["firewall.always_reachable"]}
                onChange={(x) => form.set("firewall.always_reachable", x as NetworkRef[])}
              />
            )}
          </Field>
          <Field label={LABELS["firewall.exempt_sources"]} help="Networks whose devices' connections the destination firewall lets through unchecked. Their DNS queries are still filtered. The edge matches them by address, so client entries are not offered here." {...form.field("firewall.exempt_sources")}>
            {(control) => (
              <NetworkPicker
                {...control}
                addressOnly
                label={LABELS["firewall.exempt_sources"]}
                title="Devices the firewall does not check"
                purpose="Connections from devices on these networks pass the destination firewall unchecked. Their DNS queries are still filtered."
                value={v["firewall.exempt_sources"]}
                onChange={(x) => form.set("firewall.exempt_sources", x as NetworkRef[])}
              />
            )}
          </Field>
          <NumberSetting
            form={form}
            name="firewall.ack_wait_ms"
            platform={v.platform}
            help="How long an answer waits for the firewall to let its addresses through before it is sent anyway. Longer avoids a first connection that fails; shorter keeps answers fast when the firewall is slow."
          />
        </FormSection>

        <When applies={unifi}>
          <FormSection title="Port-53 redirect check" description="A UniFi gateway can send every device's plain DNS traffic to this edge, whatever DNS server the device was told to use. Picket does not make that rule; it checks that the rule is there and reports when it is missing.">
            <div className="grid gap-1.5">
              <div className="flex items-start gap-2.5">
                <Checkbox id={form.field("unifi.redirect").id} checked={v.redirect} onCheckedChange={(c) => form.set("redirect", c === true)} aria-describedby={form.errors["unifi.redirect"] ? `${form.field("unifi.redirect").id}-error` : undefined} className="mt-0.5" />
                <label htmlFor={form.field("unifi.redirect").id} className="text-body">
                  Check that the gateway redirects port 53 to this edge
                </label>
              </div>
              {form.errors["unifi.redirect"] && (
                <p id={`${form.field("unifi.redirect").id}-error`} role="alert" className="text-small text-critical-foreground">
                  {form.errors["unifi.redirect"]}
                </p>
              )}
            </div>
            <When applies={v.redirect}>
              <Field
                label={LABELS["unifi.redirect.interfaces"]}
                required
                help="The interfaces whose port-53 traffic the gateway redirects. One plain-DNS listener on this edge must accept queries from all of them."
                {...form.field("unifi.redirect.interfaces")}
              >
                {(control) => <InterfacePicker selectionCheck={checkNames(v["unifi.redirect.interfaces"])} value={v["unifi.redirect.interfaces"]} onChange={(x) => form.set("unifi.redirect.interfaces", x)} sources={source} suggestions={known} control={control} />}
              </Field>
              <div className="flex items-start gap-2.5">
                <Checkbox id={`${form.field("unifi.redirect").id}-ipv6`} checked={v.redirect_ipv6} onCheckedChange={(c) => form.set("redirect_ipv6", c === true)} aria-describedby={`${form.field("unifi.redirect").id}-ipv6-help`} className="mt-0.5" />
                <div>
                  <label htmlFor={`${form.field("unifi.redirect").id}-ipv6`} className="text-body">
                    The redirect covers IPv6 too
                  </label>
                  <p id={`${form.field("unifi.redirect").id}-ipv6-help`} className="text-small text-muted-foreground">
                    When off, the edge rejects plain DNS over IPv6 on these networks, so devices fall back to IPv4 and are filtered.
                  </p>
                </div>
              </div>
            </When>
          </FormSection>
        </When>

        <FormSection title="Memory" advanced description="How much of the edge's memory Picket's data may take." notes={budgetNotes} errors={errorsIn(form, "bundle_budget_mib") + errorsIn(form, "overlay_budget_mib") + errorsIn(form, "verdict_budget_mib")} warning={over ? `Lookup providers checked before answering may take ${total} MiB, above the ${budget} MiB planned here.` : null}>
          <NumberSetting form={form} name="bundle_budget_mib" platform={v.platform} help="The most memory the edge uses for the bundles it holds in memory. A bundle version that would pass it is not applied on this edge: the edge keeps the version it had and reports the failure." />
          <SettingField
            label={LABELS.overlay_budget_mib ?? "Overlay budget"}
            help="The most memory for what changed in bundles and lookup verdicts since their last full version."
            provenance={edgeProvenance("overlay_budget_mib", v.overlay_budget_mib, v.platform)}
            onReset={() => form.set("overlay_budget_mib", "")}
            effective={v.overlay_budget_mib.trim() === "" ? `${overlayDefault(v.platform)} MiB, the default on ${label(PLATFORM, v.platform)}.` : undefined}
            {...form.field("overlay_budget_mib")}
          >
            {(control) => <UnitInput {...control} value={v.overlay_budget_mib} onChange={(x) => form.set("overlay_budget_mib", x)} unit="MiB" placeholder={String(overlayDefault(v.platform))} />}
          </SettingField>
          <NumberSetting
            form={form}
            name="verdict_budget_mib"
            platform={v.platform}
            help={
              <>
                The memory planned for cached verdicts of lookup providers that are checked before answering. It limits nothing by itself: Picket warns when those providers together are allowed more.{" "}
                {total === null ? "Their total is being read." : `They are allowed ${total} MiB in total now.`}
              </>
            }
          />
          {over && (
            <p role="status" className="text-small text-attention-foreground">
              The lookup providers checked before answering may take {total} MiB, above the {budget} MiB planned here. Raise this, or lower a provider&apos;s cache size.
            </p>
          )}
        </FormSection>

        <FormSection title="Answer cache" advanced description="The answers the edge keeps to answer repeated queries without asking an upstream." notes={cacheNotes} errors={errorsIn(form, "cache")}>
          <GroupError form={form} name="cache" />
          <NumberSetting form={form} name="cache.size_mib" platform={v.platform} help="Memory for cached answers. When it is full the least used answers make room." />
          <NumberSetting form={form} name="cache.stale_max_s" platform={v.platform} help="How long an answer is kept after it expired, to be used when every upstream fails or when a group serves expired answers while refreshing." />
          <NumberSetting form={form} name="cache.stale_ttl_s" platform={v.platform} help="The lifetime a device is told for an expired answer, so it asks again soon." />
          <NumberSetting form={form} name="cache.prefetch_min_hits" platform={v.platform} help="An answer used at least this often shortly before it expires is refreshed in the background, so the next query does not wait." />
        </FormSection>

        <FormSection title="Limits per device" advanced description="What one device may ask of the edge. A query over a limit is refused and not logged." notes={limitNotes} errors={errorsIn(form, "limits")}>
          <GroupError form={form} name="limits" />
          <NumberSetting form={form} name="limits.client_qps" platform={v.platform} help="Sustained queries a second from one device. Short bursts, as when a page loads, are let through." />
          <NumberSetting form={form} name="limits.client_inflight" platform={v.platform} help="Queries of one device that may be waiting for an answer at the same time." />
          <NumberSetting form={form} name="limits.max_rrset_records" platform={v.platform} help="The most records of one name and type the edge accepts from an upstream. A larger answer is refused and the device gets a failure. 0 means no limit of its own." />
        </FormSection>

        <FormSection title="Query log delivery" advanced description="How the edge sends its query log to core, and how much it keeps while core cannot be reached." notes={logNotes} errors={errorsIn(form, "logging")}>
          <GroupError form={form} name="logging" />
          <SettingField label="Record request waterfalls" help="Keep operation timings with each query its profile logs. This increases log size." {...form.field("logging.query_waterfall")}>
            {(control) => <Checkbox {...control} checked={v["logging.query_waterfall"]} onCheckedChange={(c) => form.set("logging.query_waterfall", c === true)} />}
          </SettingField>
          <SettingField
            label="Keep waiting records for"
            help="How long the edge keeps log records core has not taken yet."
            provenance={{ source: "managed", reason: "Follows the query log retention in Settings; it cannot be set per edge." }}
            effective={
              <>
                {edge.logging?.retention_h ?? 72} hours{retention ? `, from the query log retention of ${retention}` : ""}.{" "}
                <Link to="/settings" search={{ tab: "retention" }} className="underline underline-offset-2">
                  Retention settings
                </Link>
              </>
            }
          />
          <NumberSetting form={form} name="logging.spool_after_s" platform={v.platform} help="When core has not taken a batch for this long, the edge writes the waiting records to disk and keeps them there until core takes them." />
          <NumberSetting form={form} name="logging.spool_max_mib" platform={v.platform} help="Disk space for those records in the edge's data folder. When it is full the oldest records are dropped and the query log has a gap." />
          <SettingField
            label={LABELS["logging.ssd_spool_max_mib"] ?? "SSD space for waiting log records"}
            help="The same on the edge's SSD, where it has one."
            provenance={edgeProvenance("logging.ssd_spool_max_mib", v["logging.ssd_spool_max_mib"], v.platform)}
            onReset={() => form.set("logging.ssd_spool_max_mib", "")}
            effective={v["logging.ssd_spool_max_mib"].trim() === "" ? "No limit beyond the SSD's free space." : undefined}
            {...form.field("logging.ssd_spool_max_mib")}
          >
            {(control) => <UnitInput {...control} value={v["logging.ssd_spool_max_mib"]} onChange={(x) => form.set("logging.ssd_spool_max_mib", x)} unit="MiB" placeholder="No limit" />}
          </SettingField>
          <NumberSetting form={form} name="logging.batch_max" platform={v.platform} help="The most log records sent to core in one request." />
        </FormSection>

        <FormSection title="Replace the key" advanced description="For a reinstalled machine that has a new key." notes={v.key !== (edge.key ?? "") ? [{ label: "Key fingerprint", value: "changed" }] : []} errors={errorsIn(form, "key")}>
          <Field
            label="Key fingerprint"
            required
            help={
              <>
                What <Mono>picket-edge key</Mono> prints on the machine. Core accepts only the machine that holds this key as this edge.
              </>
            }
            {...form.field("key")}
          >
            {(control) => <Input {...control} value={v.key} onChange={(e) => form.set("key", e.target.value)} autoComplete="off" spellCheck={false} className="max-w-xl font-mono" />}
          </Field>
        </FormSection>

        <ImpactNote lines={edgeImpact(v, edge)} />
      </FormShell>
      <OutcomeNote outcome={out.outcome} onDismiss={out.clear} />
      <ConfirmImpact
        open={deleting}
        onOpenChange={setDeleting}
        title={`Delete the edge ${edge.name || id}?`}
        effect="Core forgets its key, so the machine can no longer connect and gets no more changes. The machine itself is not touched: while picket-edge keeps running there it answers from the last configuration it got. The edge is also removed from every listener that runs on it."
        consumers={listeners.data ? { state: "known", items: assigned } : listeners.error ? { state: "unknown", why: "the listeners could not be read" } : { state: "loading" }}
        none="No listener runs on this edge."
        confirmLabel="Delete edge"
        destructive
        onConfirm={() => {
          void out.run({ doing: "Deleting the edge…", done: "The edge was deleted", failed: "The edge was not deleted" }, () => remove.mutateAsync(undefined)).then((ok) => {
            if (ok === undefined) return;
            guard.allowNext();
            onDeleted();
          });
        }}
      />
    </>
  );
}
