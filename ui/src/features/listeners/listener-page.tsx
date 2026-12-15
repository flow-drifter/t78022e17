import * as React from "react";
import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { usePageDraftGuard } from "@/components/patterns/drafts";
import { Field } from "@/components/patterns/field";
import { FormSection, When } from "@/components/patterns/form";
import { FormShell, useFormState } from "@/components/patterns/form-shell";
import { ImpactNote } from "@/components/patterns/impact";
import { Explain, Facts, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { SettingField } from "@/components/patterns/setting-field";
import { QueryView } from "@/components/patterns/states";
import { StatusText, type Tone } from "@/components/patterns/status";
import { TagInput } from "@/components/patterns/tag-input";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { errorMessage } from "@/api/errors";
import { useDeleteEntity, useEdges, useEntities, useEntity, useListenerCheck, useSaveEntity, useSettings } from "@/api/queries";
import type { EdgeView, ListenerDef } from "@/api/types";
import { schemaProvenance } from "@/lib/provenance";
import { LISTENER_PROTO, label, options } from "@/lib/terms";
import { endFollow, followEffects, type Follow } from "@/features/rollout/follow";
import { ConfigRollout, followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { canonicalIp, isDnsName, isIpAddress, isUnspecified, isZoneItself, joinBind, nameInZones, parsePort, splitBind } from "@/features/network/addresses";
import { Choice } from "@/features/network/choice";
import { CopyValue } from "@/features/network/copy";
import { IdField, idProblem, useNameAndId } from "@/features/network/id-field";
import { useReadAgainWhenSilent, useRecheckOnInventoryChange } from "@/features/network/freshness";
import { AddressChoices, InterfacePicker } from "@/features/network/interface-picker";
import { inventoryOf, isInterfaceName } from "@/features/network/inventory";
import { consumersFrom, listenerUsers } from "@/features/network/references";
import { UnitInput, rangeText, wholeNumber } from "@/features/network/unit-input";
import { UsedBy, useDelete } from "@/features/network/used-by";
import { checkDraftOnEdge, type CheckLine, type CoreFit, type EdgeCheck } from "./checks";
import { ListenerOnEdges, useListenerOnEdges } from "./on-edges";
import { LISTENERS_FOLLOW, listenerFollowKey, type NewListenerSearch } from "./search";

type Proto = NonNullable<ListenerDef["proto"]>;
/** Where it listens: one address, or every address of the edge (IPv4 and IPv6, or IPv4 only). */
type Where = "one" | "all" | "all4";

interface ListenerValues {
  id: string;
  name: string;
  proto: Proto;
  where: Where;
  ip: string;
  /** The every-address spelling as saved or picked (`[0:0:0:0:0:0:0:0]`, `::ffff:0.0.0.0`): sent
   * back as written, since an edge compares its permitted binds as exact text. */
  wild: string;
  port: string;
  edges: string[];
  interfaces: string[];
  ips: string[];
  tls: "managed" | "files";
  managed: string;
  cert_file: string;
  key_file: string;
  api: boolean;
  max_connections: string;
  udp_payload: string;
  idle_timeout_s: string;
}

// Field names follow core's, so a problem core names (`bind`, `tls.managed`, `limits`) lands on its field.
const LABELS = {
  id: "Id",
  name: "Name",
  proto: "Protocol",
  bind: "Address and port",
  edges: "Edges that run it",
  interfaces: "Networks it accepts queries from",
  ips: "IP addresses devices reach it at",
  tls: "Certificate",
  "tls.managed": "TLS name",
  api: "Temporary-allow endpoint",
  limits: "Limits",
  max_connections: "Connections at once",
  udp_payload: "Largest UDP answer",
  idle_timeout_s: "Close an idle connection after",
};

// Core names a problem by its path; these fields are a part of one, or hold it under another name.
const PATHS: Partial<Record<keyof ListenerValues, string>> = {
  where: "bind",
  ip: "bind",
  port: "bind",
  managed: "tls",
  cert_file: "tls",
  key_file: "tls",
  max_connections: "limits.max_connections",
  udp_payload: "limits.udp_payload",
  idle_timeout_s: "limits.idle_timeout_ms",
};

const DEFAULT_PORT: Record<Proto, string> = { dns: "53", dot: "853", doh: "443" };

/** Where a bind's address listens, as core reads it: `::ffff:0.0.0.0` is every IPv4 address. */
function whereOf(ip: string): Where {
  if (!isUnspecified(ip)) return "one";
  return canonicalIp(ip) === "::" ? "all" : "all4";
}

const valuesOf = (l: ListenerDef | undefined, edge?: string): ListenerValues => {
  const at = l?.bind ? splitBind(l.bind) : null;
  const where: Where = at ? whereOf(at.ip) : "one";
  return {
    id: l?.id ?? "",
    name: l?.name ?? "",
    proto: l?.proto ?? "dns",
    where: l ? where : "one",
    ip: at && where === "one" ? at.ip : "",
    wild: at && where !== "one" ? at.ip : "",
    port: at?.port ?? DEFAULT_PORT[l?.proto ?? "dns"],
    edges: l?.edges ?? (edge ? [edge] : []),
    interfaces: l?.interfaces ?? [],
    ips: l?.ips ?? [],
    tls: l?.tls?.cert_file || l?.tls?.key_file ? "files" : "managed",
    managed: l?.tls?.managed ?? "",
    cert_file: l?.tls?.cert_file ?? "",
    key_file: l?.tls?.key_file ?? "",
    api: l?.api ?? false,
    max_connections: String(l?.limits?.max_connections ?? 512),
    udp_payload: String(l?.limits?.udp_payload ?? 1232),
    idle_timeout_s: String((l?.limits?.idle_timeout_ms ?? 10_000) / 1000),
  };
};

/** The listener's address from the form's parts: every address in the spelling saved or picked, while it still means that choice. */
export function bindOf(v: Pick<ListenerValues, "where" | "ip" | "wild" | "port">): string {
  const port = v.port.trim();
  if (v.where !== "one" && v.wild !== "" && whereOf(v.wild) === v.where) return joinBind(v.wild, port);
  return v.where === "all" ? `[::]:${port}` : v.where === "all4" ? `0.0.0.0:${port}` : joinBind(v.ip.trim(), port);
}

function idleMs(text: string): number | null {
  const t = text.trim();
  if (!/^\d{1,5}(\.\d{1,3})?$/.test(t)) return null;
  const ms = Math.round(Number(t) * 1000);
  return ms >= 1000 && ms <= 600_000 ? ms : null;
}

function deviceIpHelp(v: ListenerValues): string {
  if (v.proto === "dns") return "For plain DNS, only the first IP address is used. It is shown as the DNS server to set on devices.";
  if (v.tls === "managed") return "Set the hostname under Certificate → TLS name. The edge answers DNS queries for that name with these IP addresses. The LAN CA includes private IPv4 and unique-local IPv6 addresses in its certificate.";
  return "Enter the IP addresses devices use to connect. Any IP address or hostname used for TLS must already be covered by the certificate files.";
}

function defaultDeviceIps(v: ListenerValues): string | undefined {
  if (v.ips.length > 0) return undefined;
  if (v.where === "one") return "Uses the IP address it listens on.";
  if (v.proto !== "dns" && v.tls === "managed") return "The certificate covers DNS names only.";
  return undefined;
}

function deviceIpProblem(ips: string[]): string | null {
  if (ips.length > 32) return "Enter at most 32 IP addresses.";
  const invalid = ips.filter((entry) => {
    const ip = canonicalIp(entry);
    return ip === null || isUnspecified(ip);
  });
  return invalid.length ? `Enter a specific IP address for each entry. Check ${invalid.join(", ")}.` : null;
}

/** Keep the first spelling and order, including the first IP shown to devices. */
function distinctDeviceIps(entries: string[]): string[] {
  const seen = new Set<string>();
  return entries.filter((entry) => {
    const key = canonicalIp(entry) ?? entry;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** What keeps the address and port from being saved, or null. */
function bindProblem(v: ListenerValues): string | null {
  if (parsePort(v.port) === null) return "The port is a whole number from 1 to 65535.";
  if (v.where !== "one") return null;
  if (!isIpAddress(v.ip.trim())) return "Write the address the listener answers on, such as 192.168.1.1, or choose every address.";
  return isUnspecified(v.ip.trim()) ? "0.0.0.0 and :: mean every address: choose that option instead." : null;
}

/** What keeps the accepted networks from being saved, or null. */
function interfacesProblem(v: ListenerValues): string | null {
  const badNames = v.interfaces.filter((n) => !isInterfaceName(n));
  if (badNames.length > 0) return `Not an interface name: ${badNames.join(", ")}. A name has 1 to 15 characters without spaces, / or :.`;
  if (v.where !== "one" && v.edges.length > 0 && v.interfaces.length === 0) return "A listener on every address must say which networks it accepts queries from, so it is never an open resolver. List their interfaces, for example br0.";
  return null;
}

/** What keeps an encrypted listener's certificate from being saved, or null. */
function tlsProblem(v: ListenerValues, zones: string[] | undefined): string | null {
  if (v.tls === "files") {
    return v.cert_file.trim().startsWith("/") && v.key_file.trim().startsWith("/") ? null : "Give both files as absolute paths on the edge, such as /etc/picket/dns.crt and /etc/picket/dns.key.";
  }
  const n = v.managed.trim().toLowerCase();
  if (n === "") return "Give the name devices use for this listener, such as dns.home.arpa.";
  if (n.startsWith("*.") || !isDnsName(n)) return "Not a DNS name.";
  if (zones && isZoneItself(n, zones)) return `${n} is a LAN CA zone itself: use a name under it, such as dns.${n}.`;
  if (zones && !nameInZones(n, zones)) return `The LAN CA signs names under ${zones.join(", ")} only. Use a name under ${zones.length === 1 ? "it" : "one of them"}, or certificate files.`;
  return null;
}

function validate(v: ListenerValues, isNew: boolean, zones: string[] | undefined, edges: EdgeView[] | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (v.name.trim() === "") out.name = "Give the listener a name.";
  if (isNew) {
    const id = idProblem(v.id);
    if (id) out.id = id;
  }
  const bind = bindProblem(v);
  if (bind) out.bind = bind;
  const gone = edges ? v.edges.filter((id) => !edges.some((e) => e.id === id)) : [];
  if (gone.length > 0) out.edges = `No edge has the id ${gone.join(", ")}: clear it.`;
  const interfaces = interfacesProblem(v);
  if (interfaces) out.interfaces = interfaces;
  const ipProblem = deviceIpProblem(v.ips);
  if (ipProblem) out.ips = ipProblem;
  const tls = v.proto === "dns" ? null : tlsProblem(v, zones);
  if (tls) out.tls = tls;
  if (wholeNumber(v.max_connections, 1, 65_535) === null) out.max_connections = rangeText(1, 65_535);
  if (v.proto === "dns" && wholeNumber(v.udp_payload, 512, 4096) === null) out.udp_payload = rangeText(512, 4096, "bytes");
  if (idleMs(v.idle_timeout_s) === null) out.idle_timeout_s = "From 1 to 600 seconds.";
  return out;
}

function bodyOf(v: ListenerValues, saved: ListenerDef | undefined): ListenerDef {
  return {
    ...(saved ?? {}),
    id: saved?.id ?? v.id,
    name: v.name.trim(),
    proto: v.proto,
    bind: bindOf(v),
    edges: v.edges,
    interfaces: v.interfaces,
    ips: v.ips,
    // What does not apply to the protocol is not sent: plain DNS has no certificate, and only
    // DNS over HTTPS can serve the temporary-allow endpoint.
    tls: v.proto === "dns" ? null : v.tls === "managed" ? { managed: v.managed.trim().toLowerCase() } : { cert_file: v.cert_file.trim(), key_file: v.key_file.trim() },
    api: v.proto === "doh" ? v.api : false,
    // The UDP limit is not shown for an encrypted listener, but core checks it whatever the
    // protocol: one left out of range there is sent as saved, or as the default.
    limits: {
      max_connections: wholeNumber(v.max_connections, 1, 65_535) ?? 512,
      udp_payload: wholeNumber(v.udp_payload, 512, 4096) ?? saved?.limits?.udp_payload ?? 1232,
      idle_timeout_ms: idleMs(v.idle_timeout_s) ?? 10_000,
    },
  };
}

const CHECK_TONE: Record<EdgeCheck["state"], Tone> = { ok: "ok", problem: "critical", partial: "attention", unknown: "attention" };
const CHECK_WORD: Record<EdgeCheck["state"], string> = { ok: "Nothing in the way", problem: "Would not work as it is", partial: "Some of its networks are not here", unknown: "Cannot be fully checked" };
/** How one line of a check reads: its colour and the word before it (never the colour alone). */
const LINE_STYLE: Record<CheckLine["tone"], { className: string; prefix: string }> = {
  problem: { className: "text-critical-foreground", prefix: "Problem: " },
  partial: { className: "text-attention-foreground", prefix: "Partly: " },
  unknown: { className: "text-attention-foreground", prefix: "Not known: " },
  fine: { className: "text-muted-foreground", prefix: "" },
  note: { className: "text-muted-foreground", prefix: "" },
};
/** The word before a line; none where the line already opens with it ("Not known whether …"). */
const linePrefix = (l: CheckLine) => (l.tone === "unknown" && l.text.startsWith("Not known") ? "" : LINE_STYLE[l.tone].prefix);

/**
 * The edges that run the listener, each with what is known about the draft on it (journey 8):
 * a group of checkboxes, each described by its edge's result, which updates politely as the
 * address or the interfaces change.
 */
function EdgeChoices({
  value,
  onChange,
  edges,
  checks,
  field,
  onUseBind,
}: {
  value: string[];
  onChange: (v: string[]) => void;
  /** The edges there are; undefined while they are read. */
  edges: EdgeView[] | undefined;
  checks: Map<string, EdgeCheck>;
  field: { id: string; error: string | null };
  onUseBind: (bind: string) => void;
}) {
  // A chosen edge that is not there (one a link to this form named, since deleted) is listed to
  // be taken out: core refuses a listener that names it.
  const missing = edges ? value.filter((id) => !edges.some((e) => e.id === id)) : [];
  const list = edges ?? [];
  return (
    <fieldset id={field.id} tabIndex={-1} className="grid gap-1.5 outline-none" aria-describedby={`${field.id}-help`}>
      <legend className="mb-1.5 text-body font-medium">Edges that run it</legend>
      <p id={`${field.id}-help`} className="text-small text-muted-foreground">
        Each chosen edge opens the listener on the address above. With none chosen the listener is kept and nothing answers on it.
      </p>
      {list.length === 0 && missing.length === 0 ? (
        <p className="text-body text-muted-foreground">
          No edge is added yet.{" "}
          <Link to="/new/edge" className="underline underline-offset-2">
            Add an edge
          </Link>{" "}
          first; the listener can be saved without one.
        </p>
      ) : (
        <ul className="divide-y rounded-md border">
          {missing.map((id) => {
            const boxId = `${field.id}-${id}`;
            return (
              <li key={id} className="px-3 py-2" data-edge={id} data-missing>
                <div className="flex items-start gap-2.5">
                  <Checkbox id={boxId} checked onCheckedChange={(c) => c !== true && onChange(value.filter((x) => x !== id))} className="mt-0.5" />
                  <label htmlFor={boxId} className="min-w-0 text-body font-medium">
                    <SafeText>{id}</SafeText>
                  </label>
                  <StatusText tone="critical" className="text-small">
                    No such edge
                  </StatusText>
                </div>
              </li>
            );
          })}
          {list.map((e) => {
            const id = e.id ?? "";
            const check = checks.get(id);
            const boxId = `${field.id}-${id}`;
            const on = value.includes(id);
            return (
              <li key={id} className="px-3 py-2" data-edge={id}>
                <div className="flex items-start gap-2.5">
                  <Checkbox id={boxId} checked={on} onCheckedChange={(c) => onChange(c === true ? [...value, id] : value.filter((x) => x !== id))} aria-describedby={on && check ? `${boxId}-check` : undefined} className="mt-0.5" />
                  <label htmlFor={boxId} className="min-w-0 text-body font-medium">
                    <SafeText>{e.name || id}</SafeText>
                  </label>
                  <span className="text-small text-muted-foreground">{e.status?.online ? "online" : "offline"}</span>
                </div>
                {on && check && (
                  <div id={`${boxId}-check`} role="status" aria-live="polite" data-check={check.state} className="mt-1.5 ml-6.5 space-y-1">
                    <StatusText tone={CHECK_TONE[check.state]} className="text-small font-medium">
                      {CHECK_WORD[check.state]}
                    </StatusText>
                    <ul className="space-y-0.5 text-small">
                      {check.lines.map((l) => (
                        <li key={l.code} data-code={l.code} className={LINE_STYLE[l.tone].className}>
                          {linePrefix(l)}
                          <SafeText>{l.text}</SafeText>
                        </li>
                      ))}
                    </ul>
                    {check.permits && check.permits.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-small text-muted-foreground">Use an address it permits:</span>
                        {check.permits.slice(0, 8).map((b) => (
                          <Button key={b} type="button" variant="outline" size="sm" className="font-mono" onClick={() => onUseBind(b)}>
                            {b}
                          </Button>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {field.error && (
        <p role="alert" className="text-small text-critical-foreground">
          {field.error}
        </p>
      )}
    </fieldset>
  );
}

/** A value once it has stood unchanged for `ms`: what is asked of core while a field is typed in. */
function useSettled<T>(value: T, ms: number): T {
  const [settled, setSettled] = React.useState(value);
  React.useEffect(() => {
    const t = setTimeout(() => setSettled(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return settled;
}

function ListenerForm({ saved, startEdge, onSaved, onDeleted }: { saved?: ListenerDef; startEdge?: string; onSaved: (id: string) => void; onDeleted?: () => void }) {
  const edgeList = useEdges();
  const listeners = useEntities("listeners");
  const settings = useSettings();
  const statuses = useEdgeStatuses();
  const save = useSaveEntity("listeners");
  const remove = useDeleteEntity("listeners");
  const guard = usePageDraftGuard();
  const zones = settings.data?.lanca.zones;
  const start = React.useMemo(() => valuesOf(saved, startEdge), [saved, startEdge]);
  const form = useFormState<ListenerValues, ListenerDef | undefined>({
    initial: start,
    source: saved,
    validate: (v) => validate(v, !saved, zones, edgeList.data),
    paths: PATHS,
    save: async (v, { overwrite, base }) => {
      const body = bodyOf(v, saved);
      const key = listenerFollowKey(body.id ?? "");
      const follow = followConfigChange(key, saved ? "Listener saved" : "Listener created", statuses);
      try {
        const outcome = await save.mutateAsync(saved ? { id: saved.id ?? "", body, base: overwrite ? undefined : base } : { body });
        followEffects(key, (outcome as { effects?: NonNullable<Follow["effects"]> }).effects, follow);
      } catch (e) {
        endFollow(key, follow);
        throw e;
      }
      guard.allowNext();
      onSaved(body.id ?? "");
    },
  });
  const v = form.values;
  const names = useNameAndId(form.set);
  const edges = edgeList.data ?? [];
  const bind = bindOf(v);
  const others = listeners.data ?? [];
  const draft = { bind, edges: v.edges, interfaces: v.interfaces };
  // Core checks the draft on its edges once the address, the interfaces and the edges have
  // stood for a moment: not once per keystroke. The edited listener's id keeps core from finding
  // it in its own way; a new one has none saved.
  const wanted = JSON.stringify({ id: saved?.id ?? "", bind, interfaces: v.interfaces, edges: [...v.edges].sort((a, b) => a.localeCompare(b)) });
  const askedText = useSettled(wanted, 300);
  const asked = React.useMemo(() => {
    const raw: unknown = JSON.parse(askedText);
    const o = raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};
    return {
      id: typeof o.id === "string" ? o.id : "",
      bind: typeof o.bind === "string" ? o.bind : "",
      interfaces: Array.isArray(o.interfaces) ? o.interfaces.filter((x): x is string => typeof x === "string") : [],
      edges: Array.isArray(o.edges) ? o.edges.filter((x): x is string => typeof x === "string") : [],
    };
  }, [askedText]);
  // Not asked while a save runs: core would find the listener just created in its own draft's way.
  const fits = useListenerCheck(asked, asked.edges.length > 0 && !form.submitting);
  const settled = askedText === wanted;
  const coreFit = (edge: string): CoreFit => {
    // A failed check keeps saying so while it is read again: the status region is not re-announced each time.
    if (!settled || fits.isPending) return { state: "checking" };
    if (fits.isError) return { state: "failed", reason: errorMessage(fits.error) };
    const fit = fits.data.edges.find((f) => f.edge === edge);
    return fit ? { state: "read", fit } : { state: "failed", reason: "its answer does not name this edge" };
  };
  const checks = new Map(edges.filter((e) => v.edges.includes(e.id ?? "")).map((e) => [e.id ?? "", checkDraftOnEdge(draft, e, statuses.statuses.get(e.id ?? ""), coreFit(e.id ?? ""), others)]));
  const sources = edges
    .filter((e) => v.edges.includes(e.id ?? ""))
    .map((e) => {
      const st = statuses.statuses.get(e.id ?? "");
      return { edge: e.id ?? "", name: e.name || e.id || "", inventory: inventoryOf(st), loading: !statuses.statuses.has(e.id ?? "") && !statuses.unread.includes(e.id ?? ""), online: st ? st.online : (e.status?.online ?? null) };
    });
  // Core's answer and the pickers follow each chosen edge's report while the form is open.
  useRecheckOnInventoryChange(v.edges, statuses.statuses);
  useReadAgainWhenSilent(v.edges.map((e) => statuses.statuses.get(e)));
  // Names the configuration already uses: offered while typing, and not a report from any edge.
  const known = [...new Set([...others.flatMap((l) => l.interfaces ?? []), ...edges.flatMap((e) => (e.firewall?.interfaces ?? []).map((i) => i.name ?? ""))].filter(Boolean))];
  const users = consumersFrom([listeners, edgeList], () => (saved ? listenerUsers(saved, others, edges) : []));
  const assigned = edges.filter((e) => (saved?.edges ?? []).includes(e.id ?? "")).map((e) => e.name || e.id);
  const del = useDelete({
    what: "listener",
    name: saved?.name || saved?.id || "",
    consumers: users,
    effect:
      assigned.length > 0
        ? `It runs on ${assigned.join(", ")}. Devices that send their queries to ${saved?.bind} get no answers from it once ${assigned.length === 1 ? "that edge applies" : "those edges apply"} the change.`
        : "No edge runs it, so no device loses its answers.",
    none: "Nothing in the configuration depends on this listener.",
    run: () => {
      const follow = followConfigChange(LISTENERS_FOLLOW, `Listener ${saved?.name || saved?.id} deleted`, statuses);
      return remove.mutateAsync(saved?.id ?? "").then(
        (outcome) => {
          followEffects(LISTENERS_FOLLOW, outcome.effects, follow);
          return outcome;
        },
        (e: unknown) => {
          endFollow(LISTENERS_FOLLOW, follow);
          throw e;
        },
      );
    },
    onDeleted: () => {
      guard.allowNext();
      onDeleted?.();
    },
  });
  const setProto = (p: Proto) => {
    if (v.port === DEFAULT_PORT[v.proto]) form.set("port", DEFAULT_PORT[p]);
    form.set("proto", p);
  };
  const useBind = (b: string) => {
    const at = splitBind(b);
    if (!at) return;
    form.set("where", whereOf(at.ip));
    form.set("ip", isUnspecified(at.ip) ? "" : at.ip);
    form.set("wild", isUnspecified(at.ip) ? at.ip : "");
    form.set("port", at.port);
  };
  const problems = [...checks.values()].filter((c) => c.state === "problem");
  const partly = [...checks.values()].filter((c) => c.state === "partial");
  const limitNotes = [
    v.max_connections !== "512" && { label: "Connections at once", value: v.max_connections },
    v.udp_payload !== "1232" && { label: "Largest UDP answer", value: `${v.udp_payload} bytes` },
    v.idle_timeout_s !== "10" && { label: "Close an idle connection after", value: `${v.idle_timeout_s} s` },
    v.ips.length > 0 && { label: LABELS.ips, value: v.ips.join(", ") },
  ].filter((n): n is { label: string; value: string } => !!n);
  const ipsField = form.field("ips");
  const ipsError = ipsField.error ?? deviceIpProblem(v.ips);
  const advancedErrors = ["max_connections", "udp_payload", "idle_timeout_s", "limits"].filter((f) => form.field(f).error).length + Number(!!ipsError);
  const bindField = form.field("bind");
  return (
    <>
      <FormShell form={form} label={saved ? "Edit listener" : "New listener"} labels={LABELS} saveLabel={saved ? "Save listener" : "Create listener"} guard={guard} actions={saved && del.button}>
        <FormSection title="What it serves">
          <Field label="Name" required help="How the listener is shown on edges and in problems." {...form.field("name")}>
            {(control) => <Input {...control} value={v.name} onChange={(e) => (saved ? form.set("name", e.target.value) : names.setName(e.target.value))} autoComplete="off" className="max-w-md" />}
          </Field>
          {!saved && <IdField value={v.id} onChange={names.setId} field={form.field("id")} />}
          <Choice legend="Protocol" options={options(LISTENER_PROTO).map((o) => ({ value: o.value as Proto, label: o.label, help: o.help }))} value={v.proto} onChange={setProto} field={form.field("proto")} />
        </FormSection>

        <FormSection title="Where it listens" description="The address and port the edge answers on, and the edges that do so.">
          <Choice<Where>
            legend="Address"
            options={[
              { value: "one", label: "One address", help: "The edge answers on this address only. Point devices at it." },
              { value: "all", label: "Every address of the edge (IPv4 and IPv6)", help: "For an edge with several networks. You list the networks it accepts queries from below, so it is never an open resolver." },
              { value: "all4", label: "Every IPv4 address of the edge", help: "The same, for IPv4 only." },
            ]}
            value={v.where}
            onChange={(w) => form.set("where", w)}
            field={{ id: `${bindField.id}-where`, error: null }}
          />
          <div className="grid max-w-xl gap-4 sm:grid-cols-[minmax(0,1fr)_8rem]">
            <When applies={v.where === "one"}>
              <Field label="IP address" required help="An address the edge has on the network it serves, such as the gateway's own address." id={bindField.id} error={bindField.error}>
                {(control) => <Input {...control} value={v.ip} onChange={(e) => form.set("ip", e.target.value)} autoComplete="off" spellCheck={false} placeholder="192.168.1.1" className="font-mono" />}
              </Field>
            </When>
            <Field label="Port" required id={v.where === "one" ? `${bindField.id}-port` : bindField.id} error={v.where === "one" ? null : bindField.error} help={`Usually ${DEFAULT_PORT[v.proto]} for ${label(LISTENER_PROTO, v.proto)}.`}>
              {(control) => <Input {...control} value={v.port} onChange={(e) => form.set("port", e.target.value)} inputMode="numeric" autoComplete="off" className="max-w-32 font-mono" />}
            </Field>
          </div>
          {v.where === "one" && <AddressChoices sources={sources} value={v.ip} onChoose={(ip) => form.set("ip", ip)} />}
          <p className="text-small text-muted-foreground">
            Sent to the edges as <Mono>{bind}</Mono>. An edge whose own configuration lists permitted addresses compares this text exactly.
          </p>
          <EdgeChoices value={v.edges} onChange={(x) => form.set("edges", x)} edges={edgeList.data} checks={checks} field={form.field("edges")} onUseBind={useBind} />
          <Field
            label="Networks it accepts queries from"
            required={v.where !== "one"}
            help={
              v.where === "one"
                ? "Optional: the interfaces whose traffic it accepts. With none it accepts whatever reaches its address."
                : "The interfaces of the networks it serves, for example br0. Queries arriving on any other interface are not answered."
            }
            {...form.field("interfaces")}
          >
            {(control) => <InterfacePicker value={v.interfaces} onChange={(x) => form.set("interfaces", x)} sources={sources} suggestions={known} control={control} />}
          </Field>
        </FormSection>

        <When applies={v.proto !== "dns"}>
          <FormSection title="Certificate" description="An encrypted listener proves who it is with a certificate. Devices must trust whoever signed it.">
            <Choice<"managed" | "files">
              legend="Where the certificate comes from"
              options={[
                { value: "managed", label: "Picket's LAN CA", help: "The edge gets a certificate for the name below from core and renews it. Devices need the LAN CA's root installed." },
                { value: "files", label: "Certificate files on the edge", help: "A certificate you put on each edge yourself, for example from a public authority." },
              ]}
              value={v.tls}
              onChange={(t) => form.set("tls", t)}
              field={{ id: `${form.field("tls").id}-source`, error: null }}
            />
            {v.tls === "managed" ? (
              <Field
                label="TLS name"
                required
                help={
                  <>
                    The name devices use for the listener. It must be under the LAN CA&apos;s zones{zones ? <> ({zones.join(", ")})</> : null}; a profile&apos;s own name is this name with the profile id in front.{" "}
                    <Link to="/lan-ca" className="underline underline-offset-2">
                      LAN CA
                    </Link>
                  </>
                }
                {...form.field("tls")}
              >
                {(control) => <Input {...control} value={v.managed} onChange={(e) => form.set("managed", e.target.value)} autoComplete="off" spellCheck={false} placeholder={zones?.[0] ? `dns.${zones[0]}` : "dns.home.arpa"} className="max-w-md font-mono" />}
              </Field>
            ) : (
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label="Certificate file" required help="The certificate chain, as an absolute path on the edge." {...form.field("tls")}>
                  {(control) => <Input {...control} value={v.cert_file} onChange={(e) => form.set("cert_file", e.target.value)} autoComplete="off" spellCheck={false} className="font-mono" />}
                </Field>
                <Field label="Key file" required help="Its private key, as an absolute path on the edge." id={`${form.field("tls").id}-key`}>
                  {(control) => <Input {...control} value={v.key_file} onChange={(e) => form.set("key_file", e.target.value)} autoComplete="off" spellCheck={false} className="font-mono" />}
                </Field>
              </div>
            )}
          </FormSection>
        </When>

        <When applies={v.proto === "doh"}>
          <FormSection title="Temporary allows">
            <SettingField
              label="Temporary-allow endpoint"
              help="Also serves the endpoint the block page and the browser extension use to allow a blocked name for a while, for profiles that permit it."
              provenance={schemaProvenance("ListenerDef", "api", v.api, (d) => (d ? "on" : "off")) ?? undefined}
              onReset={() => form.set("api", false)}
              {...form.field("api")}
            >
              {(control) => (
                <span className="flex items-center gap-2 text-body">
                  <Checkbox {...control} checked={v.api} onCheckedChange={(c) => form.set("api", c === true)} />
                  <span aria-hidden>{v.api ? "On" : "Off"}</span>
                </span>
              )}
            </SettingField>
          </FormSection>
        </When>

        <FormSection title="Advanced" advanced description="Connection limits and the IP addresses devices use." notes={limitNotes} errors={advancedErrors}>
          {form.field("limits").error && (
            <p role="alert" id={form.field("limits").id} tabIndex={-1} className="text-small text-critical-foreground">
              {form.field("limits").error}
            </p>
          )}
          <SettingField label="Connections at once" help="TCP, TLS and HTTPS connections the listener keeps open at the same time. More are refused." provenance={v.max_connections === "512" ? { source: "default" } : { source: "override", inherited: "512" }} onReset={() => form.set("max_connections", "512")} {...form.field("max_connections")}>
            {(control) => <UnitInput {...control} value={v.max_connections} onChange={(x) => form.set("max_connections", x)} unit="connections" />}
          </SettingField>
          <SettingField label="Close an idle connection after" help="How long a connection with nothing on it stays open." provenance={v.idle_timeout_s === "10" ? { source: "default" } : { source: "override", inherited: "10 seconds" }} onReset={() => form.set("idle_timeout_s", "10")} {...form.field("idle_timeout_s")}>
            {(control) => <UnitInput {...control} value={v.idle_timeout_s} onChange={(x) => form.set("idle_timeout_s", x)} unit="seconds" />}
          </SettingField>
          <When applies={v.proto === "dns"}>
            <SettingField label="Largest UDP answer" help="An answer larger than this is cut short over UDP, and the device asks again over TCP." provenance={v.udp_payload === "1232" ? { source: "default" } : { source: "override", inherited: "1232 bytes" }} onReset={() => form.set("udp_payload", "1232")} {...form.field("udp_payload")}>
              {(control) => <UnitInput {...control} value={v.udp_payload} onChange={(x) => form.set("udp_payload", x)} unit="bytes" />}
            </SettingField>
          </When>
          <SettingField
            label={LABELS.ips}
            help={deviceIpHelp(v)}
            provenance={v.ips.length === 0 ? { source: "default" } : { source: "override", inherited: v.where === "one" ? "the address it listens on" : "none" }}
            onReset={() => form.set("ips", [])}
            effective={defaultDeviceIps(v)}
            {...ipsField}
            error={ipsError}
          >
            {(control) => (
              <div className="space-y-2">
                <TagInput id={control.id} aria-describedby={control["aria-describedby"]} invalid={control["aria-invalid"]} value={v.ips} onChange={(entries) => form.set("ips", distinctDeviceIps(entries))} placeholder="Add an IP address" />
                <AddressChoices sources={sources} ips={v.ips} onChange={(ips) => form.set("ips", ips)} />
              </div>
            )}
          </SettingField>
        </FormSection>

        <ImpactNote
          title="What this changes"
          lines={[
            v.edges.length === 0
              ? "No edge runs it, so nothing answers on it yet."
              : `${v.edges.length === 1 ? "One edge opens" : `${v.edges.length} edges open`} ${bind} for ${label(LISTENER_PROTO, v.proto)}. Devices that are pointed at it get their answers from that edge.`,
            saved && saved.bind !== bind && (saved.edges ?? []).length > 0 && `Devices still pointed at ${saved.bind} get no answers once the edges apply the change.`,
            saved && (saved.edges ?? []).some((e) => !v.edges.includes(e)) && "An edge it is removed from closes it once it applies the change.",
            problems.length > 0 && `As it is, it would not work on ${problems.map((c) => c.name).join(", ")} (see above). It can still be saved: an interface or address may be planned.`,
            partly.length > 0 && "On " + partly.map((c) => c.name).join(", ") + " only some of the networks chosen exist (see above): it accepts queries from those there. The names apply on every edge it is on.",
            "A listener gives no profile by itself: the DNS-over-HTTPS path or DNS-over-TLS name a device used, or the profile assigned to its group or network, decides.",
            v.edges.length > 0 && "Edges open it once they apply the change; an offline edge follows when it reconnects. This page then shows what each edge reported.",
          ]}
        />
      </FormShell>
      {del.dialogs}
    </>
  );
}

/** How devices are pointed at the listener, as values to copy. */
function Usage({ l }: { l: ListenerDef }) {
  const at = l.bind ? splitBind(l.bind) : null;
  const name = l.tls?.managed ?? null;
  const address = (l.ips ?? [])[0] ?? (at && !isUnspecified(at.ip) ? at.ip : null);
  const port = at?.port ?? "";
  if (l.proto === "dns") {
    return (
      <Facts
        items={[
          ["DNS server to set on devices", address ? <CopyValue value={address} label="Copy the DNS server address" /> : "One of the edge's addresses on the device's network (this listener answers on every address)."],
          ["Port", port === "53" ? "53, the port devices use by default" : `${port}. Devices use port 53 unless told otherwise.`],
        ]}
      />
    );
  }
  const host = name ?? address;
  if (!host) return <p className="text-body text-muted-foreground">It has no name and listens on every address: devices use one of the edge&apos;s addresses that its certificate carries.</p>;
  const hostPort = (defaultPort: string) => {
    if (port && port !== defaultPort) return joinBind(host, port);
    return l.proto === "doh" && host.includes(":") ? `[${host}]` : host;
  };
  return (
    <Facts
      items={
        l.proto === "doh"
          ? [
              ["DNS-over-HTTPS URL", <CopyValue value={`https://${hostPort("443")}/dns-query`} label="Copy the DNS-over-HTTPS URL" />],
              ["For one profile", <span>The same URL with the profile&apos;s id at the end: /dns-query/&lt;profile id&gt;. Each profile&apos;s page lists its own.</span>],
            ]
          : [
              ["DNS-over-TLS name", <CopyValue value={hostPort("853")} label="Copy the DNS-over-TLS name" />],
              ["For one profile", name ? <span>The profile&apos;s id in front of the name: &lt;profile id&gt;.{name}. Each profile&apos;s page lists its own.</span> : "Needs a LAN CA name: with certificate files the listener has one name only."],
            ]
      }
    />
  );
}

const CRUMB = { label: "Listeners", to: "/listeners" } as const;

export function NewListenerPage() {
  const search: NewListenerSearch = useSearch({ strict: false });
  const navigate = useNavigate();
  return (
    <div className="space-y-4">
      <PageHeader
        title="New listener"
        crumbs={[CRUMB, { label: "New listener" }]}
        description="A listener is an address and port on which edges answer DNS queries, over plain DNS, DNS over TLS or DNS over HTTPS. The form shows, for each edge you choose, what is known about whether it can open it."
      />
      <ListenerForm startEdge={search.edge} onSaved={(id) => void navigate({ to: "/listeners/$listenerId", params: { listenerId: id } })} />
    </div>
  );
}

export function ListenerPage() {
  const { listenerId = "" } = useParams({ strict: false });
  const navigate = useNavigate();
  const listener = useEntity("listeners", listenerId);
  const listeners = useEntities("listeners");
  const edges = useEdges();
  const l = listener.data;
  const on = useListenerOnEdges(l, listenerFollowKey(listenerId));
  const users = consumersFrom([listener, listeners, edges], () => (l ? listenerUsers(l, listeners.data ?? [], edges.data ?? []) : []));
  return (
    <div className="space-y-4">
      <PageHeader
        title={
          <span>
            Listener <SafeText>{l?.name || listenerId}</SafeText>
          </span>
        }
        crumbs={[CRUMB, { label: <SafeText>{l?.name || listenerId}</SafeText> }]}
        badges={
          l && (
            <PairBadges label="This listener">
              <PairBadge k="Protocol">{label(LISTENER_PROTO, l.proto)}</PairBadge>
              <PairBadge k="Address" mono>
                {l.bind ?? ""}
              </PairBadge>
              {l.proto !== "dns" && <PairBadge k="Certificate">{l.tls?.managed ? "LAN CA" : "Files on the edge"}</PairBadge>}
              <PairBadge k="Id" mono>
                {l.id ?? listenerId}
              </PairBadge>
            </PairBadges>
          )
        }
        description="An address and port on which its edges answer DNS queries. It gives no profile by itself: the path or name a device used, or the profile assigned to its group or network, decides."
      />
      <ConfigRollout followKey={listenerFollowKey(listenerId)} title="This listener's way to the edges" />
      {l && (
        <>
          <Panel title="On each edge" description="What each edge reported: whether it opened the listener and, if not, its reason.">
            <ListenerOnEdges rows={on.rows} />
          </Panel>
          <Panel title="How devices use it">
            <Usage l={l} />
          </Panel>
          {users.state === "known" && users.items.length > 0 && (
            <Panel title="What depends on it" description="It cannot be deleted while these point at it.">
              <UsedBy label="What depends on this listener" consumers={users} none="" />
            </Panel>
          )}
        </>
      )}
      <QueryView query={listener} what="The listener" rows={8}>
        {(saved) => <ListenerForm key={saved.id} saved={saved} onSaved={() => undefined} onDeleted={() => void navigate({ to: "/listeners" })} />}
      </QueryView>
      <Explain>
        Before a save core checks the listener against the interfaces and addresses each edge reports, and what its own configuration permits. After it, each edge reports whether it opened the listener, with its reason when it did not.
      </Explain>
    </div>
  );
}
