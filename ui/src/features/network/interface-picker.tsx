import * as React from "react";
import { PlusIcon } from "lucide-react";
import type { ControlProps } from "@/components/patterns/field";
import { StatusText } from "@/components/patterns/status";
import { TagInput } from "@/components/patterns/tag-input";
import { Mono, SafeText } from "@/components/patterns/text";
import { useNow } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { formatRelative, formatTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { canonicalIp, isWildcardOrLoopback } from "./addresses";
import { addressOnly, hasInventory, linkWords, type EdgeInterface, type Inventory } from "./inventory";

export interface InterfaceSource {
  /** The edge's id and name. */
  edge: string;
  name: string;
  inventory: Inventory;
  /** Its status is still being read: "unread" then means "not read yet", not a failed read. */
  loading?: boolean;
  /** Whether the edge's status says it is online; "offline" is said only when it says not. */
  online?: boolean | null;
}

/** "X is offline" when its status says so; otherwise only that core has not heard from it recently. */
const silent = (s: InterfaceSource) => (s.online === false ? s.name + " is offline" : "Core has not heard from " + s.name + " recently");

/**
 * When a source's list was reported and whether it holds now. A current report is what the edge
 * sees now; a stale one is its last, and an interface it does not list there is not known to be
 * missing (decision record 0032).
 */
export function reportWords(s: InterfaceSource, now = Date.now()): { tone: "neutral" | "attention"; text: string } | null {
  const inv = s.inventory;
  if (!hasInventory(inv)) return null;
  const at = inv.reportedAt && Number.isFinite(Date.parse(inv.reportedAt)) ? formatRelative(inv.reportedAt, now) : null;
  if (inv.state === "stale") {
    const from = at ? ", from " + at : "";
    const what = inv.items.length === 0 ? "it lists no interfaces." : "it may no longer hold.";
    return { tone: "attention", text: silent(s) + ": this is its last report" + from + ", and " + what };
  }
  const heard = at ? " (last heard from " + at + ")" : "";
  const since = inv.since && Number.isFinite(Date.parse(inv.since)) ? ", unchanged since " + formatTime(inv.since) : "";
  return { tone: "neutral", text: s.name + " reports these now" + heard + since + "." };
}

/** The sentence a picker shows about how far the chosen names could be checked. */
export function inventoryNote(sources: InterfaceSource[]): string | null {
  if (sources.length === 0) return null;
  const without = sources.filter((s) => !hasInventory(s.inventory));
  if (without.length === 0) return null;
  const reading = without.filter((s) => s.inventory.state === "unread" && s.loading);
  if (reading.length === without.length) return `Reading what ${reading.map((s) => s.name).join(", ")} ${reading.length === 1 ? "reports" : "report"}…`;
  const said = (state: Inventory["state"], one: string, many: string) => {
    const of = without.filter((s) => s.inventory.state === state);
    return of.length === 0 ? null : `${of.map((s) => s.name).join(", ")} ${of.length === 1 ? one : many}, so the names are not checked there.`;
  };
  return [
    said("never", "has not reported its interfaces yet", "have not reported their interfaces yet"),
    said("unavailable", "cannot list its interfaces", "cannot list their interfaces"),
    (() => {
      const failed = without.filter((s) => s.inventory.state === "unread" && !s.loading);
      return failed.length === 0 ? null : `${failed.map((s) => s.name).join(", ")} ${failed.length === 1 ? "has a status that could not be read" : "have a status that could not be read"}, so the names are not checked there.`;
    })(),
    without.every((s) => s.inventory.state !== "never") ? "Write each name as the edge's system shows it, for example br0." : null,
  ]
    .filter(Boolean)
    .join(" ");
}

/** One edge's report of an interface, as a picker row shows it. */
interface Seen {
  source: InterfaceSource;
  item: EdgeInterface;
  stale: boolean;
}

/** An interface's link, kind and first addresses, as one edge reports it. */
function SeenOn({ seen, named }: Readonly<{ seen: Seen; named: boolean }>) {
  const link = linkWords(seen.item);
  const addresses = seen.item.addresses;
  return (
    <span className="flex flex-wrap items-center gap-x-1.5">
      {named && (
        <span>
          <SafeText>{seen.source.name}</SafeText>:
        </span>
      )}
      <StatusText tone={seen.stale ? "neutral" : link.tone}>{seen.stale && seen.item.up !== null ? link.word + " when last reported" : link.word}</StatusText>
      {seen.item.kind && (
        <span>
          · <SafeText>{seen.item.kind}</SafeText>
        </span>
      )}
      {addresses.length > 0 && (
        <span>
          · <SafeText mono>{addresses.slice(0, 4).join(", ")}</SafeText>
          {addresses.length > 4 ? ` and ${addresses.length - 4} more` : ""}
        </span>
      )}
    </span>
  );
}

/** Groups every interface the reporting edges list by interface name. */
function collectReported(reporting: InterfaceSource[]): Map<string, Seen[]> {
  const reported = new Map<string, Seen[]>();
  for (const s of reporting) {
    if (!hasInventory(s.inventory)) continue;
    for (const item of s.inventory.items) reported.set(item.name, [...(reported.get(item.name) ?? []), { source: s, item, stale: s.inventory.state === "stale" }]);
  }
  return reported;
}

/**
 * The unlisted-interface control: a deliberate reveal button while reported names are offered, or
 * the TagInput itself. Open from the start for a saved unlisted name, stays open once opened or
 * edited while reported names are shown, and stays mounted while focused so a status arriving
 * mid-edit never drops an uncommitted draft.
 */
function UnlistedInterfaces({
  hasReported,
  hasTyped,
  unlistedId,
  control,
  value,
  onChange,
  suggestions,
  placeholder,
}: Readonly<{
  hasReported: boolean;
  hasTyped: boolean;
  unlistedId: string;
  control: ControlProps;
  value: string[];
  onChange: (next: string[]) => void;
  suggestions: string[];
  placeholder: string;
}>) {
  const [keepOpen, setKeepOpen] = React.useState(false);
  const [focused, setFocused] = React.useState(false);
  const shouldFocus = React.useRef(false);
  const planned = !hasReported || keepOpen || focused || hasTyped;
  const inputId = hasReported ? unlistedId : control.id;
  React.useEffect(() => {
    if (!planned || !shouldFocus.current) return;
    shouldFocus.current = false;
    document.getElementById(inputId)?.focus();
  }, [planned, inputId]);
  if (!planned) {
    return (
      <div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => {
            shouldFocus.current = true;
            setKeepOpen(true);
          }}
        >
          <PlusIcon /> Add a planned or unlisted interface
        </Button>
      </div>
    );
  }
  return (
    <div
      onFocus={() => {
        setFocused(true);
        if (hasReported) setKeepOpen(true);
      }}
      onBlur={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget)) setFocused(false);
      }}
      className={hasReported ? "space-y-1" : undefined}
    >
      {hasReported && (
        <label htmlFor={inputId} className="block text-small text-muted-foreground">
          Planned or unlisted interfaces
        </label>
      )}
      <TagInput
        id={inputId}
        aria-describedby={control["aria-describedby"]}
        invalid={control["aria-invalid"]}
        value={value}
        onChange={(next) => {
          if (hasReported) setKeepOpen(true);
          onChange(next);
        }}
        suggestions={suggestions}
        placeholder={hasReported ? "A planned or unlisted name" : placeholder}
      />
    </div>
  );
}

/**
 * Chooses network interfaces by name, for a listener's accepted networks, an edge's firewall
 * networks and its port-53 redirect. Where an edge reports its interfaces they are offered to
 * pick, each with its link state, kind and addresses on each edge, under when the edge reported
 * them. A chosen name a current report does not list is flagged (unless the report is cut short:
 * then the name may be among those left out); a name a stale report does not list is "not
 * known", not missing. The names apply on every edge the listener is on, and the picker says so
 * where it serves several. Where an edge reports none the names are typed, and the picker says
 * they were not checked rather than implying they exist. A name can always be typed: an interface
 * may be planned, or the edge offline. Choosing one changes only the names: never the bind.
 */
export function InterfacePicker({
  value,
  onChange,
  sources,
  suggestions = [],
  control,
  placeholder = "br0",
  selectionCheck,
}: Readonly<{
  value: string[];
  onChange: (v: string[]) => void;
  sources: InterfaceSource[];
  /** Names used elsewhere in the configuration: offered while typing, and not a report. */
  suggestions?: string[];
  control: ControlProps;
  placeholder?: string;
  /** Core checks the selected names for an edge settings field. */
  selectionCheck?: React.ReactNode;
}>) {
  const now = useNow();
  const reporting = sources.filter((s) => hasInventory(s.inventory));
  const reported = collectReported(reporting);
  const rows = [...reported.entries()].sort(([a], [b]) => a.localeCompare(b));
  // Edges whose current, whole report shows a name is not there: said on its row before it is chosen.
  const lacking = (name: string) => reporting.filter((s) => s.inventory.state === "ok" && !s.inventory.truncated && !s.inventory.items.some((it) => it.name === name)).map((s) => s.name);
  const typed = value.filter((v) => !reported.has(v));
  const note = inventoryNote(sources);
  // A chosen name that an edge which reports its interfaces does not list: missing from a current
  // report, not known from a stale one. A report cut short proves nothing missing.
  const missing = selectionCheck === undefined ? value.flatMap((v) => reporting.filter((s) => hasInventory(s.inventory) && !s.inventory.truncated && !s.inventory.items.some((it) => it.name === v)).map((s) => ({ name: v, source: s, stale: s.inventory.state === "stale" }))) : [];
  const cut = reporting.filter((s) => hasInventory(s.inventory) && s.inventory.truncated).map((s) => s.name);
  const when = reporting.map((s) => ({ edge: s.edge, words: reportWords(s, now) }));
  const named = sources.length > 1;
  const group = React.useId();
  const hasReported = reported.size > 0;
  const groupProps = hasReported
    ? {
        id: control.id,
        role: "group" as const,
        tabIndex: -1,
        "aria-labelledby": `${control.id}-label`,
        "aria-describedby": control["aria-describedby"],
        "aria-invalid": control["aria-invalid"],
      }
    : {};
  return (
    <div {...groupProps} className={cn("space-y-2", hasReported && "rounded-md outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50", hasReported && control["aria-invalid"] && "ring-1 ring-critical")}>
      {reporting.length > 0 && (
        <ul aria-label="When the edges reported their interfaces" className="space-y-0.5">
          {when.map(
            (w) =>
              w.words && (
                <li key={w.edge}>
                  <StatusText tone={w.words.tone} className="text-small">
                    <SafeText>{w.words.text}</SafeText>
                  </StatusText>
                </li>
              ),
          )}
          {named && reported.size > 0 && <li className="text-small text-muted-foreground">The names chosen apply on every edge the listener is on: an edge without one accepts nothing from it.</li>}
        </ul>
      )}
      {reported.size > 0 && (
        <ul aria-label="Interfaces the edges report" className="divide-y rounded-md border">
            {rows.map(([name, seen]) => {
              const id = group + "-" + name;
              const without = named ? lacking(name) : [];
              return (
                <li key={name} className="flex items-start gap-2.5 px-3 py-1.5 text-body">
                  <Checkbox id={id} checked={value.includes(name)} onCheckedChange={(c) => onChange(c === true ? [...value, name] : value.filter((v) => v !== name))} aria-describedby={id + "-seen"} className="mt-0.5" />
                  <div className="min-w-0 space-y-0.5">
                    <label htmlFor={id} className="block cursor-pointer">
                      <SafeText mono>{name}</SafeText>
                    </label>
                    {/* How each edge reports it: the checkbox's description, not part of its name. */}
                    <div id={id + "-seen"} className="space-y-0.5 text-small text-muted-foreground">
                      {seen.map((x) => (
                        <SeenOn key={x.source.edge} seen={x} named={named} />
                      ))}
                      {without.length > 0 && (
                        <span className="block">
                          Not reported by <SafeText>{without.join(", ")}</SafeText>.
                        </span>
                      )}
                    </div>
                  </div>
                </li>
              );
            })}
        </ul>
      )}
      <UnlistedInterfaces
        hasReported={hasReported}
        hasTyped={typed.length > 0}
        unlistedId={group + "-unlisted"}
        control={control}
        value={hasReported ? typed : value}
        onChange={(next) => onChange(hasReported ? [...new Set([...value.filter((v) => reported.has(v)), ...next])] : next)}
        suggestions={suggestions.filter((s) => !value.includes(s) && !reported.has(s))}
        placeholder={placeholder}
      />
      {selectionCheck}
      {missing.length > 0 && (
        <ul className="space-y-0.5" aria-label="Interfaces an edge does not report">
          {missing.map((m) => (
            <li key={m.name + ":" + m.source.edge}>
              {m.stale ? (
                <StatusText tone="neutral" className="text-small">
                  <Mono>{m.name}</Mono> is not in the last report from <SafeText>{m.source.name}</SafeText>
                  {m.source.online === false ? ", which is offline" : ""}: not known whether it has it now.
                </StatusText>
              ) : (
                <StatusText tone="attention" className="text-small">
                  <Mono>{m.name}</Mono> is not among the interfaces <SafeText>{m.source.name}</SafeText> reports.
                </StatusText>
              )}
            </li>
          ))}
        </ul>
      )}
      {cut.length > 0 && (
        <p className="text-small text-muted-foreground">
          <SafeText>{cut.join(", ")}</SafeText> {cut.length === 1 ? "has" : "have"} more interfaces or addresses than core lists here: a name not offered above can be typed, and an interface may hold addresses not shown.
        </p>
      )}
      {/* Before anything is typed too, where nothing is offered: why there is nothing to choose. */}
      {note && (value.length > 0 || reported.size === 0) && (
        <p className="text-small text-muted-foreground">
          <SafeText>{note}</SafeText>
        </p>
      )}
    </div>
  );
}

/** At most this many reported addresses are offered as buttons. */
const ADDRESS_CHOICES = 12;

/** Reported IPs for a listener's bind or its list of addresses for devices. */
type AddressSelection =
  | { value: string; onChoose: (ip: string) => void }
  | { ips: string[]; onChange: (ips: string[]) => void };

/** Binds must keep their exact socket text. Device IP selections use canonical addresses. */
function reportedAddress(cidr: string, canonical: boolean): string | null {
  const raw = addressOnly(cidr);
  const ip = canonicalIp(raw);
  if (!ip || isWildcardOrLoopback(ip) || /^fe[89ab][0-9a-f]:/.test(ip)) return null;
  return canonical ? ip : raw;
}

function reportedAddresses(sources: InterfaceSource[], canonical: boolean): Map<string, string[]> {
  const held = new Map<string, string[]>();
  for (const s of sources) {
    if (!hasInventory(s.inventory)) continue;
    const last = s.inventory.state === "stale" ? " (last report)" : "";
    for (const it of s.inventory.items) {
      for (const a of it.addresses) {
        const choice = reportedAddress(a, canonical);
        if (!choice) continue;
        held.set(choice, [...(held.get(choice) ?? []), it.name + " on " + s.name + last]);
      }
    }
  }
  return held;
}

export function AddressChoices(props: Readonly<{ sources: InterfaceSource[] } & AddressSelection>) {
  const multiple = "ips" in props;
  const selected = new Set(multiple ? props.ips.map(canonicalIp) : [props.value]);
  const label = multiple ? "Reported IP addresses for devices" : "Addresses the chosen edges report";
  const held = reportedAddresses(props.sources, multiple);
  if (held.size === 0) return null;
  const shown = [...held.entries()].slice(0, ADDRESS_CHOICES);
  const choose = (ip: string) => {
    if (multiple) props.onChange(selected.has(ip) ? props.ips.filter((a) => canonicalIp(a) !== ip) : [...props.ips, ip]);
    else props.onChoose(ip);
  };
  return (
    <div className="space-y-1">
      <p className="text-small text-muted-foreground">{multiple ? "Choose IP addresses the selected edges report, or enter another IP address above." : "Addresses the chosen edges report. Choosing one sets only the address, not the networks it accepts queries from."}</p>
      <ul aria-label={label} className="flex flex-wrap gap-1.5">
        {shown.map(([ip, where]) => (
          <li key={ip}>
            <Button type="button" variant="outline" size="sm" aria-pressed={selected.has(ip)} onClick={() => choose(ip)} className="h-auto py-1 whitespace-normal aria-pressed:border-primary aria-pressed:bg-accent">
              <SafeText mono>{ip}</SafeText>
              <span className="text-small text-muted-foreground">
                <SafeText>{where.join(", ")}</SafeText>
              </span>
            </Button>
          </li>
        ))}
      </ul>
      {held.size > ADDRESS_CHOICES && <p className="text-small text-muted-foreground">and {held.size - ADDRESS_CHOICES} more: type one of those above.</p>}
    </div>
  );
}
