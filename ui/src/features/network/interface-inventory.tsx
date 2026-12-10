import { Link } from "@tanstack/react-router";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Panel } from "@/components/patterns/page";
import { StatusText, type Tone } from "@/components/patterns/status";
import { Button } from "@/components/ui/button";
import { RefetchError } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { useNow } from "@/components/patterns/time";
import { useEdgeInterfaceCheck } from "@/api/queries";
import type { EdgeStatusView, EdgeView, ListenerDef } from "@/api/types";
import { formatRelative, formatTime } from "@/lib/format";
import { inventorySignature } from "./freshness";
import { inventoryOf, linkWords, type EdgeInterface, type Inventory } from "./inventory";
import { edgeInterfaceNames, edgeInterfaceUses, interfaceUses } from "./references";
import { UsedBy } from "./used-by";

export interface InventoryLine {
  tone: Tone;
  word: string;
  text: string;
}

/** A time core sent, when it is one: a malformed one is left out rather than shown as "—". */
const timeOf = (t: string | null | undefined): string | null => (t && Number.isFinite(Date.parse(t)) ? t : null);

/** ", 3 h ago" and ", unchanged since …" for a report, or nothing where the times are not known. */
function when(inv: { reportedAt?: string | null; since?: string | null }, now: number, since: string): { at: string; since: string } {
  const at = timeOf(inv.reportedAt);
  const from = timeOf(inv.since);
  return { at: at ? ", " + formatRelative(at, now) : "", since: from ? ", " + since + " " + formatTime(from) : "" };
}

type Listed = Extract<Inventory, { state: "ok" | "stale" | "unavailable" }>;

/** The line for a report the edge sent: current, its last, or its last read before it could not read again. */
function reportLine(inv: Listed, online: boolean | null, now: number): InventoryLine {
  const t = when(inv, now, { ok: "unchanged since", stale: "as it had been since", unavailable: "as they had been since" }[inv.state]);
  const none = (inv.items ?? []).length === 0;
  if (inv.state === "unavailable") {
    const heard = t.at ? " (last heard from" + t.at.slice(1) + ")" : "";
    const kept = none ? "" : " The interfaces below are from its last read" + t.since + ", and may no longer hold.";
    return { tone: "attention", word: "Cannot be listed", text: "The edge says it cannot read its interfaces now" + heard + ", so none are checked." + kept };
  }
  if (inv.state === "stale") {
    const who = online === false ? "The edge is offline. This is what it reported when core last heard from it" : "Core has not heard from the edge recently. This is its last report";
    const what = none ? "it lists no interfaces, and it may no longer hold." : "it may no longer hold, and an interface not listed is not known to be gone.";
    return { tone: "attention", word: "Last report", text: who + t.at + t.since + ": " + what };
  }
  const heard = t.at ? " (last heard from" + t.at.slice(1) + ")" : "";
  return { tone: "ok", word: "Current", text: "What the edge reports now" + heard + t.since + "." + (none ? " It lists no interfaces." : "") };
}

/**
 * How far an edge's interface report holds, in words (decision record 0032): current while core
 * hears from the edge, its last report when core has not heard from it for a while (offline only
 * when the edge's status says so: after a restart core may count an edge online before its next
 * report), none yet, or none it can give now. An interface missing from a current, whole report
 * is absent; from any other it is not known.
 */
export function inventoryWords(inv: Inventory, online: boolean | null, now = Date.now()): InventoryLine[] {
  if (inv.state === "never") return [{ tone: "neutral", word: "Not reported yet", text: "The edge has not reported its interfaces yet. It sends them when it connects and has read them." }];
  if (inv.state === "unread") return [{ tone: "attention", word: "Not read", text: "The edge's status holds no interface report this page can read." }];
  const cut: InventoryLine = { tone: "attention", word: "Cut short", text: "The edge has more interfaces or addresses than its report carries: not every one is listed here, so one not listed may still be there." };
  return inv.truncated ? [reportLine(inv, online, now), cut] : [reportLine(inv, online, now)];
}

/** An interface's name with the addresses it holds: what identifies it to a person. */
function NameAndAddresses({ it, none }: Readonly<{ it: EdgeInterface; none: string }>) {
  return (
    <div className="space-y-0.5">
      <SafeText mono className="font-medium">
        {it.name}
      </SafeText>
      {it.addresses.length === 0 ? (
        <p className="text-small text-muted-foreground">Addresses: {none}</p>
      ) : (
        <ul aria-label={"Addresses of " + it.name} className="text-small text-muted-foreground">
          {it.addresses.map((a) => (
            <li key={a}>
              <SafeText mono>{a}</SafeText>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export type ListenersQuery = { data: ListenerDef[] | undefined; error: unknown; refetch: () => unknown };

/**
 * What in the configuration names one reported interface: listeners assigned to this edge and the
 * edge's own settings. While listeners are loading or could not be read, the edge's own settings
 * are still shown alongside that status rather than hidden.
 */
function InterfaceUsesCell({ it, edge, listeners }: Readonly<{ it: EdgeInterface; edge: EdgeView; listeners: ListenersQuery }>) {
  const label = "What uses " + it.name;
  if (listeners.data !== undefined) {
    return <UsedBy consumers={{ state: "known", items: interfaceUses(it, edge, listeners.data) }} none="—" label={label} />;
  }
  const own = edgeInterfaceUses(it.name, edge);
  if (own.length === 0) {
    const state = listeners.error ? ({ state: "unknown", why: "the listeners could not be read" } as const) : ({ state: "loading" } as const);
    return <UsedBy consumers={state} none="—" label={label} />;
  }
  return (
    <div className="space-y-1">
      <UsedBy consumers={{ state: "known", items: own }} none="—" label={label} />
      {listeners.error ? (
        <p className="text-small text-attention-foreground">Listeners could not be read.</p>
      ) : (
        <p className="text-small text-muted-foreground">Checking whether any listener uses it…</p>
      )}
    </div>
  );
}

/**
 * The inventory's columns. `current`: the report is what the edge sees now (else its link is as
 * last reported, without a tone). `none`: what an empty address list says. `edge` and `listeners`:
 * what in the configuration names each interface, which is not part of the report.
 */
function inventoryColumns(current: boolean, none: string, edge: EdgeView, listeners: ListenersQuery): Column<EdgeInterface>[] {
  const linkCell = (it: EdgeInterface) => {
    const link = linkWords(it);
    return <StatusText tone={current ? link.tone : "neutral"}>{link.word}</StatusText>;
  };
  return [
    { id: "name", header: "Interface", priority: "primary", cell: (it) => <NameAndAddresses it={it} none={none} /> },
    { id: "link", header: current ? "Link" : "Link when last reported", priority: "status", cell: linkCell },
    { id: "kind", header: "Kind", priority: "detail", from: "sm", cell: (it) => <SafeText>{it.kind}</SafeText> },
    { id: "mac", header: "Hardware address", priority: "detail", from: "md", cell: (it) => <SafeText mono>{it.mac}</SafeText> },
    { id: "used", header: "Used by", priority: "detail", from: "lg", cell: (it) => <InterfaceUsesCell it={it} edge={edge} listeners={listeners} /> },
  ];
}

/** Show core's check of saved names on the overview, or the current field's names in the editor. */
export function SettingsInterfaceCheck({ check, names, reportState, edge }: Readonly<{ check: ReturnType<typeof useEdgeInterfaceCheck>; names: string[]; reportState: Inventory["state"]; edge?: EdgeView }>) {
  if (names.length === 0) return null;
  if (check.isError) return (
    <div className="flex items-center gap-2">
      <StatusText tone="attention">Could not check these interface names with core.</StatusText>
      <Button type="button" variant="outline" size="sm" onClick={() => void check.refetch()}>Retry interface check</Button>
    </div>
  );
  if (!check.data) return null;
  const { inventory, names: verdicts } = check.data;
  const missing = names.filter((n) => verdicts[n] === "problem");
  const unknown = names.filter((n) => verdicts[n] === "unknown");
  const showUnknown = inventory === "ok" || inventory !== reportState || (!edge && inventory === "stale");
  return (
    <>
      {showUnknown && unknown.length > 0 && <p className="text-small text-muted-foreground">
        {inventory === "ok" ? "The report was cut short. Core could not verify " : "Core has no current report to verify "}
        <SafeText mono>{unknown.join(", ")}</SafeText>.
      </p>}
      {missing.length > 0 && <MissingInterfaces missing={missing} edge={edge} />}
    </>
  );
}

function MissingInterfaces({ missing, edge }: Readonly<{ missing: string[]; edge?: EdgeView }>) {
  if (!edge) return <StatusText tone="attention">Named but not reported: <SafeText mono>{missing.join(", ")}</SafeText></StatusText>;
  const one = missing.length === 1;
  return (
    <div className="space-y-1">
      <p className="text-small">
        <StatusText tone="attention">Named but not reported</StatusText>{" "}
        <span className="text-muted-foreground">
          This edge's own settings name {one ? "an interface" : "interfaces"} its current report does not list, so those settings do nothing for {one ? "it" : "them"} on this edge.{" "}
          {one ? "Check the name in " : "Check the names in "}
          <Link to="/edges/$edgeId" params={{ edgeId: edge.id ?? "" }} search={{ tab: "settings" }} className="underline underline-offset-2">
            Settings
          </Link>
          {one ? ", or whether the network is still there." : ", or whether those networks are still there."}
        </span>
      </p>
      <ul aria-label="Interfaces the edge's settings name that it does not report" className="space-y-0.5 text-small">
        {missing.map((n) => (
          <li key={n}>
            <SafeText mono>{n}</SafeText>
            <span className="text-muted-foreground">
              {" — "}
              {edgeInterfaceUses(n, edge)
                .map((c) => c.label)
                .join(", ")}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/**
 * An edge's network interfaces as it reports them (`EdgeStatusView.interfaces`, #7): each with its
 * addresses, link state, kind and hardware address, under how current the report is, and beside
 * each what the configuration uses it for. It is what the edge found, never what a configuration
 * asks for: a name only the configuration has is said under the table, never as a row here, and
 * nothing here changes a listener.
 *
 * `listeners`: the listeners query (`data` and `error`), so "Used by" says when listeners are
 * still being read or could not be read rather than saying nothing uses an interface.
 */
export function InterfaceInventory({ status, edge, listeners }: Readonly<{ status: EdgeStatusView; edge: EdgeView; listeners: ListenersQuery }>) {
  const now = useNow();
  const inv = inventoryOf(status);
  const names = edgeInterfaceNames(edge);
  const check = useEdgeInterfaceCheck(edge.id ?? "", names, inventorySignature(status));
  const lines = inventoryWords(inv, status.online, now);
  const listed = inv.state === "ok" || inv.state === "stale" || inv.state === "unavailable";
  const items = listed ? (inv.items ?? []) : [];
  // A report cut short may leave an interface's addresses out: an empty list then proves nothing.
  const none = listed && inv.truncated ? "None reported" : "None";
  return (
    <Panel title="Network interfaces" description="The interfaces the edge reports, the addresses each holds, and which listeners and settings use each interface.">
      <div className="panel-table-group space-y-3">
        <ul aria-label="How current the interface report is" className="space-y-0.5">
          {lines.map((w) => (
            <li key={w.word} className="text-small">
              <StatusText tone={w.tone}>{w.word}</StatusText> <span className="text-muted-foreground">{w.text}</span>
            </li>
          ))}
        </ul>
        {items.length > 0 && listeners.data !== undefined && !!listeners.error && <RefetchError what="the listeners" error={listeners.error} onRetry={() => void listeners.refetch()} />}
        {items.length > 0 && <CollectionTable label="Interfaces the edge reports" columns={inventoryColumns(inv.state === "ok", none, edge, listeners)} rows={items} rowKey={(it) => it.name} rowLabel={(it) => it.name} />}
        {listed && (inv.state !== "ok" || inv.truncated) && items.length > 0 && (
          <p className="text-small text-muted-foreground">{inv.truncated ? "IP-bound listeners are shown only for addresses included in this report." : "IP-bound listeners are matched against the last reported addresses."}</p>
        )}
        <SettingsInterfaceCheck check={check} names={names} reportState={inv.state} edge={edge} />
      </div>
    </Panel>
  );
}
