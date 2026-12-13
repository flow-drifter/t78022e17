// Choosing networks where a list of them is asked for (decision record 0220, "Networks"): a
// profile's admitted sources, an edge's firewall lists and Settings' allow lists. The chosen
// references are chips with × (the field holds several); Add opens a searchable dialog, as the
// other pickers do (features/proxies/proxy-picker.tsx), never a long dropdown, so it works on a
// phone: the built-in networks, the admin's, client entries where the field takes them, and a new
// network made in place, which is then chosen.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { CheckIcon, PlusIcon, UserIcon, WaypointsIcon, XIcon } from "lucide-react";
import { useEntities } from "@/api/queries";
import type { ClientDef, NetworkDef, SourceRef } from "@/api/types";
import type { ControlProps } from "@/components/patterns/field";
import { ErrorState } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { useIfMounted } from "@/lib/if-mounted";
import { cn } from "@/lib/utils";
import { clientSummary, entrySummary, isClientRef, networksWithMacs, orderNetworks, refKey, refLabel, sameRef } from "./model";
import { NetworkForm } from "./network-page";

/** One reference as a chip: its icon, its name (or that it names nothing), and × to take it out. */
function Chip({ r, label, missing, disabled, onRemove }: { r: SourceRef; label: string; missing: boolean; disabled?: boolean; onRemove: () => void }) {
  const Icon = isClientRef(r) ? UserIcon : WaypointsIcon;
  return (
    <li className={cn("inline-flex max-w-full items-center gap-1 rounded bg-secondary px-1.5 py-0.5 text-caption", missing && "bg-critical/10 text-critical-foreground")} data-slot="network-chip">
      <Icon aria-hidden className="size-3 shrink-0 text-muted-foreground" />
      <span className="truncate">
        <SafeText>{label}</SafeText>
      </span>
      {!disabled && (
        <button type="button" className="text-muted-foreground hover:text-foreground" aria-label={`Remove ${label}`} onClick={onRemove}>
          <XIcon className="size-3" />
        </button>
      )}
    </li>
  );
}

/** One choice in the dialog: chosen or not, with what it holds. */
function Option({ icon: Icon, name, detail, chosen, onToggle }: { icon: typeof UserIcon; name: string; detail: string; chosen: boolean; onToggle: () => void }) {
  return (
    <li>
      <Button type="button" variant="ghost" aria-pressed={chosen} className="h-auto w-full justify-between gap-3 py-2 text-left whitespace-normal" onClick={onToggle}>
        <span className="flex min-w-0 items-start gap-2">
          <Icon aria-hidden className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
          <span className="min-w-0">
            <span className="block font-medium">
              <SafeText>{name}</SafeText>
            </span>
            <span className="block font-mono text-caption text-muted-foreground">
              <SafeText>{detail}</SafeText>
            </span>
          </span>
        </span>
        {chosen && <CheckIcon aria-label="chosen" className="shrink-0" />}
      </Button>
    </li>
  );
}

function Group({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section aria-label={title} className="space-y-1">
      <h3 className="px-1 text-caption font-medium text-muted-foreground">{title}</h3>
      <ul aria-label={title} className="space-y-0.5">
        {children}
      </ul>
    </section>
  );
}

/** What a search finds a network by: its name, id and entries. */
const networkText = (n: NetworkDef) => [n.id, n.name, ...n.entries];
const clientText = (c: ClientDef) => [c.name ?? "", ...(c.macs ?? []), ...(c.source_ips ?? [])];

/** A new network made where it is needed; one saved after the dialog was dismissed is not added. */
function NewNetworkDialog({ onClose, onSaved }: { onClose: () => void; onSaved: (n: NetworkDef) => void }) {
  const ifOpen = useIfMounted();
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>New network</DialogTitle>
          <DialogDescription>A named set of address ranges and MAC addresses. Profiles, edges and Settings refer to it by name, so a change here reaches all of them.</DialogDescription>
        </DialogHeader>
        <NetworkForm saveLabel="Create and add" onCancel={onClose} onSaved={ifOpen(onSaved)} />
      </DialogContent>
    </Dialog>
  );
}

/**
 * The dialog: a search, then the built-in networks, the admin's networks and (where taken) the
 * client entries, each toggled in or out of the list at once; "New network" makes one in place.
 */
function PickerDialog({ title, purpose, value, onChange, allowClients, onClose }: { title: string; purpose: React.ReactNode; value: SourceRef[]; onChange: (v: SourceRef[]) => void; allowClients: boolean; onClose: () => void }) {
  const networks = useEntities("networks");
  const clients = useEntities("clients");
  const [query, setQuery] = React.useState("");
  const [creating, setCreating] = React.useState(false);
  const term = query.trim().toLowerCase();
  const hit = (texts: string[]) => term === "" || texts.some((t) => t.toLowerCase().includes(term));
  const ordered = orderNetworks(networks.data ?? []);
  const builtIn = ordered.filter((n) => n.system && hit(networkText(n)));
  const mine = ordered.filter((n) => !n.system && hit(networkText(n)));
  const people = allowClients ? (clients.data ?? []).filter((c) => hit(clientText(c))) : [];
  const has = (r: SourceRef) => value.some((x) => sameRef(x, r));
  const toggle = (r: SourceRef) => onChange(has(r) ? value.filter((x) => !sameRef(x, r)) : [...value, r]);
  if (creating) {
    return (
      <NewNetworkDialog
        onClose={() => setCreating(false)}
        onSaved={(n) => {
          if (!has({ network: n.id })) onChange([...value, { network: n.id }]);
          setCreating(false);
        }}
      />
    );
  }
  const none = networks.data && (!allowClients || clients.data) && term !== "" && builtIn.length + mine.length + people.length === 0;
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto" data-slot="network-picker">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{purpose}</DialogDescription>
        </DialogHeader>
        <Input autoFocus aria-label={allowClients ? "Search networks and clients" : "Search networks"} placeholder={allowClients ? "Search networks and clients" : "Search networks"} value={query} onChange={(e) => setQuery(e.target.value)} />
        <div className="space-y-3">
          {builtIn.length > 0 && (
            <Group title="Built-in networks">
              {builtIn.map((n) => (
                <Option key={n.id} icon={WaypointsIcon} name={n.name} detail={entrySummary(n.entries)} chosen={has({ network: n.id })} onToggle={() => toggle({ network: n.id })} />
              ))}
            </Group>
          )}
          {mine.length > 0 && (
            <Group title="Your networks">
              {mine.map((n) => (
                <Option key={n.id} icon={WaypointsIcon} name={n.name} detail={entrySummary(n.entries)} chosen={has({ network: n.id })} onToggle={() => toggle({ network: n.id })} />
              ))}
            </Group>
          )}
          {people.length > 0 && (
            <Group title="Clients">
              {people.map((c) => (
                <Option key={c.name} icon={UserIcon} name={c.name ?? ""} detail={clientSummary(c)} chosen={has({ client: c.name ?? "" })} onToggle={() => toggle({ client: c.name ?? "" })} />
              ))}
            </Group>
          )}
          {(networks.isPending || (allowClients && clients.isPending)) && <output className="text-small text-muted-foreground">Reading the networks{allowClients ? " and client entries" : ""}…</output>}
          {networks.error ? <ErrorState error={networks.error} onRetry={() => void networks.refetch()} /> : null}
          {allowClients && clients.error ? <ErrorState error={clients.error} onRetry={() => void clients.refetch()} /> : null}
          {none && <p className="text-small text-muted-foreground">Nothing matches.</p>}
        </div>
        <DialogFooter className="gap-2 sm:justify-between">
          <Button type="button" variant="outline" onClick={() => setCreating(true)}>
            <PlusIcon /> New network…
          </Button>
          <Button type="button" onClick={onClose}>
            Done
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/**
 * A list of networks (and, with `allowClients`, client entries) as chips, with Add opening the
 * picker's dialog. `empty` says what no choice means ("Nobody: the export is off"). With
 * `addressOnly` the field sees addresses only, and a chosen network with MAC addresses is said to
 * have them left out. `control.id` is the Add button's, so the field's error summary lands on it;
 * `label` (the field's) names the button "Add to …".
 */
export function NetworkPicker({
  value,
  onChange,
  title = "Choose networks",
  label,
  purpose,
  allowClients = false,
  addressOnly = false,
  empty = "None",
  disabled,
  ...control
}: Readonly<
  Partial<ControlProps> & {
    value: SourceRef[];
    onChange: (v: SourceRef[]) => void;
    title?: string;
    /** The field's label, for the Add button's name. */
    label?: string;
    purpose: React.ReactNode;
    allowClients?: boolean;
    addressOnly?: boolean;
    empty?: string;
    disabled?: boolean;
  }
>) {
  const networks = useEntities("networks");
  const clients = useEntities("clients");
  const [open, setOpen] = React.useState(false);
  const missing = (r: SourceRef) => (isClientRef(r) ? !!clients.data && !clients.data.some((c) => c.name === r.client) : !!networks.data && !networks.data.some((n) => n.id === r.network));
  const macs = addressOnly && networks.data ? networksWithMacs(value.filter((r): r is { network: string } => !isClientRef(r)), networks.data) : [];
  return (
    <div className="space-y-1.5">
      <div className={cn("flex min-h-9 w-full max-w-xl flex-wrap items-center gap-1 rounded-md border border-input px-2 py-1 text-body shadow-xs", control["aria-invalid"] && "border-critical", disabled && "opacity-50")} data-slot="network-picker-field">
        {value.length === 0 ? (
          <span className="flex-1 px-0.5 text-muted-foreground">{empty}</span>
        ) : (
          <ul className="flex flex-1 flex-wrap gap-1" aria-label="Chosen">
            {value.map((r) => (
              <Chip key={refKey(r)} r={r} label={refLabel(r, networks.data, allowClients ? clients.data : undefined)} missing={missing(r)} disabled={disabled} onRemove={() => onChange(value.filter((x) => !sameRef(x, r)))} />
            ))}
          </ul>
        )}
        {!disabled && (
          <Button {...control} aria-label={label ? `Add to ${label}` : undefined} type="button" variant="ghost" size="sm" className="ml-auto h-7 px-2" onClick={() => setOpen(true)}>
            <PlusIcon /> Add
          </Button>
        )}
      </div>
      {value.some(missing) && <p className="text-small text-critical-foreground">A chosen network or client entry no longer exists: remove it, or core refuses the save.</p>}
      {macs.length > 0 && (
        <p className="text-small text-attention-foreground">
          {macs.map((n) => n.name).join(", ")} {macs.length === 1 ? "holds" : "hold"} MAC addresses, which don&apos;t apply here: only {macs.length === 1 ? "its" : "their"} address ranges do.{" "}
          <Link to="/network-lists" className="underline underline-offset-2">
            Networks
          </Link>
        </p>
      )}
      {open && <PickerDialog title={title} purpose={purpose} value={value} onChange={onChange} allowClients={allowClients} onClose={() => setOpen(false)} />}
    </div>
  );
}
