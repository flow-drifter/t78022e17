// Choosing a shared upstream group where something other than a profile asks one (#11, decision
// record 0220): core's own resolver, the cross-check, a `dns` lookup provider. As the proxy
// picker (features/proxies/proxy-picker.tsx): a searchable dialog, and a new group made at the
// point of use. Each use takes only some groups (all encrypted, at most 8 upstreams, …): the
// others are listed, not offered, with why, and the chosen group's upstreams are shown in order
// with what each is.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { CheckIcon, ChevronsUpDownIcon, PlusIcon } from "lucide-react";
import { useEntities } from "@/api/queries";
import type { UpstreamDef, UpstreamGroupDef } from "@/api/types";
import { Field } from "@/components/patterns/field";
import { ErrorState } from "@/components/patterns/states";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { GROUP_STRATEGY, UPSTREAM_PROTOCOL, label } from "@/lib/terms";
import { joinBind } from "@/features/network/addresses";
import { groupTransport } from "@/features/network/references";
import { GroupForm } from "./group-page";

/** What a group's upstreams are, in words. */
const KIND = { encrypted: "encrypted", plain: "plain DNS", mixed: "mixed", unknown: "not known", empty: "empty" } as const;

/** The upstreams of a group in order, each with its protocol, address and (where it matters) operator. */
export function GroupMembers({ group, upstreams, operators, label: name }: { group: UpstreamGroupDef; upstreams: UpstreamDef[]; operators?: boolean; label: string }) {
  const by = new Map(upstreams.map((u) => [u.id ?? "", u]));
  const ids = group.upstreams ?? [];
  if (ids.length === 0) return <p className="text-small text-attention-foreground">This group lists no upstreams.</p>;
  return (
    <ol aria-label={name} className="divide-y rounded-md border text-body" data-slot="group-members">
      {ids.map((id, i) => {
        const u = by.get(id);
        return (
          <li key={id} className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 px-3 py-1.5">
            <span className="w-5 text-small tabular-nums text-muted-foreground">{i + 1}.</span>{" "}
            <span className="font-medium">
              <SafeText>{u?.name || id}</SafeText>
            </span>{" "}
            {u ? (
              <span className="text-small text-muted-foreground">
                · {label(UPSTREAM_PROTOCOL, u.protocol)} · <Mono>{joinBind(u.ip ?? "", u.port ?? 0)}</Mono>
                {u.tls_host ? (
                  <>
                    {" "}
                    · <Mono>{u.tls_host}</Mono>
                  </>
                ) : null}
                {operators && (
                  <>
                    {" "}
                    · run by <SafeText>{u.operator || "no operator given"}</SafeText>
                  </>
                )}
              </span>
            ) : (
              <span className="text-small text-attention-foreground">no upstream has this id</span>
            )}
          </li>
        );
      })}
    </ol>
  );
}

/** What a group is, in words: how many upstreams and of which kind. */
function groupWords(g: UpstreamGroupDef, all: UpstreamDef[]): string {
  const ids = g.upstreams ?? [];
  return `${ids.length} ${ids.length === 1 ? "upstream" : "upstreams"}, ${KIND[groupTransport(ids, all)]}`;
}

/** What a search finds a group by: its id and name, and its upstreams' names, addresses and TLS names. */
function groupText(g: UpstreamGroupDef, by: Map<string, UpstreamDef>): string[] {
  const members = (g.upstreams ?? []).flatMap((id) => {
    const u = by.get(id);
    return u ? [id, u.name ?? "", joinBind(u.ip ?? "", u.port ?? 0), u.tls_host ?? ""] : [id];
  });
  return [g.id ?? "", g.name ?? "", ...members];
}

/** The trigger's words: the chosen group, or what choosing one means while none is. */
function chosenWords(value: string | null, chosen: UpstreamGroupDef | undefined, all: UpstreamDef[], reading: boolean, noneLabel: string): string {
  if (chosen) return `${chosen.name || chosen.id} · ${groupWords(chosen, all)}`;
  if (!value) return noneLabel;
  return reading ? value : `${value} (not found)`;
}

/**
 * The groups to choose from, searched by name, id or an upstream's address, in a dialog (as the
 * proxy picker, `features/proxies/proxy-picker.tsx`): those this use takes, and the others not
 * offered, each with why. A new group is made at the point of use with the group's own form.
 */
function GroupDialog({
  value,
  purpose,
  problem,
  onChoose,
  onClose,
}: {
  value: string | null;
  purpose: React.ReactNode;
  problem: (ids: string[], upstreams: UpstreamDef[]) => string | null;
  onChoose: (id: string) => void;
  onClose: () => void;
}) {
  const groups = useEntities("upstream-groups");
  const upstreams = useEntities("upstreams");
  const [creating, setCreating] = React.useState(false);
  // A group made here that this use does not take: made, not chosen, and said why.
  const [refused, setRefused] = React.useState<{ name: string; why: string } | null>(null);
  const [query, setQuery] = React.useState("");
  const all = upstreams.data ?? [];
  const by = new Map(all.map((u) => [u.id ?? "", u]));
  const term = query.trim().toLowerCase();
  const matches = (groups.data ?? []).filter((g) => groupText(g, by).some((t) => t.toLowerCase().includes(term)));
  // Until the upstreams are read, whether a group is taken here is not known: none is offered.
  const why = (g: UpstreamGroupDef) => (upstreams.data ? problem(g.upstreams ?? [], upstreams.data) : "its upstreams are not read yet");
  const made = (id: string, g: UpstreamGroupDef) => {
    const no = why(g);
    if (no === null) {
      onChoose(id);
      return;
    }
    setCreating(false);
    setRefused({ name: g.name || id, why: no });
  };
  if (creating) return <NewGroupDialog onClose={() => setCreating(false)} onSaved={made} />;
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>Choose an upstream group</DialogTitle>
          <DialogDescription>{purpose}</DialogDescription>
        </DialogHeader>
        <Input autoFocus aria-label="Search upstream groups" placeholder="Search by name, id or an upstream's address" value={query} onChange={(e) => setQuery(e.target.value)} />
        {refused && (
          <p role="alert" className="text-small text-critical-foreground" data-slot="new-group-refused">
            The group {refused.name} was made, but it is not taken here: {refused.why}. Choose another group, or change its upstreams on its page.
          </p>
        )}
        <ul aria-label="Upstream groups" className="max-h-72 space-y-1 overflow-y-auto">
          {matches.map((g) => (
            <GroupOption key={g.id} group={g} upstreams={all} why={upstreams.data ? why(g) : null} offered={upstreams.data !== undefined} chosen={value === g.id} onChoose={() => onChoose(g.id ?? "")} />
          ))}
        </ul>
        <ReadNotes groups={groups} upstreams={upstreams} empty={!!groups.data && !!term && matches.length === 0} />
        <Button type="button" variant="outline" onClick={() => setCreating(true)}>
          <PlusIcon /> New upstream group
        </Button>
      </DialogContent>
    </Dialog>
  );
}

/** One group to choose: offered when this use takes it (the chosen one stays choosable), else not, with why. */
function GroupOption({ group, upstreams, why, offered, chosen, onChoose }: { group: UpstreamGroupDef; upstreams: UpstreamDef[]; why: string | null; offered: boolean; chosen: boolean; onChoose: () => void }) {
  return (
    <li>
      <Button type="button" variant="ghost" className="h-auto w-full justify-between gap-3 py-2 text-left whitespace-normal" disabled={(!offered || why !== null) && !chosen} onClick={onChoose}>
        <span className="min-w-0">
          <span className="block font-medium">
            <SafeText>{group.name || group.id}</SafeText>
          </span>{" "}
          <span className="block text-small text-muted-foreground">
            {offered ? groupWords(group, upstreams) : `${(group.upstreams ?? []).length} upstreams`}
            {why ? ` · not taken: ${why}` : ""}
          </span>
        </span>
        {chosen && <CheckIcon aria-label="chosen" />}
      </Button>
    </li>
  );
}

type Read = { isPending: boolean; error: unknown; refetch: () => unknown };

/** Whether the groups and their upstreams are read: being read, failed (with Retry), or nothing matching the search. */
function ReadNotes({ groups, upstreams, empty }: { groups: Read; upstreams: Read; empty: boolean }) {
  return (
    <>
      {(groups.isPending || upstreams.isPending) && <output className="text-small text-muted-foreground">Reading the upstream groups and their upstreams…</output>}
      {groups.error ? <ErrorState error={groups.error} onRetry={() => void groups.refetch()} /> : null}
      {upstreams.error ? <ErrorState error={upstreams.error} onRetry={() => void upstreams.refetch()} /> : null}
      {empty && <p className="text-small text-muted-foreground">No upstream group matches.</p>}
    </>
  );
}

/** A new upstream group made where it is needed, with the group page's own form; once saved, it is the one chosen if this use takes it. */
function NewGroupDialog({ onClose, onSaved }: { onClose: () => void; onSaved: (id: string, group: UpstreamGroupDef) => void }) {
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>New upstream group</DialogTitle>
          <DialogDescription>Its upstreams are chosen from those under Upstreams. Saving it chooses it here.</DialogDescription>
        </DialogHeader>
        <GroupForm onSaved={onSaved} onCancel={onClose} />
      </DialogContent>
    </Dialog>
  );
}

function ReadingNote({ failed }: { failed: boolean }) {
  return <p className="text-small text-muted-foreground">{failed ? "The upstream groups could not be read, so only the stored choice is shown." : "Reading the upstream groups…"}</p>;
}

/** The chosen group: why this use refuses it, if it does, its upstreams in order, what the use says about them, and a link to open it. */
function ChosenGroup({ group, upstreams, why, operators, children }: { group: UpstreamGroupDef; upstreams: UpstreamDef[]; why: string | null; operators?: boolean; children?: React.ReactNode }) {
  const name = group.name || group.id;
  return (
    <>
      {why && (
        <p role="alert" className="text-small text-critical-foreground" data-slot="group-refused">
          Core refuses this group here: {why}.
        </p>
      )}
      <p className="text-small text-muted-foreground">Its upstreams, in the group&apos;s order ({label(GROUP_STRATEGY, group.strategy ?? "fastest")}):</p>
      <GroupMembers group={group} upstreams={upstreams} operators={operators} label={`Upstreams of ${name}`} />
      {children}
      <p className="text-small">
        <Link to="/upstream-groups/$groupId" params={{ groupId: group.id ?? "" }} className="underline underline-offset-2">
          Open the group {name}
        </Link>
      </p>
    </>
  );
}

/**
 * A group picker: a button with the chosen group that opens the searchable dialog (the groups
 * this use takes, the others listed with why, and a new group made in place), the chosen
 * group's upstreams below, and a link to open it. `children` gets the chosen group and its
 * upstreams, for what this use says about them (a warning). `field.id` is the trigger's, so the
 * error summary lands on it.
 */
export function GroupPicker({
  label: name,
  help,
  purpose,
  field,
  value,
  onChange,
  problem,
  noneLabel = "Choose an upstream group",
  operators,
  children,
}: {
  label: string;
  help?: React.ReactNode;
  /** What the group is for here, said in the dialog. */
  purpose: React.ReactNode;
  field: { id: string; error: string | null };
  value: string | null;
  onChange: (id: string | null) => void;
  /** Why this use cannot take a group (its upstream ids), or null. */
  problem: (ids: string[], upstreams: UpstreamDef[]) => string | null;
  noneLabel?: string;
  /** Show who runs each upstream (the cross-check's independence). */
  operators?: boolean;
  children?: (group: UpstreamGroupDef, upstreams: UpstreamDef[]) => React.ReactNode;
}) {
  const groups = useEntities("upstream-groups");
  const upstreams = useEntities("upstreams");
  const [open, setOpen] = React.useState(false);
  const all = upstreams.data ?? [];
  const chosen = (groups.data ?? []).find((g) => g.id === value);
  const reading = groups.data === undefined || upstreams.data === undefined;
  const unread = groups.error ?? upstreams.error;
  return (
    <div className="space-y-2 rounded-md border p-3" data-slot="group-picker">
      <Field label={name} help={help} id={field.id} error={field.error} after={reading && <ReadingNote failed={!!unread} />}>
        {(control) => (
          <Button {...control} type="button" variant="outline" className="w-full justify-between sm:w-96" onClick={() => setOpen(true)}>
            <SafeText>{chosenWords(value, chosen, all, reading, noneLabel)}</SafeText>
            <ChevronsUpDownIcon />
          </Button>
        )}
      </Field>
      {value && !reading && !chosen && <p className="text-small text-critical-foreground">No upstream group has the id {value}: choose another one.</p>}
      {chosen && (
        <ChosenGroup group={chosen} upstreams={all} why={upstreams.data ? problem(chosen.upstreams ?? [], all) : null} operators={operators}>
          {children?.(chosen, all)}
        </ChosenGroup>
      )}
      {open && (
        <GroupDialog
          value={value}
          purpose={purpose}
          problem={problem}
          onClose={() => setOpen(false)}
          onChoose={(id) => {
            onChange(id);
            setOpen(false);
          }}
        />
      )}
    </div>
  );
}
