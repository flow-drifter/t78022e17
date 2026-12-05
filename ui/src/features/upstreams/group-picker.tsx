// Choosing a shared upstream group (#11, decision record 0220): a profile's, a forward zone's,
// core's own resolver, the cross-check, a `dns` lookup provider. As the proxy
// picker (features/proxies/proxy-picker.tsx): a searchable dialog, and a new group made at the
// point of use. Each use takes only some groups (all encrypted, at most 8 upstreams, …): the
// others are listed, not offered, with why, and the chosen group's upstreams are shown in order
// with what each is.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { CheckIcon, PlusIcon } from "lucide-react";
import { qk, useEntities } from "@/api/queries";
import type { UpstreamDef, UpstreamGroupDef } from "@/api/types";
import { Field } from "@/components/patterns/field";
import { ErrorState } from "@/components/patterns/states";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { GROUP_STRATEGY, UPSTREAM_PROTOCOL, label } from "@/lib/terms";
import { joinBind } from "@/features/network/addresses";
import { presetRefOf } from "@/features/lists/inherit";
import type { PresetInfo } from "@/features/lists/live";
import { groupTransport } from "@/features/network/references";
import { useIfMounted } from "@/lib/if-mounted";
import { useGroupPresets } from "./data";
import { GroupForm } from "./group-page";
import { PresetLink } from "@/features/presets/preset-link";

/** A group's preset by title and id, from the group presets core lists; null without one. */
function presetOf(g: UpstreamGroupDef, presets: PresetInfo[] | undefined): { id: string; title: string } | null {
  const ref = presetRefOf(g);
  if (!ref) return null;
  return { id: ref.id, title: presets?.find((p) => p.id === ref.id)?.title ?? ref.id };
}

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

/** The button's words while no group is shown: what choosing one means, or the stored id being read or not found. */
function emptyWords(value: string | null, reading: boolean, noneLabel: string): string {
  if (!value) return `${noneLabel}…`;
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
  suggest,
  onChoose,
  onClose,
}: {
  value: string | null;
  purpose: React.ReactNode;
  problem: (ids: string[], upstreams: UpstreamDef[]) => string | null;
  suggest?: string | null;
  onChoose: (id: string) => void;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const groups = useEntities("upstream-groups");
  const upstreams = useEntities("upstreams");
  const presets = useGroupPresets();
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
    // The new group's members are upstreams core has just made: judged with the upstreams read again.
    const fresh = qc.getQueryData<UpstreamDef[]>(qk.config("upstreams")) ?? upstreams.data;
    // The read after the save can fail, leaving the list from before: a member it lacks cannot be
    // judged here, so the group is made but not chosen until its upstreams are read.
    const unread = !fresh || (g.upstreams ?? []).some((u) => !fresh.some((x) => x.id === u));
    if (unread) {
      void qc.invalidateQueries({ queryKey: qk.config("upstreams") });
      setCreating(false);
      setRefused({ name: g.name || id, why: "its upstreams couldn't be read to check it; choose it from the list once they are" });
      return;
    }
    const no = problem(g.upstreams ?? [], fresh);
    if (no === null) {
      onChoose(id);
      return;
    }
    setCreating(false);
    setRefused({ name: g.name || id, why: no });
  };
  if (creating) return <NewGroupDialog suggest={suggest} onClose={() => setCreating(false)} onSaved={made} />;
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
            <GroupOption key={g.id} group={g} upstreams={all} preset={presetOf(g, presets.data)} why={upstreams.data ? why(g) : null} offered={upstreams.data !== undefined} chosen={value === g.id} onChoose={() => onChoose(g.id ?? "")} />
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

/**
 * One group to choose, by name and id, with how many upstreams of which kind and its preset
 * ("Preset: Quad9 (`quad9`)", a link to the presets): offered when this use takes it (the chosen
 * one stays choosable), else not, with why.
 */
function GroupOption({ group, upstreams, preset, why, offered, chosen, onChoose }: { group: UpstreamGroupDef; upstreams: UpstreamDef[]; preset: { id: string; title: string } | null; why: string | null; offered: boolean; chosen: boolean; onChoose: () => void }) {
  return (
    <li className="flex items-center gap-2" data-slot="group-option">
      <Button type="button" variant="ghost" className="h-auto min-w-0 flex-1 justify-between gap-3 py-2 text-left whitespace-normal" disabled={(!offered || why !== null) && !chosen} onClick={onChoose}>
        <span className="min-w-0">
          <span className="block">
            <span className="font-medium">
              <SafeText>{group.name || group.id}</SafeText>
            </span>{" "}
            <Mono className="text-small text-muted-foreground">{group.id}</Mono>
          </span>{" "}
          <span className="block text-small text-muted-foreground">
            {offered ? groupWords(group, upstreams) : `${(group.upstreams ?? []).length} upstreams`}
            {why ? ` · not taken: ${why}` : ""}
          </span>
        </span>
        {chosen && <CheckIcon aria-label="chosen" />}
      </Button>
      {preset && <PresetLink kind="group" title={preset.title} id={preset.id} badge className="shrink-0" />}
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

/**
 * A new upstream group made where it is needed (#12): from a group preset (its parameters, a name
 * and an id, and a preview of the members core will build) or of the admin's own upstreams. Once
 * saved, it is the one chosen if this use takes it. `suggest` is the preset it starts on.
 */
function NewGroupDialog({ suggest, onClose, onSaved }: { suggest?: string | null; onClose: () => void; onSaved: (id: string, group: UpstreamGroupDef) => void }) {
  // A save that completes after the dialog was dismissed chooses nothing.
  const ifOpen = useIfMounted();
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>New upstream group</DialogTitle>
          <DialogDescription>Start from a preset: the group inherits its upstreams and settings and follows the preset&apos;s later changes. Or start empty and choose your own upstreams. Saving it chooses it here.</DialogDescription>
        </DialogHeader>
        <GroupForm compact suggest={suggest} onSaved={ifOpen(onSaved)} onCancel={onClose} />
      </DialogContent>
    </Dialog>
  );
}

function ReadingNote({ failed }: { failed: boolean }) {
  return <p className="text-small text-muted-foreground">{failed ? "The upstream groups could not be read, so only the stored choice is shown." : "Reading the upstream groups…"}</p>;
}

/** The chosen group in words, read-only: its name, its id, how many upstreams of which kind, and its preset. */
function ChosenSummary({ id, group, upstreams, preset }: { id: string; group: UpstreamGroupDef; upstreams: UpstreamDef[]; preset: { id: string; title: string } | null }) {
  return (
    <span id={id} className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1" data-slot="chosen-group">
      <span className="min-w-0">
        <span className="font-medium">
          <SafeText>{group.name || group.id}</SafeText>
        </span>{" "}
        <Mono className="text-small text-muted-foreground">{group.id}</Mono>
        <span className="block text-small text-muted-foreground">{groupWords(group, upstreams)}</span>
      </span>
      {preset && <PresetLink kind="group" title={preset.title} id={preset.id} badge />}
    </span>
  );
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
 * A group picker: the chosen group, read-only (name, id, how many upstreams of which kind, its
 * preset), with Change, which opens the searchable dialog (the groups this use takes, the others
 * listed with why, and a new group made in place); "Choose an upstream group…" while none is.
 * Never a dropdown: the list grows, and a dialog works at phone width. The chosen group's
 * upstreams are below, with a link to open it. `children` gets the chosen group and its
 * upstreams, for what this use says about them (a warning). `field.id` is the button's (named by
 * the field's label), so the error summary lands on it.
 */
export function GroupPicker({
  label: name,
  help,
  required,
  purpose,
  field,
  value,
  onChange,
  problem,
  noneLabel = "Choose an upstream group",
  operators,
  suggest,
  children,
}: {
  label: string;
  help?: React.ReactNode;
  /** The use needs a group (a profile, a forward zone): the field is marked required. */
  required?: boolean;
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
  /** The group preset a new group made here starts on (a lookup provider from the same service's preset). */
  suggest?: string | null;
  children?: (group: UpstreamGroupDef, upstreams: UpstreamDef[]) => React.ReactNode;
}) {
  const groups = useEntities("upstream-groups");
  const upstreams = useEntities("upstreams");
  const presets = useGroupPresets();
  const [open, setOpen] = React.useState(false);
  const all = upstreams.data ?? [];
  const chosen = (groups.data ?? []).find((g) => g.id === value);
  const reading = groups.data === undefined || upstreams.data === undefined;
  const unread = groups.error ?? upstreams.error;
  return (
    <div className="space-y-2 rounded-md border p-3" data-slot="group-picker">
      <Field label={name} help={help} required={required} id={field.id} error={field.error} after={reading && <ReadingNote failed={!!unread} />}>
        {(control) =>
          chosen && !reading ? (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
              <ChosenSummary id={`${field.id}-chosen`} group={chosen} upstreams={all} preset={presetOf(chosen, presets.data)} />
              <Button {...control} aria-describedby={[`${field.id}-chosen`, control["aria-describedby"]].filter(Boolean).join(" ")} type="button" variant="outline" size="sm" onClick={() => setOpen(true)}>
                Change
              </Button>
            </div>
          ) : (
            <Button {...control} type="button" variant="outline" className="w-full justify-start font-normal sm:w-96" onClick={() => setOpen(true)}>
              <SafeText>{emptyWords(value, reading, noneLabel)}</SafeText>
            </Button>
          )
        }
      </Field>
      {value && !reading && !chosen && <p className="text-small text-critical-foreground">No upstream group has the id {value}: choose another one.</p>}
      {chosen && !reading && (
        <ChosenGroup group={chosen} upstreams={all} why={problem(chosen.upstreams ?? [], all)} operators={operators}>
          {children?.(chosen, all)}
        </ChosenGroup>
      )}
      {open && (
        <GroupDialog
          value={value}
          purpose={purpose}
          problem={problem}
          suggest={suggest}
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
