// Choosing a shared upstream group where something other than a profile asks one (#11, decision
// record 0220): core's own resolver, the cross-check, a `dns` lookup provider. Each takes only
// some groups (all encrypted, at most 8 upstreams, …): the others are listed, not offered, with
// why, and the chosen group's upstreams are shown in order with what each is.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useEntities } from "@/api/queries";
import type { UpstreamDef, UpstreamGroupDef } from "@/api/types";
import { Field } from "@/components/patterns/field";
import { IdSelect } from "@/components/patterns/select";
import { Mono, SafeText } from "@/components/patterns/text";
import { GROUP_STRATEGY, UPSTREAM_PROTOCOL, label } from "@/lib/terms";
import { joinBind } from "@/features/network/addresses";
import { groupTransport } from "@/features/network/references";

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

/**
 * A group picker: the groups that exist, those `problem` refuses listed but not offered (with
 * why), the chosen group's upstreams below, and links to open it or make a new one. `children`
 * gets the chosen group and its upstreams, for what this use says about them (a warning).
 */
export function GroupPicker({
  label: name,
  help,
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
  const all = upstreams.data ?? [];
  const chosen = (groups.data ?? []).find((g) => g.id === value);
  const why = chosen && upstreams.data ? problem(chosen.upstreams ?? [], all) : null;
  const reading = groups.data === undefined || upstreams.data === undefined;
  return (
    <div className="space-y-2 rounded-md border p-3" data-slot="group-picker">
      <Field
        label={name}
        help={help}
        id={field.id}
        error={field.error}
        after={
          reading ? (
            <p className="text-small text-muted-foreground">{groups.error || upstreams.error ? "The upstream groups could not be read, so only the stored choice is shown." : "Reading the upstream groups…"}</p>
          ) : null
        }
      >
        {(control) => (
          <IdSelect
            {...control}
            className="w-full max-w-md"
            value={value}
            onChange={onChange}
            nullable
            noneLabel={noneLabel}
            options={(groups.data ?? []).map((g) => {
              const ids = g.upstreams ?? [];
              const no = upstreams.data ? problem(ids, all) : null;
              const what = `${ids.length} ${ids.length === 1 ? "upstream" : "upstreams"}, ${KIND[groupTransport(ids, all)]}`;
              return { value: g.id ?? "", label: `${g.name || g.id} (${what})${no ? `: not taken, ${no}` : ""}`, disabled: no !== null && g.id !== value };
            })}
          />
        )}
      </Field>
      {value && !reading && !chosen && <p className="text-small text-critical-foreground">No upstream group has the id {value}: choose another one.</p>}
      {chosen && (
        <>
          {why && (
            <p role="alert" className="text-small text-critical-foreground" data-slot="group-refused">
              Core refuses this group here: {why}.
            </p>
          )}
          <p className="text-small text-muted-foreground">Its upstreams, in the group&apos;s order ({label(GROUP_STRATEGY, chosen.strategy ?? "fastest")}):</p>
          <GroupMembers group={chosen} upstreams={all} operators={operators} label={`Upstreams of ${chosen.name || chosen.id}`} />
          {children?.(chosen, all)}
        </>
      )}
      <p className="flex flex-wrap gap-x-4 text-small">
        {chosen && (
          <Link to="/upstream-groups/$groupId" params={{ groupId: chosen.id ?? "" }} className="underline underline-offset-2">
            Open the group {chosen.name || chosen.id}
          </Link>
        )}
        <Link to="/new/upstream-group" className="underline underline-offset-2">
          New upstream group
        </Link>
      </p>
    </div>
  );
}
