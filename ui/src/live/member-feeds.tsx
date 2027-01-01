import { type ReactNode, useEffect, useRef, useState } from "react";
import { Check, ChevronDown } from "lucide-react";
import { useEntities } from "@/api/queries/entities";
import { useFeedStatuses } from "@/api/queries/lists";
import type { BundlePurpose } from "@/api/schema";
import type { BundleFeed, FeedDef, FeedStatus, FormatInfo } from "@/api/types";
import { disabledLabel, feedSource, sum } from "@/features/feeds/state";
import { label as termLabel, options, RULE_TYPE, TIER } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { Choice, DisabledMark, editMark, HeaderLink, ListSearch, Toggle } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { useView } from "../../console/view-state";
import { type BundleTier, memberTier, sameBundleFeeds } from "./bundle-helpers";
import { feedFormatLabel } from "./download-url";
import { ColumnHeader } from "./list-page";
import { availableFeedRuleTypes, effectiveMemberRuleTypes, type FeedMemberRuleType } from "./permanent-rule";
import { type SortableColumn, sortedList } from "./sorting";

export type CompatibleFeed = FeedDef & { id: string };

interface Edits {
  toggle: (id: string) => void;
  toggleRuleType: (feed: CompatibleFeed, type: FeedMemberRuleType) => void;
  setTier: (id: string, tier: BundleTier) => void;
}

interface Row {
  feed: CompatibleFeed;
  name: string;
  /** Its entry in the draft, where the bundle has the feed. */
  member: BundleFeed | undefined;
  saved: BundleFeed | undefined;
  /** Whether it stands with the feeds of the bundle, which an edit leaves as it is. */
  placed: boolean;
  /** One of Picket's defaults: it is switched off, not removed. */
  picket: boolean;
  /** The feed is gone, such as one deleted elsewhere. It can only be removed. */
  missing: boolean;
  available: FeedMemberRuleType[];
  types: FeedMemberRuleType[];
  records: number | undefined;
  /** What it is sorted by, which an edit leaves as it is. */
  order: { tier: BundleTier; records: number | undefined };
}

const NAME: SortableColumn<Row> = { column: "name", name: "Feed", value: (row) => row.name };
const STORAGE: SortableColumn<Row> = {
  column: "storage",
  name: "Storage",
  className: "member-storage",
  value: (row) => Object.keys(TIER).indexOf(row.order.tier),
};
const RECORDS: SortableColumn<Row> = {
  column: "records",
  name: "Records",
  className: "member-records",
  value: (row) => row.order.records,
  desc: true,
};

/** How many of a feed's records the bundle takes: those of its rule types, and the signatures for its rules file. */
function recordsOf(feed: FeedDef, status: FeedStatus | undefined, types: readonly FeedMemberRuleType[], purpose: BundlePurpose = "block") {
  if (!status) return undefined;
  // It takes every rule.
  if (purpose === "ignore") return sum(status.totals);
  const rulesFile = purpose !== "reference" && purpose !== "lookup_scope" && feed.modes?.suricata?.mode !== "drop";
  return types.reduce((total, type) => total + (status.totals[type] ?? 0), rulesFile ? status.original_signatures : 0);
}

const byFeed = <T extends { feed: string }>(items: readonly T[] | null | undefined) => new Map(items?.map((item) => [item.feed, item]));

const isEdited = ({ member, saved }: Row) =>
  member && saved ? !sameBundleFeeds([member], [saved]) : member !== saved;

function RuleTypes({ row: { feed, name, available, types }, onToggle }: Readonly<{ row: Row; onToggle: Edits["toggleRuleType"] }>) {
  return (
    <div className="row member-rules">
      <small>Rule types</small>
      {available.map((type) => {
        const on = types.includes(type);
        const last = on && types.length === 1;
        return (
          <button
            key={type}
            type="button"
            aria-label={`${name}: ${type}`}
            aria-pressed={on}
            aria-disabled={last}
            title={last ? "At least one rule type is required" : undefined}
            onClick={() => { if (!last) onToggle(feed, type); }}
          >
            {on && <Check size={13} />}
            {termLabel(RULE_TYPE, type)}
          </button>
        );
      })}
    </div>
  );
}

function MemberDetails({ row, tier, edits, go }: Readonly<{ row: Row; tier: BundleTier | undefined; edits: Edits; go: Go }>) {
  const { feed, name } = row;
  const remove = () => edits.toggle(feed.id);
  return (
    <>
      {row.available.length > 0 && <RuleTypes row={row} onToggle={edits.toggleRuleType} />}
      {tier && (
        <div className="row">
          <small>Storage</small>
          <Choice
            small
            label={`${name}: storage tier`}
            value={tier}
            options={options(TIER)}
            onChange={(next) => edits.setTier(feed.id, next as BundleTier)}
          />
        </div>
      )}
      <div className="line-tools">
        {!row.missing && <HeaderLink link={go.link("feeds", feed.id)} label="Open feed" />}
        {row.picket ? (
          <Toggle label="In this bundle" value onChange={remove} />
        ) : (
          <button type="button" className="action secondary" aria-label={row.saved ? undefined : `Undo adding ${name}`} onClick={remove}>
            {row.saved ? "Remove from bundle" : "Undo"}
          </button>
        )}
      </div>
    </>
  );
}

/** Puts a feed into the bundle, or back into it. */
function AddFeed({ row: { name, picket, saved }, onAdd }: Readonly<{ row: Row; onAdd: () => void }>) {
  if (picket) return <Toggle inline label={`${name} in this bundle`} value={false} onChange={onAdd} />;
  return (
    <button type="button" className="text-link" aria-label={saved ? `Undo removing ${name}` : `Add ${name}`} onClick={onAdd}>
      {saved ? "Undo" : "Add"}
    </button>
  );
}

/**
 * The feeds of a bundle, and below them those that it can take. One search finds both. It all edits
 * the bundle's draft, so a feed that is changed, added or removed stays in its place until the save, the next click on a heading or
 * the undo of the last change.
 */
export function MemberFeeds({ saved, current, picket, compatible, purpose, formats, edits, go, hidden }: Readonly<{
  saved: readonly BundleFeed[];
  current: readonly BundleFeed[];
  /** Picket's entries, on or off. */
  picket: ReadonlySet<string>;
  compatible: readonly CompatibleFeed[];
  purpose: BundlePurpose | undefined;
  formats?: readonly FormatInfo[];
  edits: Edits;
  go: Go;
  /** Another tab is open: it keeps its state, and draws no rows at each key typed there. */
  hidden: boolean;
}>) {
  const sources = useEntities("feed-providers").data;
  const statuses = useFeedStatuses().data;
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [order, setOrder] = useView("order");
  /** The draft of the last click on a heading. Without one the rows are sorted by what is saved. */
  const [sorted, setSorted] = useState<readonly BundleFeed[] | null>(null);
  if (sorted && current === saved) setSorted(null);
  const table = useRef<HTMLTableElement>(null);
  const toggled = useRef<string | null>(null);
  // The control that was used is gone, so the focus goes to the one that the feed has now.
  useEffect(() => {
    if (toggled.current === null) return;
    const row = table.current?.querySelector(`[data-feed="${CSS.escape(toggled.current)}"]`);
    toggled.current = null;
    row?.querySelector<HTMLElement>("button, [role=switch]")?.focus({ preventScroll: true });
  });

  if (hidden) return null;

  const hasStorage = (purpose ?? "block") === "block";
  const term = search.trim().toLowerCase();
  const [members, savedMembers, sortedMembers, statusOf] = [byFeed(current), byFeed(saved), byFeed(sorted), byFeed(statuses)];
  const known = new Set(compatible.map(({ id }) => id));
  const gone = [...new Set([...savedMembers.keys(), ...members.keys()])].filter((id) => !known.has(id));
  const names = new Map<string, number>();
  for (const { name = "" } of compatible) names.set(name, (names.get(name) ?? 0) + 1);
  const matching = [...compatible, ...gone.map((id): CompatibleFeed => ({ id, name: id }))]
    .filter((feed) =>
      [feed.name, feed.id, feedSource(feed, sources), feedFormatLabel(feed.format)].join(" ").toLowerCase().includes(term),
    )
    .map((feed): Row => {
      const missing = !known.has(feed.id);
      const member = members.get(feed.id);
      const before = savedMembers.get(feed.id);
      const placed = sortedMembers.get(feed.id) ?? before;
      const status = missing ? undefined : statusOf.get(feed.id);
      const typesOf = (of: BundleFeed | undefined) => (missing ? [] : effectiveMemberRuleTypes(feed, of, purpose, formats));
      const types = typesOf(member ?? before);
      return {
        feed, member, saved: before, types, missing,
        placed: placed !== undefined,
        name: escapeControl(feed.name || feed.id),
        picket: picket.has(feed.id),
        available: missing ? [] : availableFeedRuleTypes(feed, purpose, formats),
        records: recordsOf(feed, status, types, purpose),
        order: { tier: memberTier(placed ?? {}), records: recordsOf(feed, status, typesOf(placed), purpose) },
      };
    });
  const { rows, columns } = sortedList(matching, hasStorage ? [NAME, STORAGE, RECORDS] : [NAME, RECORDS], {
    filters: { sort: order },
    onRouteChange: ({ filters }) => {
      setSorted(current);
      setOrder(filters?.sort ?? "");
    },
  });
  const others = rows.filter((row) => !row.placed);

  function toggle(id: string) {
    toggled.current = id;
    setOpen(null);
    edits.toggle(id);
  }

  function renderRow(row: Row): ReactNode {
    const { feed, name, member, types, records } = row;
    const expanded = open === feed.id && member !== undefined;
    const tier = hasStorage && member && !row.missing ? memberTier(member) : undefined;
    const disabled = disabledLabel(feed, sources);
    const sameName = (names.get(feed.name ?? "") ?? 0) > 1;
    const about = [
      sameName && feedSource(feed, sources),
      types.map((type) => termLabel(RULE_TYPE, type)).join(", "),
    ].filter(Boolean).join(" · ");
    const title = (
      <>
        <span><strong>{name}</strong>{disabled && <DisabledMark>{disabled}</DisabledMark>}</span>
        {about && <small>{about}</small>}
      </>
    );
    return [
      <tr key={feed.id} data-feed={feed.id} {...editMark(isEdited(row))} className={member ? undefined : "member-out"}>
        <td>
          {member ? (
            <button type="button" className="member-name" aria-expanded={expanded} onClick={() => setOpen(expanded ? null : feed.id)}>
              {title}
            </button>
          ) : (
            <div className="member-name">{title}</div>
          )}
        </td>
        {hasStorage && <td>{tier && termLabel(TIER, tier)}</td>}
        <td className="member-records">{records === undefined ? "—" : fmt(records)}</td>
        <td className="member-use">
          {member ? <ChevronDown size={15} aria-hidden /> : <AddFeed row={row} onAdd={() => toggle(feed.id)} />}
        </td>
      </tr>,
      expanded && (
        <tr key={feed.id + ":details"} className="member-details" {...editMark(isEdited(row))}>
          <td colSpan={columns.length + 1}><MemberDetails row={row} tier={tier} edits={{ ...edits, toggle }} go={go} /></td>
        </tr>
      ),
    ];
  }

  return (
    <div className="feed-records">
      <div className="record-tools">
        <ListSearch
          label="Find or add feeds…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          // It stands in the bundle's form, which Enter would save.
          onKeyDown={(e) => { if (e.key === "Enter") e.preventDefault(); }}
        />
      </div>
      <div className="grid-scroll">
        <table ref={table} aria-label="Feeds" className="grid records member-feeds">
          <thead>
            <tr>
              {columns.map((column) => <ColumnHeader key={column.name} column={column} />)}
              <th className="member-use" aria-label="Details" />
            </tr>
          </thead>
          <tbody>{rows.filter((row) => row.placed).map(renderRow)}</tbody>
          {others.length > 0 && (
            <tbody>
              <tr className="member-others"><td colSpan={columns.length + 1}>Not in this bundle</td></tr>
              {others.map(renderRow)}
            </tbody>
          )}
        </table>
        {rows.length === 0 && <p className="log-empty">No matching feeds.</p>}
      </div>
    </div>
  );
}
