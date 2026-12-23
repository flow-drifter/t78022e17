import { errorMessage } from "@/api/errors";
import { useEntities } from "@/api/queries/entities";
import { useFeedUses } from "@/api/queries/lists";
import type { FeedDef } from "@/api/types";
import { escapeControl } from "@/lib/text";
import { FactList, Note, Section, type FactRow } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";

type Kind = "bundles" | "profiles" | "lookup-providers";
const PAGE = { bundles: "bundles", profiles: "profiles", "lookup-providers": "lookups" } as const;
/** Links a row shows of each kind before it counts the rest. */
const SHOWN = 4;

/**
 * What uses a feed, by effect: for whoever reads or edits it, what an edit reaches. Core works it
 * out (`GET feeds/{id}/uses`), so rule types, trials and lookup scopes count as they take effect.
 */
export function FeedUsesSummary({ feed, go }: Readonly<{ feed: FeedDef & { id: string }; go: Go }>) {
  const query = useFeedUses(feed.id);
  const entities = {
    bundles: useEntities("bundles").data,
    profiles: useEntities("profiles").data,
    "lookup-providers": useEntities("lookup-providers").data,
  };

  function links(kind: Kind, ids: readonly string[]) {
    const list: readonly { id?: string; name?: string }[] | undefined = entities[kind];
    const rest = ids.length - SHOWN;
    return (
      <>
        {ids.slice(0, SHOWN).map((id, i) => (
          <span key={id}>
            {i > 0 && ", "}
            <a className="text-link" {...go.link(PAGE[kind], id)}>
              {escapeControl(list?.find((e) => e.id === id)?.name || id)}
            </a>
          </span>
        ))}
        {rest > 0 && ` and ${fmt(rest)} more`}
      </>
    );
  }

  const uses = query.data;
  const rows: FactRow[] = [];
  function add(label: string, kind: Kind, ids: readonly string[], bundles: readonly string[]) {
    if (ids.length === 0) return;
    const through = [...new Set(bundles)];
    rows.push({ label, value: <>{links(kind, ids)} <small className="muted">(bundle {links("bundles", through)})</small></> });
  }
  if (uses) {
    for (const [label, list] of [
      ["Blocks for profiles", uses.blocks],
      ["On trial for profiles", uses.trials],
      ["Allows for profiles", uses.allows],
    ] as const) {
      add(label, "profiles", list.map((u) => u.profile), list.flatMap((u) => u.bundles));
    }
    for (const [label, list] of [
      ["Names it matches can be sent to", uses.sent_to],
      ["Names it matches are not looked up by", uses.kept_from],
    ] as const) {
      // A provider can be limited for some profiles only, so each says for whom.
      for (const u of list.slice(0, SHOWN)) {
        rows.push({
          key: `${label}-${u.provider}`,
          label,
          value: (
            <>
              {links("lookup-providers", [u.provider])} for {links("profiles", u.profiles)}{" "}
              <small className="muted">(bundle {links("bundles", u.bundles)})</small>
            </>
          ),
        });
      }
      if (list.length > SHOWN) {
        rows.push({ key: `${label}-more`, label, value: `${fmt(list.length - SHOWN)} more lookup providers` });
      }
    }
  }
  const effective = rows.length > 0;
  if (uses && uses.other_bundles.length > 0) {
    rows.push({ label: "Also in bundles", value: links("bundles", uses.other_bundles) });
  }

  return (
    <Section title="What uses this feed">
      {query.isPending && <p className="muted">Loading what uses this feed…</p>}
      {query.error && (
        <Note
          severity="warning"
          title={uses ? "Could not refresh what uses this feed" : "Could not load what uses this feed"}
          action={
            <button type="button" className="text-link" onClick={() => void query.refetch()}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(query.error)}</p>
        </Note>
      )}
      {uses && !effective && (
        <p className="muted">
          {uses.other_bundles.length > 0 ? "No profile or lookup provider uses this feed." : "Nothing uses this feed."}
        </p>
      )}
      {rows.length > 0 && <FactList rows={rows} />}
      {effective && feed.enabled === false && (
        <p className="muted">The feed is off, but the entries it has stay in effect.</p>
      )}
    </Section>
  );
}
