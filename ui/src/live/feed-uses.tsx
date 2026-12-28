import { errorMessage } from "@/api/errors";
import { useEntities } from "@/api/queries/entities";
import { useFeedUses } from "@/api/queries/lists";
import type { FeedDef, FeedUses } from "@/api/types";
import { escapeControl } from "@/lib/text";
import { FactList, Note, Section, type FactRow } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { Loading } from "./loading";
import { ProfileLabel } from "./profile-label";

type Kind = "bundles" | "lookup-providers";
const PAGE = { bundles: "bundles", "lookup-providers": "lookups" } as const;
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

  function usage(profiles: readonly string[], bundles: readonly string[], provider?: string) {
    const through = [...new Set(bundles)];
    return (
      <div className="feed-use">
        {provider && (
          <div>{links("lookup-providers", [provider])} <small>{profiles.length === 1 ? "for profile" : "for profiles"}</small></div>
        )}
        <div className="chips">
          {profiles.slice(0, SHOWN).map((id) => {
            const profile = entities.profiles?.find((p) => p.id === id);
            return (
              <a key={id} {...go.link("profiles", id)}>
                <ProfileLabel profile={profile ?? { id }} />
              </a>
            );
          })}
          {profiles.length > SHOWN && <small>+{fmt(profiles.length - SHOWN)} more</small>}
        </div>
        {through.length > 0 && (
          <div>
            <small>{through.length === 1 ? "Bundle" : "Bundles"}</small> {links("bundles", through)}
          </div>
        )}
      </div>
    );
  }

  const uses = query.data;
  const rows: FactRow[] = [];
  function addProfiles(label: string, list: FeedUses["blocks"]) {
    if (!list.length) return;
    rows.push({ label, value: usage(list.map((u) => u.profile), list.flatMap((u) => u.bundles)) });
  }

  if (uses) {
    addProfiles("Blocks for profiles", uses.blocks);
    addProfiles("On trial for profiles", uses.trials);
    addProfiles("Allows for profiles", uses.allows);
    for (const [label, list] of [
      ["Names it matches can be sent to", uses.sent_to],
      ["Names it matches are not looked up by", uses.kept_from],
    ] as const) {
      // A provider can be limited for some profiles only, so each says for whom.
      for (const u of list.slice(0, SHOWN)) {
        rows.push({
          key: `${label}-${u.provider}`,
          label,
          value: usage(u.profiles, u.bundles, u.provider),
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
      {query.isPending && <Loading>Loading what uses this feed…</Loading>}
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
      {rows.length > 0 && <div className="feed-uses"><FactList rows={rows} /></div>}
      {effective && feed.enabled === false && (
        <p className="muted">The feed is off, but the entries it has stay in effect.</p>
      )}
    </Section>
  );
}
