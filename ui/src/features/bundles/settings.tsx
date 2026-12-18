// A bundle's settings (DESIGN §6.8): what it is for, how each of its feeds is taken, and for a
// block bundle how much memory it may use on an edge. Controls that do not apply to the bundle's
// purpose are absent.
import { Link } from "@tanstack/react-router";
import { FormSection, notApplicable, APPLIES } from "@/components/patterns/form";
import { Field } from "@/components/patterns/field";
import { IdSelect } from "@/components/patterns/select";
import { Checkbox } from "@/components/ui/checkbox";
import type { BundleDef, BundleFeed } from "@/api/types";
import { BUNDLE_PURPOSE, RULE_TYPE, TIER, label, options, term } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import type { ListsFormApi } from "@/features/lists/entity-form";
import { NameIdFields } from "@/features/lists/id-field";
import { Setting, SettingsSection, type SettingSpec } from "@/features/lists/settings";

export type BundleForm = ListsFormApi<"bundles">;

export const BUNDLE_LABELS: Record<string, string> = {
  name: "Name",
  description: "Description",
  id: "Id",
  purpose: "Purpose",
  feeds: "Feeds",
  suricata_rules: "Generated Suricata ruleset",
  hot_max_mib: "Memory cap on an edge",
  max_shard_keys: "Entries per shard",
};

const RULE_TYPES = ["dns", "ip", "browser"] as const;

function specs(v: BundleDef): Record<"purpose" | "suricata_rules" | "cap" | "shard", SettingSpec> {
  const purpose = v.purpose ?? "block";
  return {
    purpose: {
      path: "purpose",
      label: BUNDLE_LABELS.purpose ?? "Purpose",
      help: (
        <>
          What the bundle's entries do. {term(BUNDLE_PURPOSE, purpose).help} Core refuses a change of purpose while a profile, a lookup provider's scope or a feed's safety check names the bundle for its current purpose.
        </>
      ),
      control: { kind: "select", options: options(BUNDLE_PURPOSE) },
    },
    suricata_rules: {
      path: "suricata_rules",
      label: BUNDLE_LABELS.suricata_rules ?? "Generated Suricata ruleset",
      help:
        purpose === "allow"
          ? "Publish a Suricata 8.0.7+ dataset archive (/lists/<id>.suricata.tar.gz) that sets flow-scoped Picket allow flowbits so Picket block rulesets do not alert on these names and IPs (note: multiplexed flows like TCP DNS or HTTP keep-alive keep the allow bit until the flow expires)."
          : "Publish a Suricata 8.0.7+ dataset archive (/lists/<id>.suricata.tar.gz) with alert rules for DNS, TLS SNI, QUIC SNI, HTTP host, and IP indicators.",
      control: { kind: "switch", on: "Published as a Suricata 8.0.7+ dataset archive", off: "Not published" },
      applies: purpose === "block" || purpose === "allow" ? APPLIES : notApplicable("Block and allow bundles only."),
    },
    cap: {
      path: "hot_max_mib",
      label: BUNDLE_LABELS.hot_max_mib ?? "Memory cap on an edge",
      help: 'How much memory the in-memory part may take on each edge, for feeds set to "Automatic by use": entries that are hit stay in memory up to this cap, the rest are checked from disk.',
      control: { kind: "number", unit: "MiB", none: "no cap" },
      applies: purpose === "block" ? APPLIES : notApplicable("Block bundles only."),
    },
    shard: {
      path: "max_shard_keys",
      label: BUNDLE_LABELS.max_shard_keys ?? "Entries per shard",
      help: "The bundle is cut into shards of at most this many entries, so that a small change sends a small file to the edges. 0 keeps it in one shard.",
      control: { kind: "number", unit: "entries" },
    },
  };
}

const DESCRIPTION: SettingSpec = {
  path: "description",
  label: BUNDLE_LABELS.description ?? "Description",
  own: true,
  help: "What this bundle is for, shown beside its name. Plain text, at most 500 characters. Optional.",
  control: { kind: "text", placeholder: "Blocks ads and trackers on the children's devices" },
};

/** Name, description, id (while creating) and purpose. */
export function BundleBasics({ api }: { api: BundleForm }) {
  const s = specs(api.v);
  // Clear `suricata_rules` when switching away from block/allow so the hidden field cannot cause
  // a save refusal on core.
  const purposeApi: BundleForm = {
    ...api,
    set: (path, value) => {
      api.set(path, value);
      if (path === "purpose" && value !== "block" && value !== "allow" && api.v.suricata_rules) {
        api.set("suricata_rules", false);
      }
    },
  };
  return (
    <FormSection title="Basics">
      {api.creating ? (
        <NameIdFields api={api} nameHelp="What people call the bundle. The id is what profiles and rules refer to." namePlaceholder="Ads and trackers" />
      ) : (
        <Setting api={api} spec={{ path: "name", label: "Name", own: true, help: "What people call the bundle. Its id never changes.", control: { kind: "text" } }} />
      )}
      <Setting api={api} spec={DESCRIPTION} />
      <Setting api={purposeApi} spec={s.purpose} />
      <Setting api={api} spec={s.suricata_rules} />
    </FormSection>
  );
}

/** How the bundle takes each of its feeds: which rule types, and for a block bundle where the entries live on an edge. */
export function BundleFeedHandling({ api }: { api: BundleForm }) {
  const feeds = api.v.feeds ?? [];
  const block = (api.v.purpose ?? "block") === "block";
  const update = (i: number, change: Partial<BundleFeed>) =>
    api.set(
      "feeds",
      feeds.map((f, n) => (n === i ? { ...f, ...change } : f)),
    );
  return (
    <FormSection
      title="How each feed is taken"
      description={
        <>
          Which of a feed's rule types the bundle uses{block ? ", and where its entries live on an edge" : ""}. Feeds are added and removed on the{" "}
          <Link to="." search={{}} className="underline underline-offset-2">
            Overview
          </Link>
          .
        </>
      }
      errors={api.errorsIn(["feeds"])}
    >
      {feeds.length === 0 ? (
        <p className="text-body text-muted-foreground">The bundle has no feeds yet.</p>
      ) : (
        <ul className="space-y-3">
          {feeds.map((f, i) => {
            const taken = f.rule_types ?? null;
            const error = api.field(`feeds.${i}`).error ?? api.field(`feeds[${i}]`).error;
            return (
              <li key={f.feed ?? i} className="space-y-2 rounded-md border p-3" data-feed={f.feed}>
                <Link to="/feeds/$feedId" params={{ feedId: f.feed ?? "" }} className="font-mono text-body font-medium underline underline-offset-2">
                  {escapeControl(f.feed ?? "")}
                </Link>
                <fieldset className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-body">
                  <legend className="sr-only">Rule types taken from {f.feed}</legend>
                  <span className="text-small text-muted-foreground">Takes</span>
                  {RULE_TYPES.map((t) => {
                    const on = taken === null || taken.includes(t);
                    return (
                      <label key={t} className="flex items-center gap-1.5">
                        <Checkbox
                          checked={on}
                          onCheckedChange={(c) => {
                            const next = RULE_TYPES.filter((x) => (x === t ? c === true : taken === null || taken.includes(x)));
                            // Every type: the bundle takes whatever the feed stores, as core's default says.
                            update(i, { rule_types: next.length === RULE_TYPES.length ? null : next });
                          }}
                        />
                        {label(RULE_TYPE, t)} rules
                      </label>
                    );
                  })}
                  <span className="text-small text-muted-foreground">{taken === null ? "Every type the feed stores." : taken.length === 0 ? "Nothing: the feed adds no entry to this bundle." : ""}</span>
                </fieldset>
                {block && (
                  <Field label={`Where ${f.feed}'s entries live on an edge`} help={term(TIER, f.tier ?? "hot").help}>
                    {(control) => <IdSelect {...control} value={f.tier ?? "hot"} onChange={(t) => update(i, { tier: t === "hot" ? null : (t as BundleFeed["tier"]) })} options={options(TIER)} className="w-full sm:w-72" />}
                  </Field>
                )}
                {error && (
                  <p role="alert" className="text-small text-critical-foreground">
                    {error}
                  </p>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </FormSection>
  );
}

/** Memory and sharding: collapsed, saying what differs from the default. */
export function BundleTuning({ api }: { api: BundleForm }) {
  const s = specs(api.v);
  return <SettingsSection api={api} title="Size and memory" description="How the built bundle is held on the edges." advanced specs={[s.cap, s.shard]} />;
}
