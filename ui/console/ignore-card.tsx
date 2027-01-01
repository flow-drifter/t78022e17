import type { IgnorePreview } from "../src/api/schema";
import { escapeControl } from "../src/lib/text";
import { FactList, Note } from "./primitives";
import { countLabel, fmt } from "./routes";
import { RuleComment } from "./rule-comment";

/** Why a rule can't be ignored, or undefined when it can. `feed` and `bundle` are names. */
export function ignoreRefusal({ reason, entry, save_to }: IgnorePreview, feed: string, bundle?: string): string | undefined {
  switch (reason) {
    case "manual_rule":
      return `This rule is in ${feed}, a manual feed. Edit or remove it there.`;
    case "pattern":
      return "A wildcard or regular expression can't be ignored. Only a rule for one name, address or range can.";
    case "not_a_block":
      return "This rule doesn't block, so there is nothing to ignore.";
    case "gone":
      return "No block bundle has this rule now, so there is nothing to ignore.";
    case "no_ignore_bundle":
      return bundle
        ? `${bundle} has no ignore bundle. Choose one in its settings.`
        : "No block bundle with this feed has an ignore bundle. Choose one in a bundle's settings.";
    case "no_manual_feed":
      return "The ignore bundle has no manual feed to save this in. Add one in its settings.";
    default:
      return !entry || !save_to ? "This rule can't be ignored." : undefined;
  }
}

/** The first names of many. */
const SHOWN_NAMES = 5;

function firstNames(ids: readonly string[], name: (id: string) => string): string {
  const more = ids.length - SHOWN_NAMES;
  const shown = ids.slice(0, SHOWN_NAMES).map(name).join(", ");
  return more > 0 ? `${shown} and ${fmt(more)} more` : shown;
}

/** What ignoring a rule does, before it is saved. */
export function IgnoreCard({
  preview,
  feedName,
  bundleName,
  profileName,
  comment,
  onComment,
}: Readonly<{
  preview: IgnorePreview;
  feedName: (id: string) => string;
  bundleName: (id: string) => string;
  profileName: (id: string) => string;
  comment: string;
  onComment: (comment: string) => void;
}>) {
  const { target, entry, subdomains, save_to, exists, rules, feeds, more, bundles, profiles, blocked_by } = preview;
  const saveTo = feedName(save_to ?? "");
  return (
    <>
      <div className="rule-summary">
        <strong>{escapeControl(target ?? "")}</strong>
        <small>{subdomains ? "Also stops blocking its subdomains, unless they have a rule of their own · Permanent" : "Permanent"}</small>
        <code className="rule">{escapeControl(entry ?? "")}</code>
      </div>
      <div className="rule-destination">
        <span>Save to</span>
        <strong>{saveTo}</strong>
      </div>
      <FactList
        rows={[
          { label: "Skips", value: `${more ? "At least " : ""}${countLabel(rules, "rule")} in ${countLabel(feeds, "feed")}` },
          { label: "Applies to", value: firstNames(bundles, bundleName) },
          { label: "Profiles", value: firstNames(profiles, profileName) || "None" },
        ]}
      />
      {exists && (
        <Note title="Already ignored">
          <p>
            <code>{escapeControl(entry ?? "")}</code> is already present in {saveTo}.
          </p>
        </Note>
      )}
      <RuleComment value={comment} onChange={onComment} />
      {blocked_by && (
        <Note severity="warning" title={blocked_by.rewrites ? "It stays rewritten" : "It stays blocked"}>
          <p>
            <code>{escapeControl(blocked_by.rule)}</code> in {feedName(blocked_by.feed)} also {blocked_by.rewrites ? "rewrites" : "blocks"} this name.
          </p>
        </Note>
      )}
    </>
  );
}
