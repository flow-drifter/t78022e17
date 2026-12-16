// A feed's settings (DESIGN §6.3, §6.8): what it is, which rules it keeps, which reference
// bundles its entries are checked against, and the update gates. A manual list has no source to
// check, so the gates that compare a download with what was there are absent for it.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { Step } from "@/components/patterns/steps";
import { FormSection } from "@/components/patterns/form";
import { Explain } from "@/components/patterns/page";
import { SettingField } from "@/components/patterns/setting-field";
import { Mono } from "@/components/patterns/text";
import { Checkbox } from "@/components/ui/checkbox";
import { Switch } from "@/components/ui/switch";
import { useEntities } from "@/api/queries";
import type { FeedDef } from "@/api/types";
import { FEED_FORMATS } from "@/lib/feed-formats";
import { CATEGORY, DOMAINS_AS, FEED_FORMAT, POLICY_OPTION, label, term } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { NameIdFields } from "@/features/lists/id-field";
import { Setting, SettingsSection, sayValue, type SettingSpec } from "@/features/lists/settings";
import { bundlesOf, checkedAgainst } from "./data";
import { POLICY_OPTION_NAME, modeWords, type FeedForm } from "./rule-handling";

export const FEED_LABELS: Record<string, string> = {
  name: "Name",
  id: "Id",
  enabled: "Checked and updated",
  category: "Category",
  format: "Format",
  "format_options.strict_hostnames": "Strict hostnames",
  "format_options.domains_as": "Names match",
  safety_check_against: "Checked against",
  "update_gates.max_change_ratio": "Change limit",
  "update_gates.min_change_allowance": "Changes always allowed",
  "update_gates.confirm_after": "Wait before confirming",
  "update_gates.reject_drop_ratio": "Large drop",
  "update_gates.reject_drop_min_entries": "Large drop applies from",
  "update_gates.min_entries": "Fewest entries",
  "update_gates.max_entries": "Most entries",
  "update_gates.max_parse_error_ratio": "Unreadable lines",
  "modes.dns": "DNS rules",
  "modes.ip": "IP rules",
  "modes.browser": "Browser rules",
  "modes.dns.mode": "DNS rules",
  "modes.ip.mode": "IP rules",
  "modes.browser.mode": "Browser rules",
  rule_policy: "Rules kept beyond plain blocks",
};

const options = (terms: Record<string, { label: string }>) => Object.entries(terms).map(([value, t]) => ({ value, label: t.label }));
const spec = (path: string, help: React.ReactNode, control: SettingSpec["control"], applies?: SettingSpec["applies"]): SettingSpec => ({ path, label: FEED_LABELS[path] ?? path, help, control, applies });
const no = (reason: string) => ({ applies: false as const, reason });

/** A feed setting's name, by its path. */
export const feedSettingLabel = (path: string) => FEED_LABELS[path] ?? POLICY_OPTION_NAME[path.replace(/^rule_policy\./, "")] ?? path;

/** A feed setting's value in words, by its path. */
export function sayFeed(v: FeedDef, path: string, value: unknown): string {
  const gate = gateSpecs(v).find((s) => s.path === path);
  if (gate) return sayValue(gate, value);
  if (path === "format_options.strict_hostnames") return value ? "Require IDNA2008 hostnames" : "Use compatible hostname matching";
  if (path === "format_options.domains_as") return label(DOMAINS_AS, typeof value === "string" ? value : "exact");
  if (path.startsWith("modes.")) return modeWords(value);
  return label(POLICY_OPTION, typeof value === "string" ? value : "");
}

/** Name, id (while creating), whether it is on, its category and its format. */
export function FeedBasics({
  api,
  formats = FEED_FORMATS,
  formatsNote,
}: {
  api: FeedForm;
  /** The formats offered: those a list typed here can have, or those a provider's module writes. */
  formats?: readonly string[];
  /** Why fewer formats are offered than there are (the provider's module writes only these). */
  formatsNote?: string | null;
}) {
  const v = api.v;
  const manual = !v.provider;
  // The feed's own format stays in the list when it is not one offered: the select shows what is saved.
  const offered = v.format && !formats.includes(v.format) ? [v.format, ...formats] : formats;
  const formatHelp = [
    term(FEED_FORMAT, v.format ?? "adblock").help,
    formatsNote,
    api.creating ? undefined : "Changing it can replace the feed's entries.",
  ].filter(Boolean).join(" ");
  return (
    <FormSection
      title="Basics"
      step="basics"
      errors={api.errorsIn(["name", "id", "enabled", "category", "format", "format_options"])}
      inherits={!!api.inheritance}
      tally={api.tallyIn(["format_options.strict_hostnames", ...(v.format === "plain" ? ["format_options.domains_as"] : [])])}
    >
      {api.creating ? (
        <NameIdFields api={api} nameHelp="What people call the feed. Bundles refer to it by its id." namePlaceholder="My allowed names" />
      ) : (
        <Setting api={api} spec={{ path: "name", label: "Name", own: true, help: "Changing the name keeps the feed's id, its source and the bundles it is in.", control: { kind: "text" } }} />
      )}
      {!api.creating && (
        <Setting
          api={api}
          spec={spec("enabled", manual ? "Off, a saved file is not read into entries, and the bundles built from this feed keep what they had." : "Off, the feed is not checked or downloaded, and the bundles built from it keep what they had.", {
            kind: "switch",
            on: manual ? "On: a save becomes an update" : "On: checked with its provider",
            off: "Off: not updated",
          })}
        />
      )}
      <Setting api={api} spec={spec("category", `${term(CATEGORY, v.category ?? "mixed").help ?? ""} A security feed is checked against the reference bundles unless chosen otherwise below.`, { kind: "select", options: options(CATEGORY) })} />
      <Setting
        api={api}
        spec={spec("format", formatHelp, {
          kind: "select",
          options: offered.map((value) => ({ value, label: label(FEED_FORMAT, value) })),
        })}
      />
      <Setting
        api={api}
        spec={spec(
          "format_options.strict_hostnames",
          manual
            ? "Changing this setting re-reads the last accepted file."
            : "Changing this setting re-reads the last accepted download. If the feed has only accepted imports, those rules stay active. Future downloads and imports use the new setting.",
          { kind: "switch", on: "Require IDNA2008 hostnames", off: "Use compatible hostname matching" },
        )}
      />
      <Setting
        api={api}
        spec={spec("format_options.domains_as", term(DOMAINS_AS, v.format_options?.domains_as ?? "exact").help, { kind: "select", options: options(DOMAINS_AS), unset: "exact" }, v.format === "plain" ? undefined : no("Only for a plain list of domains."))}
      />
    </FormSection>
  );
}

/** Which reference bundles the feed's entries are checked against where it blocks: its category's, or chosen ones. */
export function SafetyCheckSetting({ api }: { api: FeedForm }) {
  const v = api.v;
  const bundles = useEntities("bundles");
  const reference = (bundles.data ?? []).filter((b) => b.purpose === "reference");
  const value = v.safety_check_against ?? null;
  const follows = value === null;
  const byCategory = checkedAgainst({ safety_check_against: null, category: v.category });
  const blocksIn = bundlesOf(v.id ?? "", bundles.data).filter((b) => (b.purpose ?? "block") === "block");
  const f = api.field("safety_check_against");
  return (
    <FormSection title="Safety check" step="safety" description="Where this feed blocks, its entries are compared with reference bundles of names that should not be blocked. A match is a finding to review; it does not stop the block." errors={api.errorsIn(["safety_check_against"])}>
      <SettingField
        label="Checked against"
        id={f.id}
        error={f.error}
        help="A security feed is checked against the reference bundle warn-common unless you choose otherwise; other feeds are not checked unless you choose bundles."
        provenance={follows ? { source: "default" } : { source: "override", inherited: byCategory.length ? byCategory.join(", ") : "no check" }}
        onReset={() => api.set("safety_check_against", null)}
        effective={follows ? (byCategory.length ? `Follows the category: checked against ${byCategory.join(", ")}.` : "Follows the category: not checked.") : value.length === 0 ? "Not checked." : undefined}
      >
        {(control) => (
          <div {...control} role="group" aria-labelledby={`${control.id}-label`} className="space-y-2">
            <label className="flex items-center gap-2 text-body">
              <Switch checked={!follows} onCheckedChange={(on) => api.set("safety_check_against", on ? byCategory : null)} aria-label="Choose the reference bundles for this feed" /> Choose the reference bundles for this feed
            </label>
            {!follows && (
              <div className="flex flex-wrap gap-x-4 gap-y-1.5 rounded-md border p-2">
                {bundles.data === undefined && <span className="text-small text-muted-foreground">{bundles.error ? "The bundles could not be read." : "Reading the bundles…"}</span>}
                {bundles.data !== undefined && reference.length === 0 && <span className="text-small text-muted-foreground">There is no reference bundle yet.</span>}
                {reference.map((b) => (
                  <label key={b.id} className="flex items-center gap-1.5 text-body">
                    <Checkbox checked={value.includes(b.id ?? "")} onCheckedChange={(on) => api.set("safety_check_against", on === true ? [...value, b.id ?? ""] : value.filter((x) => x !== b.id))} />
                    <span className="font-mono text-small">{escapeControl(b.id ?? "")}</span>
                  </label>
                ))}
                {value
                  .filter((id) => bundles.data && !reference.some((b) => b.id === id))
                  .map((id) => (
                    <label key={id} className="flex items-center gap-1.5 text-body">
                      <Checkbox checked onCheckedChange={() => api.set("safety_check_against", value.filter((x) => x !== id))} />
                      <span className="font-mono text-small">{escapeControl(id)}</span>
                      <span className="text-caption text-critical-foreground">(not a reference bundle)</span>
                    </label>
                  ))}
              </div>
            )}
          </div>
        )}
      </SettingField>
      {!api.creating && bundles.data !== undefined && (
        <Explain>
          {blocksIn.length === 0 ? (
            <>This feed is in no block bundle, so no safety check runs for it whatever is chosen here.</>
          ) : (
            <>
              The check runs in the block {blocksIn.length === 1 ? "bundle" : "bundles"} it is in:{" "}
              {blocksIn.map((b, i) => (
                <React.Fragment key={b.id}>
                  {i > 0 && ", "}
                  <Link to="/bundles/$bundleId" params={{ bundleId: b.id ?? "" }} search={{ tab: "findings" }} className="underline underline-offset-2">
                    <Mono>{escapeControl(b.id ?? "")}</Mono>
                  </Link>
                </React.Fragment>
              ))}
              . Findings are listed there.
            </>
          )}
        </Explain>
      )}
    </FormSection>
  );
}

/** The update gates as settings: only those that can judge this feed's updates. */
export function gateSpecs(v: FeedDef): SettingSpec[] {
  const manual = !v.provider;
  const downloaded = manual ? no("A manual list's save is not compared with what was there before.") : undefined;
  return [
    spec("update_gates.max_parse_error_ratio", "An update is rejected when more than this share of its rule lines cannot be read as rules.", { kind: "percent" }),
    spec(
      "update_gates.max_change_ratio",
      "An update that adds and removes more than this share of a rule type's entries at once is held, not applied, until it is confirmed.",
      { kind: "percent" },
      downloaded,
    ),
    spec("update_gates.min_change_allowance", "This many changes of a rule type are always allowed, whatever the share: a small feed may change a lot.", { kind: "number", unit: "entries" }, downloaded),
    spec(
      "update_gates.confirm_after",
      "How long a held update waits before a check that finds the same content at the source confirms it.",
      { kind: "duration", units: ["m", "h", "d"] },
      downloaded,
    ),
    spec("update_gates.reject_drop_ratio", "An update that removes at least this share of a rule type's entries, net of the ones it adds, is rejected: a broken source looks like this.", { kind: "percent", none: "never rejected for a drop" }, downloaded),
    spec("update_gates.reject_drop_min_entries", "The large-drop gate applies only to a rule type that had at least this many entries, so a small list can still lose its last few.", { kind: "number", unit: "entries" }, downloaded),
    spec("update_gates.min_entries", "An update with fewer entries than this is rejected.", { kind: "number", unit: "entries", none: "no lower limit" }, downloaded),
    spec("update_gates.max_entries", "An update with more entries than this is rejected.", { kind: "number", unit: "entries", none: "no upper limit" }, downloaded),
  ];
}

export function UpdateGates({ api }: { api: FeedForm }) {
  const manual = !api.v.provider;
  return (
    <Step id="gates">
      <div id="update-gates" tabIndex={-1} className="scroll-mt-4 outline-none">
        <SettingsSection
          api={api}
          title="Update gates"
          description={
            manual
              ? "A save is read into entries at once. It is rejected only when too many of its lines cannot be read; the file is stored either way."
              : "Checks a downloaded update must pass before it replaces the feed's content. When a gate is changed, core judges the feed's newest held or rejected update again with the new values."
          }
          specs={gateSpecs(api.v)}
        />
      </div>
    </Step>
  );
}
