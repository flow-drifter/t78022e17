import { useState, type ReactNode } from "react";
import { Bell, LockKeyhole, ShieldBan, Timer } from "lucide-react";
import { BLOCK_RESPONSE, PRIVATE_REVERSE, RESPONSE_CHECKS } from "../src/lib/terms";
import {
  bodyOf,
  inheritIn,
  isSet,
  profileBlockedWarnings,
  overridesOf,
  validateProfile,
  valuesOf,
  withOverride,
} from "../src/features/profiles/model";
import { at as valueAt } from "../src/features/lists/inherit";
import { withValueAt } from "../src/features/lists/value";
import { CopyValue } from "./copy";
import { dohUrl, dotName, encryptedDns } from "../src/features/network/edge-dns";
import type { ProfileDef } from "../src/api/types";
import { Field } from "../src/live/field";
import { SettingsGroup, Choice, editMark, SettingInput, InheritedField, Toggle } from "./shared";
import { MembershipChoices } from "./actions";
import { feedCategories } from "./safety";
import { MAX_ALLOW_HOURS, type Data } from "./model";

const paths = [
  "block_response",
  "ttl",
  "response_checks",
  "private_reverse",
  "temporary_allows.self_service",
  "traffic_alerts.feed_categories",
  "traffic_alerts.lookup_providers",
];
const options = (terms: typeof BLOCK_RESPONSE) => Object.entries(terms).map(([value, term]) => ({ value, label: term.label }));

export function useProfilePolicy(profile?: ProfileDef, stored?: ProfileDef, inherited?: ProfileDef) {
  const initial = valuesOf(
    profile,
    overridesOf(stored).filter((key) => paths.includes(key)),
  );
  const defaults = valuesOf(inherited);
  const [draft, setDraft] = useState<typeof initial>();
  const v = draft ?? initial;
  function edit(key: string, value: unknown) {
    setDraft(withOverride(withValueAt(v, key, value), key, true));
  }
  function reset(key: string) {
    setDraft(inheritIn(v, [key], defaults));
  }
  function changes() {
    const errors = validateProfile(v, { creating: false, existingIds: [] });
    const issue = Object.entries(errors).find(([key]) => key.startsWith("ttl.") || key.startsWith("block_response."));
    if (issue) throw new Error((issue[0].startsWith("ttl.") ? "Answer lifetime. " : "Blocked reply. ") + issue[1]);
    const saved = bodyOf(v, profile);
    const block = saved.block_response;
    const enabled = saved.temporary_allows?.self_service;
    return {
      block_response: block && block.type !== "custom_ip" ? { type: block.type, ttl: block.ttl } : block,
      ttl: saved.ttl,
      response_checks: saved.response_checks,
      private_reverse: saved.private_reverse,
      traffic_alerts: saved.traffic_alerts,
      temporary_allows: enabled === undefined ? undefined : { self_service: enabled, ips: enabled },
    };
  }
  const changed = (key: string) =>
    JSON.stringify(valueAt(initial, key)) !== JSON.stringify(valueAt(v, key)) || isSet(key, initial) !== isSet(key, v);
  return { v, defaults, edit, reset, changed, changes, dirty: paths.some(changed), discard: () => setDraft(undefined) };
}

export function ProfilePolicy({
  policy,
  data,
  filtered,
}: Readonly<{
  policy: ReturnType<typeof useProfilePolicy>;
  data: Data;
  filtered: boolean;
}>) {
  const { v, defaults, edit, changed, reset } = policy;
  const show = (key: string) => !filtered || isSet(key, v) || changed(key);
  function field(key: string, label: string, help: string, baseline: string, input: ReactNode, inline = false) {
    return (
      show(key) && (
        <InheritedField
          inline={inline}
          label={label}
          help={help}
          baseline={baseline}
          reset={isSet(key, v) ? () => reset(key) : undefined}
        >
          {input}
        </InheritedField>
      )
    );
  }
  function choice(
    key: "private_reverse" | "response_checks" | "block_response.type",
    label: string,
    terms: typeof BLOCK_RESPONSE,
  ) {
    return (
      <Choice
        label={label}
        value={String(valueAt(v, key))}
        edited={changed(key)}
        options={options(terms)}
        onChange={(value) => edit(key, value)}
      />
    );
  }
  function number(key: string, label: string, max: number) {
    return (
      <label className="field">
        {label}
        <SettingInput
          aria-label={label + " (seconds)"}
          type="number"
          required
          min={0}
          max={max}
          {...editMark(changed(key))}
          value={(valueAt(v, key) as number | null) ?? ""}
          onChange={(e) => edit(key, e.target.value === "" ? null : e.target.valueAsNumber)}
        />
      </label>
    );
  }
  const blockedWarnings = profileBlockedWarnings(v);
  const alerts = v.traffic_alerts;
  const alertProviders = data.lookups;
  const security = alertProviders.filter((p) => p.values.category === "Security").map((p) => p.id);
  const allow = "temporary_allows.self_service";
  let alertProvidersSummary: string | undefined;
  if (alerts.lookup_providers === null) alertProvidersSummary = "All security providers";
  else if (!alerts.lookup_providers.length) alertProvidersSummary = "None";
  return (
    <>
      {(show("block_response") || show(allow)) && (
        <SettingsGroup title="Blocked queries" icon={ShieldBan} open={filtered}>
          {field(
            "block_response",
            "Block response",
            "Choose what a device receives for a blocked name. The reply lifetime tells the device how long it can reuse that result.",
            BLOCK_RESPONSE[defaults.block_response.type]?.label ?? "Default",
            <>
              {choice("block_response.type", "Block response", BLOCK_RESPONSE)}
              {v.block_response.type === "custom_ip" && (
                <>
                  <p>Enter an IPv4 address, an IPv6 address or both.</p>
                  {(["ipv4", "ipv6"] as const).map((ip) => (
                    <Field key={ip} label={ip === "ipv4" ? "IPv4 address" : "IPv6 address"} optional>
                      <input
                        value={v.block_response[ip] ?? ""}
                        {...editMark(changed("block_response." + ip))}
                        onChange={(e) => edit("block_response." + ip, e.target.value.trim() || null)}
                      />
                    </Field>
                  ))}
                </>
              )}
              {number("block_response.ttl", "Blocked reply lifetime", 86400)}
              {blockedWarnings.map((w) => (
                <p key={w}>{w}</p>
              ))}
            </>,
          )}
          {field(
            allow,
            "Temporary allows",
            `Allow a device to lift a block on a name or IP address for up to ${MAX_ALLOW_HOURS} hours. Other devices keep their usual protection.`,
            "Off",
            <Toggle
              inline
              label="Temporary allows"
              value={v.temporary_allows.self_service}
              edited={changed(allow)}
              onChange={(on) => (on ? edit(allow, true) : reset(allow))}
            />,
            true,
          )}
        </SettingsGroup>
      )}
      {(show("ttl") || show("response_checks") || show("private_reverse")) && (
        <SettingsGroup title="DNS answers" icon={Timer} open={filtered}>
          {field(
            "ttl",
            "Answer lifetime (seconds)",
            "Limit how long devices can reuse an answer. A higher minimum reduces repeat queries but can keep an old address in use longer.",
            `${defaults.ttl.min}–${defaults.ttl.max}`,
            <div className="ttl-fields">
              {number("ttl.min", "Minimum", 604800)}
              {number("ttl.max", "Maximum", 604800)}
            </div>,
          )}
          {field(
            "response_checks",
            "Answer checks",
            "An allowed name can point to a blocked name or address. Check every answer to apply block rules to those results too.",
            RESPONSE_CHECKS[defaults.response_checks]?.label ?? "Default",
            choice("response_checks", "Answer checks", RESPONSE_CHECKS),
          )}
          {field(
            "private_reverse",
            "Private reverse lookups",
            "When no forward zone matches, either answer locally that the name does not exist or ask the upstream group. Asking upstream shares the private address.",
            PRIVATE_REVERSE[defaults.private_reverse]?.label ?? "Default",
            choice("private_reverse", "Private reverse lookups", PRIVATE_REVERSE),
          )}
        </SettingsGroup>
      )}
      {(show("traffic_alerts.feed_categories") || show("traffic_alerts.lookup_providers")) && (
        <SettingsGroup title="Traffic alerts" icon={Bell} open={filtered}>
          {field(
            "traffic_alerts.feed_categories",
            "Feed categories",
            "Raise an alert when a feed in one of these categories blocks a query. Clearing the selection leaves blocking in place.",
            "Security",
            <MembershipChoices
              title="Feed categories"
              showAll
              options={feedCategories.map((id) => ({ id, name: id.charAt(0).toUpperCase() + id.slice(1) }))}
              selected={alerts.feed_categories}
              select={(ids) => edit("traffic_alerts.feed_categories", ids)}
              edited={changed("traffic_alerts.feed_categories")}
              summary={!alerts.feed_categories.length ? "None" : undefined}
            />,
          )}
          {field(
            "traffic_alerts.lookup_providers",
            "Lookup providers",
            "Choose which provider verdicts raise alerts. The default includes future security providers. A custom selection only covers the providers you choose.",
            "All security providers",
            <MembershipChoices
              title="Alert providers"
              options={alertProviders}
              selected={alerts.lookup_providers ?? security}
              select={(ids) => edit("traffic_alerts.lookup_providers", ids)}
              edited={changed("traffic_alerts.lookup_providers")}
              summary={alertProvidersSummary}
            />,
          )}
        </SettingsGroup>
      )}
    </>
  );
}

export function DnsAddresses({ data, name }: Readonly<{ data: Data; name: string }>) {
  const dns = encryptedDns(data.settings.settings);
  return (
    <SettingsGroup title="Encrypted DNS" icon={LockKeyhole}>
      {dns ? (
        <>
          <div className="subscription">
            <strong>DoH URL</strong>
            <CopyValue value={dohUrl(dns, name)} label="Copy DoH URL" />
          </div>
          <div className="subscription">
            <strong>DoT server</strong>
            <CopyValue value={dotName(dns, name)} label="Copy DoT server" />
          </div>
        </>
      ) : (
        <p>Encrypted DNS is off.</p>
      )}
    </SettingsGroup>
  );
}
