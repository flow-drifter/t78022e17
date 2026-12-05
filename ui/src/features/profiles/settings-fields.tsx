// A profile's settings (DESIGN §6.3, §6.8): the few every profile needs in Basics, the rest in
// sections that stay closed and say what in them differs from the default. Each setting shows
// where its value comes from; a setting that does not apply to the profile's other choices is
// not rendered; what Picket holds fixed is shown read-only with the reason.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { Field, type ControlProps } from "@/components/patterns/field";
import { FormSection } from "@/components/patterns/form";
import { DurationInput } from "@/components/patterns/inputs";
import { Explain } from "@/components/patterns/page";
import { IdSelect } from "@/components/patterns/select";
import { SettingField } from "@/components/patterns/setting-field";
import { ModeBadge } from "@/components/patterns/status";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { useEntities } from "@/api/queries";
import { profileIdFromName } from "@/lib/ids";
import { BLOCK_RESPONSE, BROWSER_LIST_NOTE, BROWSER_LIST_VARIANTS, CATEGORY, FW_CONFIRM, FW_CONFIRM_LIMITS, FW_GRANULARITY, FW_ON_FULL, PRIVATE_REVERSE, QUERY_LOG, RESPONSE_CHECKS, label, options, term, type Term } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { forwardingGroupProblem } from "@/features/network/references";
import { NetworkPicker } from "@/features/networks/network-picker";
import { GroupPicker } from "@/features/upstreams/group-picker";
import { FIELDS, profileWarnings } from "./model";
import { OrderedIdList } from "./ordered-list";
import type { ProfileFormApi } from "./profile-form";

/** One setting of the profile, by its path: label, provenance and Reset from one place. */
function Setting({
  api,
  path,
  help,
  effective,
  children,
}: {
  api: ProfileFormApi;
  path: keyof typeof FIELDS;
  help: React.ReactNode;
  /** The value in words: under the control, or in its place when Picket manages the setting. */
  effective?: React.ReactNode;
  children: (control: ControlProps) => React.ReactNode;
}) {
  const provenance = api.prov(path);
  return (
    <SettingField label={FIELDS[path].label} help={help} {...api.field(path)} provenance={provenance} onReset={() => api.reset(path)} effective={effective}>
      {children}
    </SettingField>
  );
}

/** A whole number with its unit beside it. */
function NumberInput({ value, onChange, unit, max, ...control }: { value: number | null; onChange: (n: number | null) => void; unit?: string; max?: number } & ControlProps) {
  return (
    <span className="flex items-center gap-2">
      <Input {...control} type="number" inputMode="numeric" min={0} max={max} className="max-w-32" value={value ?? ""} onChange={(e) => onChange(e.target.value === "" ? null : Number(e.target.value))} />
      {unit && <span className="text-small text-muted-foreground">{unit}</span>}
    </span>
  );
}

/** A choice from a vocabulary of lib/terms.ts, with what the chosen value means said under it. */
function Choice({ api, path, terms, help }: { api: ProfileFormApi; path: keyof typeof FIELDS; terms: Record<string, Term>; help: React.ReactNode }) {
  const value = String(valueAtPath(api, path));
  return (
    <Setting api={api} path={path} help={help} effective={api.prov(path)?.source === "managed" ? label(terms, value) : term(terms, value).help}>
      {(control) => <IdSelect {...control} className="w-full max-w-md" value={value} onChange={(x) => x !== null && api.set(path, x)} options={options(terms).map((o) => ({ value: o.value, label: o.label }))} />}
    </Setting>
  );
}

function Toggle({ api, path, help, on, off }: { api: ProfileFormApi; path: keyof typeof FIELDS; help: React.ReactNode; on: string; off: string }) {
  const value = valueAtPath(api, path) === true;
  return (
    <Setting api={api} path={path} help={help} effective={value ? on : off}>
      {(control) => <Switch {...control} checked={value} onCheckedChange={(x) => api.set(path, x)} />}
    </Setting>
  );
}

function valueAtPath(api: ProfileFormApi, path: string): unknown {
  let cur: unknown = api.v;
  for (const k of path.split(".")) cur = (cur as Record<string, unknown>)[k];
  return cur;
}

/** Name, id, upstream group and query log setting: what every profile needs decided. */
export function BasicsFields({ api }: { api: ProfileFormApi }) {
  const { v, creating } = api;
  // A new profile's id follows its name until the id is edited. Emptied, the field shows the id
  // the name gives as its placeholder (that id is what a save sends), and the next change to the
  // name fills it in again.
  const [idMode, setIdMode] = React.useState<"follows" | "emptied" | "typed">("follows");
  const setName = (name: string) => {
    api.form.set("name", name);
    if (!creating || idMode === "typed") return;
    api.form.set("id", profileIdFromName(name));
    setIdMode("follows");
  };
  return (
    <FormSection title="Basics" errors={api.errorsIn("basics")}>
      <Field label="Name" required help="How the profile appears in lists and on the devices that get it." {...api.field("name")}>
        {(control) => <Input {...control} value={v.name} onChange={(e) => setName(e.target.value)} autoComplete="off" className="max-w-md" />}
      </Field>
      {creating ? (
        <Field
          label="Id"
          required
          help="A DNS label: lowercase letters, digits and hyphens. It is part of the profile's DoH URL and DoT name and can never be changed, so devices set up with it keep working. It follows the name until you edit it."
          {...api.field("id")}
        >
          {(control) => (
            <Input
              {...control}
              value={idMode === "emptied" ? "" : v.id}
              placeholder={profileIdFromName(v.name) || "kids"}
              onChange={(e) => {
                const id = e.target.value;
                setIdMode(id === "" ? "emptied" : "typed");
                api.form.set("id", id === "" ? profileIdFromName(v.name) : id);
              }}
              autoComplete="off"
              spellCheck={false}
              className="max-w-md font-mono"
            />
          )}
        </Field>
      ) : (
        <SettingField label="Id" id={api.field("id").id} provenance={{ source: "managed", reason: "A profile's id never changes: it is part of its DoH URL and DoT name." }} effective={<span className="font-mono">{escapeControl(v.id)}</span>} />
      )}
      <GroupPicker
        label="Upstream group"
        required
        help={
          <>
            The group of resolvers that answers this profile&apos;s queries, apart from names a forward zone routes elsewhere. See{" "}
            <Link to="/upstreams" className="underline underline-offset-2">
              Upstreams
            </Link>
            .
          </>
        }
        purpose="The profile's queries go to the group's upstreams, in the group's order, apart from names a forward zone routes elsewhere. Groups of plain DNS upstreams and of encrypted ones are offered."
        field={api.field("upstream_group")}
        value={v.upstream_group || null}
        onChange={(x) => x !== null && api.set("upstream_group", x)}
        problem={forwardingGroupProblem}
      />
      <Choice
        api={api}
        path="query_log"
        terms={QUERY_LOG}
        help="Which of this profile's queries core keeps. It decides what the query log, device views, traffic alerts and trials can see: a profile that logs less costs less traffic and storage, and they are blind to the same degree. Checks always receive what they need, including every query during a rule update (of those the log doesn't keep, about 100,000 per update; the check reports the rest as not kept). Anything the log doesn't keep is dropped once checked; while a late report about the update could still change its check, it stays until the query log retention. Copies an alert keeps as evidence stay until the alert is deleted."
      />
    </FormSection>
  );
}

/** The sections after Basics, closed until opened. */
export function AdvancedFields({ api }: { api: ProfileFormApi }) {
  const zones = useEntities("forward-zones");
  const providers = useEntities("lookup-providers");
  const { v, validator } = api;
  const warn = profileWarnings(v, validator);
  // Which of these the form shows is one rule, shared with its checks (model.ts `hiddenWhy`).
  const custom = api.shown("block_response.ipv4");
  const selfService = api.shown("temporary_allows.max_duration");
  const fw = api.shown("firewall.grace_s");
  const security = (providers.data ?? []).filter((p) => (p.category ?? "security") === "security").map((p) => p.id ?? "");
  const answers = (
    <FormSection
      title="Answers and resolution"
      description="How long answers are kept, which answers are checked, and where special names are resolved."
      advanced
      errors={api.errorsIn("answers")}
      notes={api.notesIn(["ttl.min", "ttl.max", "response_checks", "private_reverse", ...(validator ? [] : ["forward_zones"])])}
    >
      <Setting api={api} path="ttl.min" help="Answers that would expire sooner are given this lifetime, in seconds. 0 leaves short lifetimes as they are.">
        {(control) => <NumberInput {...control} value={v.ttl.min} onChange={(n) => api.set("ttl.min", n)} unit="seconds" />}
      </Setting>
      <Setting api={api} path="ttl.max" help="Answers that would live longer are cut to this lifetime, in seconds, so a device asks again and a changed block list takes effect by then.">
        {(control) => <NumberInput {...control} value={v.ttl.max} onChange={(n) => api.set("ttl.max", n)} unit="seconds" />}
      </Setting>
      <Choice api={api} path="response_checks" terms={RESPONSE_CHECKS} help="Whether the names and addresses inside an answer are checked against the block bundles when an allow rule matched the question." />
      <Choice api={api} path="private_reverse" terms={PRIVATE_REVERSE} help="What a reverse lookup of a private address gets when no forward zone of this profile covers it." />
      {!validator && (
        <Field
          label="Forward zones"
          help={
            <>
              Zones this profile resolves through another upstream group, such as a local domain. Defined under{" "}
              <Link to="/upstreams" className="underline underline-offset-2">
                Upstreams
              </Link>
              .
            </>
          }
          {...api.field("forward_zones")}
        >
          {(control) => (
            <OrderedIdList
              {...control}
              label="Forward zones"
              ordered={false}
              value={v.forward_zones}
              onChange={(x) => api.set("forward_zones", x)}
              choices={(zones.data ?? []).map((z) => ({ value: z.id ?? "", label: z.zone ? `${z.id} (${z.zone})` : z.id }))}
              addLabel="Add a forward zone"
              empty="No forward zone: every name goes to the upstream group."
            />
          )}
        </Field>
      )}
    </FormSection>
  );
  const sources = (
    <FormSection
      title="Admitted sources"
      description="Who may use this profile at all. A query from elsewhere is refused before any rule is looked at."
      advanced={!validator}
      errors={api.errorsIn("sources")}
      notes={api.notesIn(["admitted_sources"])}
      warning={warn.sources}
    >
      <Setting
        api={api}
        path="admitted_sources"
        help="Networks and client entries admitted to this profile. By default everyone is."
        effective={validator ? "The DNSSEC audit's source addresses" : undefined}
      >
        {(control) =>
          validator ? (
            <p id={control.id} className="text-body text-muted-foreground">
              Core&apos;s own addresses
            </p>
          ) : (
            <NetworkPicker
              {...control}
              allowClients
              label="Admitted sources"
              title="Admit networks and clients"
              purpose="Devices on these networks, and the devices of these client entries, may use this profile. A query from anywhere else is refused before any rule is looked at."
              empty="No one: this profile answers no one"
              value={v.admitted_sources}
              onChange={(x) => api.set("admitted_sources", x)}
            />
          )
        }
      </Setting>
    </FormSection>
  );
  if (validator)
    return (
      <>
        {answers}
        {/* What Picket holds fixed is shown open: a closed section would call it "at its default", which it is not. */}
        <FormSection title="Edge firewall">
          <Toggle api={api} path="firewall.add_entries" help="Whether an answer opens the edge's firewall for the addresses in it." on="On" off="Off" />
        </FormSection>
        {sources}
        <Explain>Blocked replies, temporary allows, traffic alert rules and browser lists are not shown: this profile blocks nothing, so they have nothing to act on.</Explain>
      </>
    );
  return (
    <>
      <FormSection
        title="Blocked replies"
        description="What a device gets for a name this profile blocks."
        advanced
        errors={api.errorsIn("blocked")}
        notes={api.notesIn(["block_response.type", "block_response.ttl"])}
        warning={warn.blocked}
      >
        <Choice api={api} path="block_response.type" terms={BLOCK_RESPONSE} help="The answer sent in place of the real one." />
        {custom && (
          <>
            <Field label="IPv4 address" help="Sent for blocked A queries: usually a host that shows a block page. Leave empty to send no IPv4 address." {...api.field("block_response.ipv4")}>
              {(control) => <Input {...control} className="max-w-md font-mono" value={v.block_response.ipv4 ?? ""} placeholder="192.168.1.2" onChange={(e) => api.set("block_response.ipv4", e.target.value.trim() || null)} autoComplete="off" />}
            </Field>
            <Field label="IPv6 address" help="Sent for blocked AAAA queries. Leave empty to send no IPv6 address." {...api.field("block_response.ipv6")}>
              {(control) => <Input {...control} className="max-w-md font-mono" value={v.block_response.ipv6 ?? ""} placeholder="fd00::2" onChange={(e) => api.set("block_response.ipv6", e.target.value.trim() || null)} autoComplete="off" />}
            </Field>
          </>
        )}
        <Setting api={api} path="block_response.ttl" help="How long a device keeps a blocked reply, in seconds, before it asks again. A short lifetime lets an allow take effect quickly.">
          {(control) => <NumberInput {...control} value={v.block_response.ttl} onChange={(n) => api.set("block_response.ttl", n)} unit="seconds" />}
        </Setting>
      </FormSection>

      <FormSection
        title="Temporary allows"
        description="Whether a device may allow a blocked name for itself for a limited time."
        advanced
        errors={api.errorsIn("allows")}
        notes={api.notesIn(["temporary_allows.self_service", ...(selfService ? ["temporary_allows.ips", "temporary_allows.max_duration", "temporary_allows.max_active", "temporary_allows.rate_per_hour"] : [])])}
      >
        <Toggle api={api} path="temporary_allows.self_service" on="Self-service" off="Off" help="Self-service lets the person at the device decide, from the block page or the browser extension. Every allow is recorded." />
        {selfService && (
          <>
            <Toggle api={api} path="temporary_allows.ips" help="Whether a device may also allow a blocked address, not only a name." on="Names and addresses can be allowed." off="Only names can be allowed." />
            <Setting api={api} path="temporary_allows.max_duration" help="The longest time one allow may last: from 1 minute to 24 days.">
              {(control) => <DurationInput {...control} value={v.temporary_allows.max_duration} onChange={(x) => api.set("temporary_allows.max_duration", x)} units={["m", "h", "d"]} />}
            </Setting>
            <Setting api={api} path="temporary_allows.max_active" help="How many allows one device may have in force at a time.">
              {(control) => <NumberInput {...control} value={v.temporary_allows.max_active} onChange={(n) => api.set("temporary_allows.max_active", n)} max={10000} />}
            </Setting>
            <Setting api={api} path="temporary_allows.rate_per_hour" help="How many new allows one device may make in an hour.">
              {(control) => <NumberInput {...control} value={v.temporary_allows.rate_per_hour} onChange={(n) => api.set("temporary_allows.rate_per_hour", n)} max={10000} />}
            </Setting>
          </>
        )}
      </FormSection>

      <FormSection
        title="Traffic alert rules"
        description="Which blocks of this profile raise a traffic alert. Alerts are raised from the queries the query log keeps, so they also depend on the Query log setting. Only answers a lookup provider marks bad are checked under every choice: for queries the log doesn't keep, against the providers named here or, with none named, the security providers this profile attaches."
        advanced
        errors={api.errorsIn("alerts")}
        notes={api.notesIn(["traffic_alerts.feed_categories", "traffic_alerts.lookup_providers"])}
      >
        <Setting api={api} path="traffic_alerts.feed_categories" help="A block decided by a feed of one of these categories raises an alert. With none chosen, feed blocks raise no alert.">
          {(control) => (
            <div id={control.id} role="group" aria-labelledby={`${control.id}-label`} aria-describedby={control["aria-describedby"]} tabIndex={-1} className="flex flex-wrap gap-x-5 gap-y-2 outline-none">
              {options(CATEGORY).map((o) => (
                <label key={o.value} className="flex items-center gap-2 text-body">
                  <Checkbox
                    checked={v.traffic_alerts.feed_categories.includes(o.value)}
                    onCheckedChange={(on) => api.set("traffic_alerts.feed_categories", on === true ? [...v.traffic_alerts.feed_categories.filter((c) => c !== o.value), o.value] : v.traffic_alerts.feed_categories.filter((c) => c !== o.value))}
                  />
                  {o.label}
                </label>
              ))}
            </div>
          )}
        </Setting>
        <Setting
          api={api}
          path="traffic_alerts.lookup_providers"
          help="A block decided by one of these lookup providers raises an alert, and so does an answer one of them marks bad."
          effective={
            v.traffic_alerts.lookup_providers === null
              ? providers.data
                ? security.length
                  ? `Now: ${security.map(escapeControl).join(", ")}. A security lookup provider added later is included.${v.query_log === "all" ? "" : " For answers the query log doesn't keep, only those this profile attaches."}`
                  : "Now: none, because no lookup provider has the category Security."
                : "Which providers that is now is still being read."
              : undefined
          }
        >
          {(control) => (
            <div className="space-y-2">
              <IdSelect
                {...control}
                className="w-full max-w-md"
                value={v.traffic_alerts.lookup_providers === null ? "every" : "these"}
                onChange={(x) => api.set("traffic_alerts.lookup_providers", x === "every" ? null : (v.traffic_alerts.lookup_providers ?? security))}
                options={[
                  { value: "every", label: "Every lookup provider whose category is Security" },
                  { value: "these", label: "Only the providers listed here" },
                ]}
              />
              {v.traffic_alerts.lookup_providers !== null && (
                <OrderedIdList
                  label="Lookup providers that alert"
                  ordered={false}
                  value={v.traffic_alerts.lookup_providers}
                  onChange={(x) => api.set("traffic_alerts.lookup_providers", x)}
                  choices={(providers.data ?? []).map((p) => ({ value: p.id ?? "", label: `${p.id} (${label(CATEGORY, p.category ?? "security")})` }))}
                  addLabel="Add a lookup provider"
                  empty="None: no lookup provider's blocks raise an alert."
                />
              )}
            </div>
          )}
        </Setting>
      </FormSection>

      <FormSection
        title="Edge firewall"
        description="On an edge whose firewall enforces, a device can only connect to addresses a DNS answer opened for it."
        advanced
        errors={api.errorsIn("firewall")}
        notes={api.notesIn(["firewall.add_entries", ...(fw ? ["firewall.granularity", "firewall.grace_s", "firewall.on_full", "firewall.confirm_before_answer"] : [])])}
        warning={warn.firewall}
      >
        <Toggle
          api={api}
          path="firewall.add_entries"
          help="Whether an answer to this profile's devices opens the edge's firewall for the addresses in it."
          on="Answers open the firewall for their addresses."
          off="Answers open nothing: where the firewall enforces, these devices reach only what is allowed there by other means."
        />
        {fw && (
          <>
            <Choice api={api} path="firewall.granularity" terms={FW_GRANULARITY} help="Whose connections an opened address is for." />
            <Setting api={api} path="firewall.grace_s" help="How long an address stays open after its answer expired, in seconds, so connections in use are not cut.">
              {(control) => <NumberInput {...control} value={v.firewall.grace_s} onChange={(n) => api.set("firewall.grace_s", n)} unit="seconds" />}
            </Setting>
            <Choice api={api} path="firewall.on_full" terms={FW_ON_FULL} help="What a device gets when the edge's firewall set has no room for another address." />
            <Toggle
              api={api}
              path="firewall.confirm_before_answer"
              help={
                <>
                  Where an edge's firewall enforces for the device, hold each answer until the firewall is confirmed open for every address in it. If that fails or takes longer than the edge's wait, the device gets a failed query (SERVFAIL) instead, a full
                  firewall set included, whatever is chosen above. <ModeBadge mode="enforcing" />
                </>
              }
              on={FW_CONFIRM.true.help}
              off={FW_CONFIRM.false.help}
            />
            {v.firewall.confirm_before_answer && <Explain>{FW_CONFIRM_LIMITS}</Explain>}
          </>
        )}
      </FormSection>

      {answers}
      {sources}

      <FormSection
        title="Browser lists"
        description="A subscription for a browser's content blocker, made from this profile's bundles."
        advanced
        errors={api.errorsIn("browser")}
        notes={api.notesIn(["browser_list.enabled"])}
      >
        <Toggle
          api={api}
          path="browser_list.enabled"
          help={`Publishes two lists for this profile. ${BROWSER_LIST_VARIANTS.map((x) => `${x.name}: ${x.who.toLowerCase()}`).join(" ")} ${BROWSER_LIST_NOTE} A subscription protects only for the rules it contains, and another blocker's rule can still block a name Picket allows.`}
          on="Published. The addresses to subscribe to are on the Overview tab once the profile is saved."
          off="Not published."
        />
      </FormSection>
    </>
  );
}
