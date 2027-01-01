import { RelatedList } from "./table";
import { escapeControl } from "../src/lib/text";
import { BUNDLE_RECORDS_HELP } from "../src/lib/terms";
import { SettingLabel } from "./primitives";
import { required } from "../demo/required";
import { timestamp, relativeTime } from "./time";
import { FeedHistory } from "./checks";
import { FeedRecords } from "./records";
import { checksFor } from "./safety";
import { icons } from "./icons";
import { decisionColours } from "./decisions";
import { isArea, protocolName } from "./catalog";
import { CatalogDetails } from "./manage";
import { PicketRuleList } from "../src/features/feeds/picket-rules";
import { enforceTrial, stopTrial } from "../src/features/profiles/model";
import { hasDraft } from "./drafts";
import { acceptsFeed } from "./feed-files";
import { ignoringBundles } from "../src/features/bundles/picket";
import { encryptedDns } from "../src/features/network/edge-dns";
import { PluginDetails } from "./plugin-details";
import { Action, PanelAction, ActionHint, Manage, HeldActions, heldFacts, QuickActions } from "./actions";
import { AlertInspector } from "./alerts";
import { StandaloneGateway } from "./edges";
import { useRef, useState, useLayoutEffect } from "react";
import { upstreamBlockText } from "../src/features/queries/reason";
import { QueryResult } from "../src/live/query-result";
import { answersWithRecords, outcomeName, validateDomainInput } from "../src/features/check/preview";
import { checkName as askCheck, type DemoCheck } from "./check-name";
import { ArrowUpRight, FlaskConical, ListFilter, Earth, RefreshCw, Search } from "lucide-react";
import { QueryActions, QueryTimeline } from "./query";
import {
  countLabel,
  fmt,
  feedCount,
  history,
  memory,
  purpose,
  isPolicyRefusal,
  policy,
  profileBundles,
  trialLimit,
  preset,
  recent,
  rangeLabel,
  reason, assignmentAtQuery,
  mainBinding,
  matchesUpdate,
  providerFailure,
  type Profile,
  type Feed,
  type Bundle,
  type Log,
  type List,
} from "./model";
import {
  Activity,
  AlertLink,
  DeviceLabel,
  FeedIdentity,
  FeedLink,
  GatewayLabel,
  ChangeChart,
  SettingsGroup,
  Choice,
  Identity,
  FactList,
  LinkRow,
  Note,
  Outcome,
  Panels,
  ProfileLabel,
  ProfileList,
  profileOptions,
  QueryList,
  Section,
  State,
  UnknownDevice,
} from "./shared";
import { DeviceDetails, NetworkDetails, StationList, TopDomains, type DetailProps } from "./inventory";

export function profileRole(p: Profile, id: string) {
  if (p.trial_bundles?.includes(id)) return "Trial";
  if (p.allow?.includes(id)) return "Allow";
  return "Block";
}
export const edgeBuild = (b: Bundle) => ["block", "allow"].includes(b.purpose);

const INVALID_DOMAIN_MESSAGE = "Enter a domain such as ads.example.net.";

export { validateDomainInput };

function checkBadgeTone(label: string) {
  if (Object.hasOwn(decisionColours, label)) return decisionColours[label];
  if (label === "Invalid name") return "amber";
  if (label === "Exception") return "blue";
  return "gray";
}

function formatCheckDecision({ decision, hit, trial }: DemoCheck, data: DetailProps["data"]): [string, string] {
  const bundle = (id: string) => data.bundles.find((b) => b.id === id)?.name ?? id;
  switch (decision.kind) {
    case "local":
      return ["Local answer", decision.addresses.join(", ") || "“no such name” (NXDOMAIN)"];
    case "forward":
      return ["Forwarded", "Matches the " + String(data.zones.find((z) => z.id === decision.zone)?.values.zone ?? "forwarding") + " zone."];
    case "unknown":
      return ["Unknown", "Couldn’t check " + bundle(decision.bundle) + "."];
    case "none":
      if (decision.exception) return ["Allowed", "An exception in " + bundle(decision.exception) + " applies."];
      return ["Allowed", trial ? bundle(trial) + " only monitors matches." : "No blocking rule matched in this profile’s lists."];
    case "replace":
    case "allow":
    case "block": {
      const feed = data.feeds.find((f) => f.id === hit?.feed);
      const reason = "Matched " + (feed ? feed.name + " in " : "") + bundle(decision.bundle) + ".";
      if (decision.kind === "replace") return [decision.records ? "Rewritten" : "Refused", reason];
      return [decision.kind === "allow" ? "Allowed" : "Blocked", reason];
    }
  }
}

function checkName({ demo, data }: DetailProps, profile: Profile, input: string): [string, string] {
  const name = validateDomainInput(input);
  if (!name) return ["Invalid name", INVALID_DOMAIN_MESSAGE];
  const zones = data.zones.map(({ id, values }) => ({ id, zone: String(values.zone), group: String(values.group) }));
  const explain = (id: string) => (data.bundles.some((b) => b.id === id) ? demo.explain(id, { qname: name, qtype: "A" }) : undefined);
  return formatCheckDecision(askCheck(name, profile, zones, explain), data);
}

function ProfileCheck({ p, ctx }: Readonly<{ p: Profile; ctx: DetailProps }>) {
  return (
    <Section title="Check a name">
      <DomainCheck run={(name) => checkName(ctx, p, name)}
        pending={ctx.data.bundles.some((b) => b.behind && [p.allow, p.block, p.trial_bundles].some((ids) => ids?.includes(b.id)))} />
    </Section>
  );
}
function DomainCheck({ run, pending }: Readonly<{ run: (name: string) => [string, string]; pending: boolean }>) {
  const [result, setResult] = useState<[string, string]>();
  const output = useRef<HTMLOutputElement>(null);
  useLayoutEffect(() => {
    if (result) output.current?.scrollIntoView({ block: "nearest" });
  }, [result]);
  return (
    <>
      <form
        className="profile-check"
        onSubmit={(event) => {
          event.preventDefault();
          const domain = new FormData(event.currentTarget).get("domain");
          if (typeof domain === "string") setResult(run(domain));
        }}
      >
        <input
          aria-label="Domain name"
          name="domain"
          placeholder="ads.example.net"
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          onChange={() => setResult(undefined)}
        />
        <button className="primary action" type="submit">
          Check
        </button>
      </form>
      <output ref={output} className="check-result">
        {result && (
          <>
            <State tone={checkBadgeTone(result[0])}>{result[0]}</State>{" "}
            {result[1]}
            {pending && result[0] !== "Invalid name" && !["Local answer", "Forwarded"].includes(result[0]) &&
              <p>This check uses current lists. The published rules may give a different result until the next build.</p>}
          </>
        )}
      </output>
    </>
  );
}

function StartTrial({ feed, ctx }: Readonly<{ feed: Feed; ctx: DetailProps }>) {
  const { data } = ctx;
  const [id, setId] = useState("");
  const hasProfile = data.profiles.some((p) => p.id === id);
  function unavailable(id: string) {
    const p = data.profiles.find((p) => p.id === id);
    if ((p?.trial_bundles?.length ?? 0) >= trialLimit) return "Trial limit reached";
    if (data.bundles.some((b) => b.feeds?.length === 1 && b.feeds[0]?.feed === feed.id && p?.trial_bundles?.includes(b.id)))
      return "Already on trial";
  }
  return (
    <PanelAction label="Start trial" icon={<FlaskConical />} title="Start trial" submit="Start trial"
      hint="See what this feed would block without changing DNS replies."
      onOpen={() => setId("")} submitDisabled={!hasProfile || !!unavailable(id)}
      apply={() => {
        if (hasDraft()) throw new Error("Apply or cancel your changes first.");
        ctx.demo.startTrial(id, feed.id);
        ctx.changed("Trial started");
        ctx.openTrial(id);
      }}>
      <div className="section-title"><h3>{feed.name}</h3></div>
      <div className="field">
        <span>Profile</span>
        <Choice label="Profile" value={id} options={profileOptions(data)} inherited="Select a profile" unavailable={unavailable} onChange={setId} />
      </div>
      <p>Picket records what this feed would block, even when ordinary allowed queries aren&apos;t logged. Blocking stays the same.</p>
    </PanelAction>
  );
}

function trialRangeNote(started: number, range: DetailProps["range"]) {
  if (started >= range.to) return " · Outside this time range";
  if (started > range.from) return " · Earlier queries excluded";
  return "";
}

function TrialSummary({ p, ctx, logs }: Readonly<{ p: Profile; ctx: DetailProps; logs: Log[] }>) {
  const [selected, setSelected] = useState("");
  const [destination, setDestination] = useState("");
  const bundles = (p.trial_bundles ?? []).flatMap((id) => ctx.data.bundles.filter((b) => b.id === id));
  const bundle = bundles.find((b) => b.id === selected) ?? bundles.at(-1);
  if (!bundle) return null;
  const { id, name } = bundle;
  const started = ctx.demo.trialStarted(p.id, id);
  const matches = logs.filter((l) => (started === undefined || Date.parse(l.ts) >= started) && l.trials?.some((hit) => hit.bundle === id));
  const targets = ctx.data.bundles.filter((b) => p.block?.includes(b.id) && !b.trial_profile &&
    bundle.feeds?.some((m) => !b.feeds?.some((f) => f.feed === m.feed)));
  const target = targets.find((b) => b.id === destination);
  const affected = ctx.data.profiles.filter((other) => other.block?.includes(destination));
  const clients = new Set(matches.map((l) => l.edge + "/" + (l.device ?? l.source_addr)));
  const domains = new Set(matches.map((l) => l.qname));
  function finish(enforce: boolean) {
    if (hasDraft()) throw new Error("Apply or cancel your profile changes first.");
    const next = enforce ? enforceTrial(p, id) : stopTrial(p, id);
    if (!next) throw new Error("This trial has ended.");
    ctx.demo.editProfile(p.id, { trial_bundles: next.trial_bundles, ...(enforce && { block: next.block }) });
    ctx.changed(enforce ? "Now enforcing " + name : "Stopped trial of " + name);
  }
  const promoteDetails = target ? (
    <>
      <p>Add missing feeds to {target.name}. Existing feed settings stay unchanged.</p>
      <FactList rows={[{ label: "Used by", value: <ProfileList data={ctx.data} ids={affected.map((p) => p.id)} label={"Profiles using " + target.name} empty="No profiles" /> }]} />
    </>
  ) : (
    <p>Keep this bundle and enable blocking for {p.name}.</p>
  );
  return (
    <Section title="Bundle trial" action={<small>{rangeLabel(ctx.range)}</small>}>
      {bundles.length === 1 ? <strong>{name}</strong> : (
        <Choice label="Trial bundle" value={id} onChange={setSelected} options={bundles.map((b) => ({ value: b.id, label: b.name }))} />
      )}
      {started !== undefined && <p>Started {timestamp(started)}{trialRangeNote(started, ctx.range)}</p>}
      <div className="trial-stats">
        <span>Would block<b>{fmt(matches.length)}</b></span>
        <span>Devices<b>{fmt(clients.size)}</b></span>
        <span>Domains<b>{fmt(domains.size)}</b></span>
      </div>
      <div className="trial-actions" key={id}>
        <a className="text-link" {...ctx.go.link("queries", undefined, "trial:" + p.id + "/" + id)}>
          View matches <ArrowUpRight size={14} />
        </a>
        {bundle.trial_profile === p.id && targets.length ? (
          <PanelAction label="Enforce" title="Enforce trial" submit="Enforce" onOpen={() => setDestination("")}
            apply={() => {
              if (!destination) {
                finish(true);
                return;
              }
              if (hasDraft()) throw new Error("Apply or cancel your profile changes first.");
              if (!target) throw new Error("Choose a block bundle.");
              ctx.demo.promoteTrial(p.id, id, destination);
              ctx.changed("Added trial feeds to " + target.name);
            }}>
            <div className="section-title"><h3>{name}</h3></div>
            <div className="field">
              <span>Block bundle</span>
              <Choice label="Block bundle" value={destination} onChange={setDestination}
                options={[{ value: "", label: "Keep as a separate bundle" }, ...targets.map((b) => ({ value: b.id, label: b.name }))]} />
            </div>
            {promoteDetails}
          </PanelAction>
        ) : <Action label="Enforce" title="Enforce this bundle?" submit="Enforce" apply={() => finish(true)}>
          Move {name} into the block bundles for {p.name}. Matching requests from any device using this profile can be blocked.
        </Action>}
        <Action label="Stop trial" title="Stop this trial?" submit="Stop trial" apply={() => finish(false)}>
          Stop checking {name} on {p.name} without enabling blocking. Recorded queries stay in the log.
          {bundle.trial_profile === p.id && " Picket removes the trial bundle if nothing else uses it."}
        </Action>
      </div>
    </Section>
  );
}

/** Who may ask for a profile by name besides those that have it by default. */
function namedAccessText(clients: number, encrypted: boolean) {
  if (!clients) return "No client has permission to request this profile by name only.";
  const count = countLabel(clients, "client");
  if (encrypted) return count + " can also request this profile by name over DoH or DoT.";
  return `${count} ${clients === 1 ? "has" : "have"} permission to request this profile by name.`;
}

export function ProfileDetails({ p, ctx }: Readonly<{ p: Profile; ctx: DetailProps }>) {
  const { data, go, range, tab, setTab } = ctx;
  const clients = data.clients.filter((d) => policy(d)?.profile === p.id);
  const networks = data.networks.filter((n) => mainBinding(n)?.profile === p.id);
  const additional = data.networks.filter((n) => !networks.includes(n) && n.bindings.some((b) => b.profile === p.id));
  const named = data.clients.filter((d) => policy(d)?.profile !== p.id && d.effective[0]?.named.profiles.includes(p.id));
  const encrypted = !!encryptedDns(data.settings.settings);
  const logs = recent(
    data.queries.filter((l) => l.profile === p.id),
    range,
  );
  return (
    <Panels
      tab={tab}
      setTab={setTab}
      items={[
        {
          label: "Overview",
          content: <>
            <Section title="Recorded activity" action={<small>{rangeLabel(range)}</small>}>
              <Activity logs={logs} range={range} />
            </Section>
            <TrialSummary p={p} ctx={ctx} logs={logs} />
            <Section title="Recent queries">
              <QueryList data={data} logs={logs} go={go} scope={"profile:" + p.id} />
            </Section>
            <TopDomains logs={logs} data={data} />
            <ProfileCheck key={p.id} p={p} ctx={ctx} />
          </>,
        },
        {
          label: "Assignments",
          content: <>
            <Section title="Network defaults">
              <RelatedList noun="networks">
                {networks.map((n) => (
                  <LinkRow key={n.id} id={n.id} page="networks" go={go} icon={<icons.networks />} label={n.name} disabled={n.enabled === false} />
                ))}
              </RelatedList>
              {!networks.length && <p>No network uses this default.</p>}
            </Section>
            <Section title="Client Devices using it by default">
              <StationList list={clients} go={go} />
            </Section>
            <Section title="UniFi Devices using it by default">
              <StationList list={data.managed.filter((d) => policy(d)?.profile === p.id)} go={go} />
            </Section>
            <Section title="Named access">
              {!encrypted && (
                <Note severity="warning" title="Encrypted DNS is off">
                  No client can request a profile by name until{" "}
                  <a className="text-link" {...go.link("admin", undefined, "", undefined, "encrypted-dns-hostname")}>
                    an encrypted DNS hostname is set
                  </a>. The permissions below stay configured.
                </Note>
              )}
              <p>{namedAccessText(named.length, encrypted)}</p>
              {named.length > 0 && (
                <a className="text-link" {...go.link("clients", undefined, "", undefined, undefined, { profile: p.id })}>
                  Clients with this profile <ArrowUpRight size={14} />
                </a>
              )}
              {additional.length > 0 && <p>Networks with it as an additional profile:</p>}
              <RelatedList noun="networks">
                {additional.map((n) => (
                  <LinkRow key={n.id} id={n.id} page="networks" go={go} icon={<icons.networks />} label={n.name} disabled={n.enabled === false} />
                ))}
              </RelatedList>
            </Section>
          </>,
        },
        { label: "Settings", content: <Manage key={p.trial_bundles?.join("/")} record={{ page: "profiles", item: p }} ctx={ctx} /> },
      ]}
    />
  );
}
function Trend({ f }: Readonly<{ f: Feed }>) {
  const [days, setDays] = useState(30);
  const series = history(f.id, feedCount(f), days);
  const start = series[0], middle = series[Math.floor(days / 2)], end = series.at(-1);
  if (!start || !middle || !end) return null;
  const day = (t: number) => new Date(t).toLocaleDateString("en-GB", { month: "short", day: "numeric" });
  return (
    <Section
      title="Record changes"
      action={
        <Choice
          small
          label="History"
          value={String(days)}
          onChange={(v) => setDays(+v)}
          options={[
            { value: "7", label: "7 days" },
            { value: "30", label: "30 days" },
            { value: "90", label: "90 days" },
          ]}
        />
      }
    >
      <ChangeChart key={days} series={series} label={`Illustrative changes over ${days} days`} />
      <div className="ticks">
        <span>{timestamp(start.time, day(start.time), { inline: true })}</span>
        <span>{timestamp(middle.time, day(middle.time), { inline: true })}</span>
        <span>{timestamp(end.time, "Today", { inline: true })}</span>
      </div>
      <p>Illustrative daily history for this design. The current total comes from the demo.</p>
    </Section>
  );
}
// Only the DNS total is in the feed API. Keep this proposed breakdown in the
// presentation layer so illustrative counts never affect activity or totals.
function DnsBreakdown({ count, regex = Math.floor(count * 0.002), collapsible = false }: Readonly<{ count: number; regex?: number; collapsible?: boolean }>) {
  const [open, setOpen] = useState(false);
  const suffix = Math.min(count - regex, Math.floor(count * 0.236));
  const wild = Math.min(count - regex - suffix, Math.floor(count * 0.014));
  const groups = [
    ["Exact domains", count - suffix - regex - wild, "blue"],
    ["Domain suffixes", suffix, "teal"],
    ["Wildcards", wild, "indigo"],
    ["Regular expressions (regex)", regex, "amber"],
  ] as const;
  if (groups.filter(([, total]) => total > 0).length < 2) return null;
  const breakdown = (
    <>
      <h3>Illustrative DNS split</h3>
      <div className="composition" aria-hidden="true">
        {groups.map(([name, total, tone]) => (
          <i key={name} className={tone} style={{ flex: total }} />
        ))}
      </div>
      {groups.map(([name, total, tone]) => (
        <div className="legend" key={name}>
          <i className={"chart-key " + tone} />
          {name}
          <span>{fmt(total)}</span>
        </div>
      ))}
    </>
  );
  if (!collapsible) return breakdown;
  return (
    <>
      <button className="text-link" aria-expanded={open} onClick={() => setOpen(!open)}>
        <ListFilter />
        {open ? "Hide" : "Show"} rule breakdown
      </button>
      {open && <div className="indent">{breakdown}</div>}
    </>
  );
}
function findFeedFailureAlert(f: Feed, rejected: Feed["status"]["latest_run"], alerts: DetailProps["data"]["alerts"]) {
  if (rejected) return alerts.find((a) => a.state === "open" && matchesUpdate(a, f, rejected.id));
  const feedAlert = alerts.find((a) => a.state === "open" && a.kind === "feed_down" && a.feed === f.id);
  if (feedAlert) return feedAlert;
  return f.provider ? providerFailure(alerts, f.provider) : undefined;
}

function idsModeDescription(mode: Feed["idsMode"]) {
  if (mode === "drop") return "Original signatures are excluded from bundle downloads.";
  if (mode === "aggregate") return "Bundles retain missing signatures until their configured expiry.";
  return "Bundles publish the latest original signatures in a separate .rules file.";
}

export function FeedDetails({ f, ctx }: Readonly<{ f: Feed; ctx: DetailProps }>) {
  const { go, data } = ctx;
  const s = f.status,
    pending = s.pending_update?.status === "held" ? s.pending_update : undefined;
  const rejected = s.latest_run?.status === "rejected" ? s.latest_run : undefined;
  const heldAlert = data.alerts.find((a) => matchesUpdate(a, f, pending?.run));
  const failure = findFeedFailureAlert(f, rejected, data.alerts);
  const used = data.bundles.filter((b) => b.feeds?.some((m) => m.feed === f.id));
  const canTrial = f.enabled !== false && acceptsFeed("block", f.format);
  return (
    <>
      <Panels
        tab={ctx.tab}
        setTab={ctx.setTab}
        items={[
          {
            label: "Overview",
            content: <>
              <FeedIdentity feed={f} total={feedCount(f)} data={data} go={go} />
              {f.enabled && (rejected || f.failedCheck) && (
                <Note
                  severity="critical"
                  title={<>{rejected ? "Update rejected" : "Download failed"} · {relativeTime(s.last_check)}</>}
                  action={<AlertLink alert={failure} go={go} />}
                >
                  {escapeControl(rejected?.error ?? f.failedCheck?.error ?? "")} The previous version is still in use.
                </Note>
              )}
              {pending && (
                <Note
                  severity="warning"
                  title={<>Update held · {relativeTime(pending.since)}</>}
                  action={<AlertLink alert={heldAlert} go={go} />}
                >
                  <p>
                    {pending.gate === "change_ratio"
                      ? "This update exceeds the change limit. The previous version is still in use."
                      : escapeControl(pending.reason ?? "")}
                  </p>
                  <FactList rows={heldFacts(f)} />
                </Note>
              )}
              {(canTrial || pending) && <QuickActions>
                {pending && <HeldActions feed={f} ctx={ctx} />}
                {canTrial && <StartTrial feed={f} ctx={ctx} />}
              </QuickActions>}
              <Section title="Bundles using this feed">
                <RelatedList noun="bundles">
                  {used.map((b) => (
                    <LinkRow key={b.id} go={go} page="bundles" id={b.id} label={b.name} meta={b.trial_profile && "Trial"} icon={<icons.bundles />} />
                  ))}
                </RelatedList>
                {!used.length && <p>No bundle uses this feed.</p>}
              </Section>
              <Section title="Query matches" action={<small>{rangeLabel(preset(24))}</small>}>
                <FactList
                  rows={[
                    { label: "Decided the reply", value: s.hits_24h ? fmt(s.hits_24h.decisive) : "—" },
                    { label: "Also matched", value: s.hits_24h ? fmt(s.hits_24h.also_matched) : "—" },
                  ]}
                />
              </Section>
              <FeedHistory demo={ctx.demo} feed={f} />
              {f.provider && <Trend f={f} />}
            </>,
          },
          {
            label: "Records",
            content: f.picket ? (
              <PicketRuleList rules={ctx.demo.picketRules(f.id)} onSwitch={(rule, on) => ctx.changed(ctx.demo.switchPicketRule(f.id, rule, on))} />
            ) : <FeedRecords key={f.recordVersion} feed={f} ctx={ctx}>
              <section className="section">
                <FactList
                  rows={[
                    { label: "DNS rules", value: fmt(s.totals.dns ?? 0) },
                    { label: "IPs and ranges", value: fmt(s.totals.ip ?? 0) },
                    { label: "Browser rules", value: fmt(s.totals.browser ?? 0) },
                  ]}
                />
                <DnsBreakdown count={s.totals.dns ?? 0} regex={f.regex} />
              </section>
              {f.format === "suricata" && (
                <Section title="IDS source rules" action={<strong>{f.idsRules == null ? "—" : fmt(f.idsRules)}</strong>}>
                  <p>
                    {idsModeDescription(f.idsMode)}
                    {" "}DNS and IP matches are counted separately.
                  </p>
                </Section>
              )}
            </FeedRecords>,
          },
          ...(f.picket ? [] : [{ label: "Settings" as const, content: <Manage record={{ page: "feeds", item: f }} ctx={ctx} /> }]),
        ]}
      />{" "}
    </>
  );
}
function noMatchResult(matchCount: number): [string, string] {
  return [
    "No match",
    matchCount > 0
      ? "Matching rules in this bundle don’t decide this name."
      : "No rule in this bundle matches this name.",
  ];
}

function matchedSource(source: string | undefined, fallback: string, prefix = "Matched ") {
  return source ? `${prefix}${source}.` : fallback;
}

type BundleExplanation = Pick<ReturnType<DetailProps["demo"]["explain"]>, "outcome" | "matches">;

function formatRewriteBundleCheck(result: BundleExplanation, source?: string): [string, string] {
  const rewrites = result.outcome === "rewrite" || answersWithRecords(result.outcome);
  return rewrites
    ? ["Rewritten", matchedSource(source, "Matched a rewrite rule in this bundle.", "Matched rewrite in ")]
    : ["Refused", matchedSource(source, "Matched a refusal rule in this bundle.", "Matched refusal rule in ")];
}

export function formatBundleCheckResult(
  b: Pick<Bundle, "purpose">,
  result: BundleExplanation,
  feeds: readonly Pick<Feed, "id" | "name">[],
): [string, string] {
  const decisive = result.matches.find((m) => m.role === "decisive");
  const source = decisive ? (feeds.find((f) => f.id === decisive.feed)?.name ?? decisive.feed) : undefined;
  const outcome = outcomeName(result.outcome);
  if (outcome === "none") return noMatchResult(result.matches.length);
  if (outcome === "exception") {
    return ["Exception", source ? `Exception in ${source} cancels that feed’s block.` : "An exception cancels its own feed’s block of this name."];
  }
  if (outcome === "rewrite" || outcome === "host_mapping") return formatRewriteBundleCheck(result, source);
  if (outcome === "block") {
    return b.purpose === "reference"
      ? ["Match", matchedSource(source, "Matched a rule in this bundle.")]
      : ["Blocked", matchedSource(source, "Matched a blocking rule in this bundle.")];
  }
  if (outcome === "allow") return ["Allowed", matchedSource(source, "Matched an allow rule in this bundle.")];
  if (outcome === "in_scope") return ["In scope", matchedSource(source, "Matched a scope rule in this bundle.")];
  if (!decisive) return noMatchResult(result.matches.length);
  return ["Match", matchedSource(source, "Matched a rule in this bundle.")];
}

function BundleCheck({ b, ctx }: Readonly<{ b: Bundle; ctx: DetailProps }>) {
  function run(input: string): [string, string] {
    const name = validateDomainInput(input);
    if (!name) return ["Invalid name", INVALID_DOMAIN_MESSAGE];
    const explanation = ctx.demo.explain(b.id, { qname: name, qtype: "A" });
    return formatBundleCheckResult(b, explanation, ctx.data.feeds);
  }
  return (
    <SettingsGroup title="Check a name" icon={Search}>
      <DomainCheck run={run} pending={b.behind} />
    </SettingsGroup>
  );
}
export function buildState({ build, behind }: Bundle) {
  if (build.building) return { label: "Building", tone: "blue" };
  if (build.status === "failed") return { label: "Failed", tone: "red" };
  if (build.status === "never") return { label: "Not built", tone: "gray" };
  if (behind) return { label: "Rebuild pending", tone: "blue" };
  return { label: "Built", tone: "green" };
}

/** The entries of a kind that a bundle's sources give it. */
function given(b: Bundle, feeds: readonly Feed[], type: "dns" | "ip" | "browser") {
  return (b.feeds ?? []).reduce((sum, m) => {
    if (m.rule_types && !m.rule_types.includes(type)) return sum;
    return sum + (feeds.find((f) => f.id === m.feed)?.status.totals[type] ?? 0);
  }, 0);
}

function BundleBuildSummary({ b, feeds }: Readonly<{ b: Bundle; feeds: readonly Feed[] }>) {
  if (edgeBuild(b)) {
    const ip = given(b, feeds, "ip");
    // The feeds' own totals: the compiled records are those of the last build, none during the first.
    const rules = given(b, feeds, "dns") + ip + given(b, feeds, "browser");
    return (
      <>
        {!!b.feeds?.length && rules === 0 && (
          <Note severity="warning">No source feed gives this bundle any rules. Check their rule types under Settings → Advanced.</Note>
        )}
        <div className="figures">
          <div>
            <small><SettingLabel label="Records" help={BUNDLE_RECORDS_HELP} /></small>
            <strong>{fmt(b.keys)}</strong>
          </div>
          <div>
            <small>RAM per edge</small>
            <strong>{memory(b.ram)}</strong>
          </div>
        </div>
        <FactList
          rows={[
            ...(ip ? [{ label: "IPs and ranges", value: fmt(ip) }] : []),
            { label: "Disk-backed pages", value: memory(b.disk) },
            { label: "Memory cap", value: b.hot_max_mib ? `${b.hot_max_mib} MiB` : "None" },
          ]}
        />
        <DnsBreakdown count={b.keys} collapsible />
      </>
    );
  }
  if (b.purpose === "ids") {
    return (
      <p>
        {b.rulesUrl
          ? "IDS only. This bundle doesn’t filter DNS queries."
          : "Choose a Suricata feed that publishes signatures."}
      </p>
    );
  }
  if (b.purpose === "lookup_scope") {
    return <p>These rules select which names a lookup provider checks. They don’t block or allow queries on their own.</p>;
  }
  return <p>This bundle has no DNS memory allocation on an edge.</p>;
}

/** An ignore bundle is never built. It shows what it holds and who uses it. */
function IgnoreBundleOverview({ b, ctx }: Readonly<{ b: Bundle; ctx: DetailProps }>) {
  const { go, data } = ctx;
  const users = ignoringBundles(b.id, data.bundles);
  return (
    <>
      <Identity icon={<div className="emblem"><icons.bundles /></div>} title={purpose(b.purpose) + " bundle"}>{null}</Identity>
      <Section title="Member feeds">
        <RelatedList noun="feeds">
          {bundleFeeds(b, data.feeds).map((f) => <FeedLink key={f.id} feed={f} go={go} />)}
        </RelatedList>
        {!b.feeds?.length && <p>No feeds assigned.</p>}
      </Section>
      <Section title="Block bundles that use it">
        <RelatedList noun="bundles">
          {users.map((user) => (
            <LinkRow key={user.id} go={go} page="bundles" id={user.id} label={user.name} icon={<icons.bundles />} />
          ))}
        </RelatedList>
        {!users.length && <p>No block bundle uses it.</p>}
      </Section>
    </>
  );
}

const bundleFeeds = (b: Bundle, feeds: readonly Feed[]) => feeds.filter((f) => b.feeds?.some((m) => m.feed === f.id));

function BundleUsageSection({ b, sources, used, ctx }: Readonly<{ b: Bundle; sources: Feed[]; used: Profile[]; ctx: DetailProps }>) {
  const { go, data } = ctx;
  if (b.purpose === "reference") {
    return (
      <Section title="Feeds checked against this bundle">
        <RelatedList noun="feeds">
          {sources.map((f) => (
            <FeedLink key={f.id} feed={f} go={go} />
          ))}
        </RelatedList>
        {!sources.length && <p>No feeds are checked against this bundle.</p>}
        <a className="text-link" {...go.link("settings", "safety")}>
          Safety settings
        </a>
      </Section>
    );
  }
  if (!edgeBuild(b)) return null;
  return (
    <Section title="Profiles using this bundle">
      <RelatedList noun="profiles">
        {used.map((p) => (
          <LinkRow
            key={p.id}
            go={go}
            page="profiles"
            id={p.id}
            label={<ProfileLabel data={data} id={p.id} />}
            meta={profileRole(p, b.id)}
          />
        ))}
      </RelatedList>
      {!used.length && <p>No direct profile assignments.</p>}
    </Section>
  );
}

export function BundleDetails({ b, ctx }: Readonly<{ b: Bundle; ctx: DetailProps }>) {
  const { go, data } = ctx;
  const status = buildState(b);
  const used = data.profiles.filter((p) => profileBundles(p).includes(b.id));
  const providers = ctx.demo.lookupUsers(b.id);
  const sources = data.feeds.filter((f) => checksFor(f, data.bundles, data.safety).includes(b.id));
  return (
    <>
      <Panels
        tab={ctx.tab}
        setTab={ctx.setTab}
        items={[
          {
            label: "Overview",
            content: b.purpose === "ignore" ? <IgnoreBundleOverview b={b} ctx={ctx} /> : <>
              <Identity
                icon={<div className="emblem"><icons.bundles /></div>}
                title={b.trial_profile ? "Trial bundle" : purpose(b.purpose) + " bundle"}
              >
                <State tone={status.tone}>{status.label}</State>
                {b.build.built_at && (
                  <span>
                    {" · "}
                    {b.build.building || b.build.error || b.behind ? "Last built " : ""}
                    {relativeTime(b.build.built_at)}
                  </span>
                )}
              </Identity>
              {b.build.error && <Note severity="warning">{escapeControl(b.build.error)}</Note>}
              <Section title="Latest build" action={b.trial_profile ? <small>{purpose(b.purpose)}</small> : undefined}>
                <BundleBuildSummary b={b} feeds={data.feeds} />
                {b.rulesUrl && (
                  <a className="text-link" {...go.link("ids", b.id)}>
                    Suricata downloads <ArrowUpRight size={14} />
                  </a>
                )}
              </Section>
              <QuickActions>
                <ActionHint hint="Rebuild this bundle using its current source feeds.">
                  <button
                    className="action secondary"
                    disabled={b.build.building}
                    onClick={() => {
                      ctx.demo.rebuild(b.id);
                      ctx.changed("Bundle build started");
                    }}
                  >
                    <RefreshCw />
                    Build now
                  </button>
                </ActionHint>
              </QuickActions>
              {b.purpose !== "ids" && <BundleCheck key={b.id} b={b} ctx={ctx} />}
              <BundleUsageSection b={b} sources={sources} used={used} ctx={ctx} />
              {(providers.length > 0 || b.purpose === "lookup_scope") && (
                <Section title="Lookup providers using this bundle">
                  <RelatedList noun="providers">
                    {providers.map(({ id, name, values }) => (
                      <LinkRow
                        key={id}
                        go={go}
                        page="lookups"
                        id={id}
                        label={name}
                        icon={<icons.lookups />}
                        meta={values.exclude_bundles?.includes(b.id) ? "Skip" : "Include"}
                      />
                    ))}
                  </RelatedList>
                  {!providers.length && <p>No providers use this bundle.</p>}
                </Section>
              )}
            </>,
          },
          { label: "Settings", content: <Manage record={{ page: "bundles", item: b }} ctx={ctx} /> },
        ]}
      />{" "}
    </>
  );
}
function cachedAnswer(upstream: Log["upstream"]) {
  // Provider verdicts have a separate cache. Only the upstream record describes the DNS answer.
  const answer = upstream as { cached?: boolean; stale?: boolean } | null;
  if (answer?.cached === false) return "No";
  if (answer?.cached !== true) return "Not recorded";
  if (answer.stale === true) return "Yes · Stale";
  return answer.stale === false ? "Yes · Fresh" : "Yes";
}

function dnssecOutcomeTone(outcome: string) {
  if (outcome === "bogus") return "red";
  if (outcome === "secure") return "green";
  return "muted";
}

function Record({ l, ctx }: Readonly<{ l: Log; ctx: DetailProps }>) {
  const { data, go } = ctx;
  const device = data.stationFor(l);
  const alert = data.alerts.find((a) => a.state === "open" &&
    [a.details, ...a.history.map((entry) => entry.detail)].some((detail) => (detail as { record?: string } | null)?.record === l.id));
  const check = data.latestCheck(l);
  const proof = check?.proof || check?.ede_text;
  const dnssecAlert =
    check?.outcome === "bogus" &&
    data.alerts.find((a) => {
      const details = a.details as { zone?: string; names?: { name: string }[] } | null;
      return (
        a.kind === "dnssec_bogus" &&
        a.state === "open" &&
        (details?.names?.some((n) => n.name === l.qname) || (check.zone && details?.zone === check.zone))
      );
    });
  const rule = data.listed[l.qname];
  const feed = rule && data.feeds.find((f) => f.id === rule.feed);
  const temporary = (l.reason as { kind?: string } | null)?.kind === "temp_allow";
  const bundle = (l.reason as { bundle?: string } | null)?.bundle;
  const overview = (
    <>
      <Identity icon={<div className="emblem"><Earth /></div>} title={l.answer?.blocked ? <QueryResult record={l} /> : <Outcome l={l} />}>
        {timestamp(l.ts)} · {l.qtype}
      </Identity>
      {l.refusal && !isPolicyRefusal(l.refusal) && <Note severity="warning">{reason(l.refusal)} at the time of this query.</Note>}
      <QueryActions log={l} ctx={ctx} />
      <Section title="Recorded decision" action={<AlertLink alert={alert} go={go} />}>
        {l.answer?.blocked && <p>{upstreamBlockText(l.answer.errors)}</p>}
        <FactList
          rows={[
            ...(temporary ? [{ label: "Reason", value: "Temporary allow" }] : []),
            ...(l.refusal && isPolicyRefusal(l.refusal) ? [{ label: "Reason", value: reason(l.refusal) }] : []),
            { label: "Protocol", value: protocolName(l.proto) },
            { label: "Source IP", value: l.source_addr },
            { label: "Device", value: device ? <DeviceLabel device={device} go={go} /> : <UnknownDevice /> },
            { label: "Gateway", value: <GatewayLabel data={data} edge={l.edge} go={go} /> },
            { label: "Profile", value: <ProfileLabel data={data} id={l.profile} go={go} /> },
            { label: "Assignment", value: assignmentAtQuery(l) },
            { label: "Response", value: l.rcode },
            { label: "Answer", value: l.answers.map(data.display).join(", ") || "—" },
            { label: "Cached answer", value: cachedAnswer(l.upstream) },
          ]}
        />
        {bundle && data.bundles.some((b) => b.id === bundle) && (
          <LinkRow
            go={go}
            page="bundles"
            id={bundle}
            showType
            icon={<icons.bundles />}
            label={data.bundles.find((b) => b.id === bundle)?.name || bundle}
          />
        )}
        {feed && rule.bundle === bundle && (
          <>
            <FeedLink feed={feed} go={go} showType />
            <code className="rule">{escapeControl(rule.rule)}</code>
          </>
        )}
      </Section>
      {l.trials?.map((hit) => (
        <Section key={hit.bundle} title="Trial match" action={<small>Would block</small>}>
          {data.bundles.find((b) => b.id === hit.bundle)?.name ?? "Removed bundle"}
          <code className="rule">{escapeControl(hit.rule)}</code>
        </Section>
      ))}
      {check && (
        <Section title="Latest DNSSEC check" action={dnssecAlert && <AlertLink alert={dnssecAlert} go={go} />}>
          <FactList
            rows={[
              {
                label: "Domain result · " + check.qtype,
                value: (
                  <State tone={dnssecOutcomeTone(check.outcome)}>
                    {check.outcome.charAt(0).toUpperCase() + check.outcome.slice(1)}
                  </State>
                ),
              },
              { label: "Checked", value: timestamp(check.at) },
              { label: "Validator group", value: data.groups.find((g) => g.id === check.group)?.name ?? check.group ?? "—" },
            ]}
          />
          {proof && <p>{escapeControl(proof)}</p>}
        </Section>
      )}
    </>
  );
  return (
    <Panels
      tab={ctx.tab}
      setTab={ctx.setTab}
      items={[
        { label: "Overview", content: overview },
        { label: "Timeline", content: (
          <>
            <div className="timeline-head">
              {device ? <DeviceLabel device={device} /> : <UnknownDevice address={l.source_addr} />}
              <small>{timestamp(l.ts)} · {l.qtype}</small>
            </div>
            <QueryTimeline log={l} lookups={data.lookups} />
          </>
        ) },
      ]}
    />
  );
}
export function Details({ page, id, ctx }: Readonly<{ page: List; id: string; ctx: DetailProps }>) {
  const { data } = ctx;
  if (isArea(page)) return <CatalogDetails page={page} item={required(data[page].find((r) => r.id === id), "selected record")} ctx={ctx} />;
  switch (page) {
    case "clients":
    case "unifi": {
      const d = required(data[page].find((d) => d.id === id), "selected record");
      return "standalone" in d ? <StandaloneGateway edge={d.standalone} ctx={ctx} /> : <DeviceDetails d={d} ctx={ctx} />;
    }
    case "networks":
      return <NetworkDetails n={required(data.networks.find((n) => n.id === id), "selected record")} ctx={ctx} />;
    case "profiles":
      return <ProfileDetails p={required(data.profiles.find((p) => p.id === id), "selected record")} ctx={ctx} />;
    case "feeds":
      return <FeedDetails f={required(data.feeds.find((f) => f.id === id), "selected record")} ctx={ctx} />;
    case "bundles":
      return <BundleDetails b={required(data.bundles.find((b) => b.id === id), "selected record")} ctx={ctx} />;
    case "queries":
      return <Record l={required(data.queries.find((l) => l.id === id), "selected record")} ctx={ctx} />;
    case "plugins":
      return <PluginDetails plugin={required(data.plugins.find((p) => p.id === id), "selected record")} ctx={ctx} />;
    case "alerts":
      return <AlertInspector alert={required(data.alerts.find((a) => a.id === id), "selected record")} ctx={ctx} />;
  }
}
