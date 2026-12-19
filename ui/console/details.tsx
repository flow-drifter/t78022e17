import { escapeControl } from "../src/lib/text";
import { required } from "../demo/required";
import { timestamp, relativeTime } from "./time";
import { FeedHistory } from "./checks";
import { FeedRecords } from "./records";
import { checksFor } from "./safety";
import { icons } from "./icons";
import { isArea } from "./catalog";
import { CatalogDetails } from "./manage";
import { enforceTrial, stopTrial } from "../src/features/profiles/model";
import { hasDraft } from "./drafts";
import { acceptsFeed } from "./feed-files";
import { Action, PanelAction, ActionHint, Manage, HeldActions, QuickActions } from "./actions";
import { AlertInspector } from "./alerts";
import { StandaloneGateway } from "./edges";
import { useRef, useState, useLayoutEffect } from "react";
import { bundlesToExplain, isAddress, previewFromLists, wireName, type PreviewInput } from "../src/features/check/preview";
import { ArrowUpRight, FlaskConical, ListFilter, Earth, RefreshCw, Search } from "lucide-react";
import { QueryActions, QueryTimeline } from "./query";
import {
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
  decisionColours,
  AlertLink,
  FeedIdentity,
  FeedLink,
  ChangeChart,
  SettingsGroup,
  Choice,
  FactList,
  LinkRow,
  Note,
  Outcome,
  Panels,
  ProfileLabel,
  profileOptions,
  profileChips,
  QueryList,
  Section,
  State,
} from "./shared";
import { DeviceDetails, NetworkDetails, StationList, TopDomains, type DetailProps } from "./inventory";
import { DeviceLabel, GatewayLabel, UnknownDevice } from "./shared";

export const profileRole = (p: Profile, id: string) =>
  p.trial_bundles?.includes(id) ? "Trial" : p.allow?.includes(id) ? "Allow" : "Block";
export const edgeBuild = (b: Bundle) => ["block", "allow"].includes(b.purpose);
function checkName({ demo, data }: DetailProps, profile: Profile, input: string): [string, string] {
  const name = wireName(input);
  if (
    !name ||
    isAddress(name) ||
    name.length > 253 ||
    name.split(".").some((label) => !/^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/.test(label))
  )
    return ["Invalid name", "Enter a domain such as ads.example.net."];
  const explanations: PreviewInput["explanations"] = Object.create(null) as PreviewInput["explanations"];
  for (const id of bundlesToExplain(profile)) {
    if (data.bundles.some((b) => b.id === id)) explanations[id] = demo.explain(id, { qname: name, qtype: "A" });
  }
  const { decision, steps } = previewFromLists({
    name,
    profile,
    explanations,
    qtype: "A",
    forwardZones: data.zones.map(({ id, values }) => ({ id, zone: String(values.zone), group: String(values.group) })),
  });
  const bundle = (id: string) => data.bundles.find((b) => b.id === id)?.name ?? id;
  switch (decision.kind) {
    case "local":
      return ["Local answer", decision.answer];
    case "forward":
      return ["Forwarded", "Matches the " + (steps.find((s) => s.step === "forward_zone")?.note ?? "forwarding") + " zone."];
    case "unknown":
      return ["Unknown", "Couldn’t check " + bundle(decision.bundle) + "."];
    case "none": {
      if (decision.exception) return ["Allowed", "An exception in " + bundle(decision.exception) + " applies."];
      const trial = steps.find((s) => s.result === "would_block");
      return [
        "Allowed",
        trial ? bundle(trial.id) + " only monitors matches." : "No blocking rule matched in this profile’s lists.",
      ];
    }
    case "replace":
    case "allow":
    case "block": {
      const hit = explanations[decision.bundle]?.matches.find((m) => m.role === "decisive");
      const feed = data.feeds.find((f) => f.id === hit?.feed);
      const reason = "Matched " + (feed ? feed.name + " in " : "") + bundle(decision.bundle) + ".";
      if (decision.kind === "replace") return [decision.records ? "Rewritten" : "Refused", reason];
      return [decision.kind === "allow" ? "Allowed" : "Blocked", reason];
    }
  }
}

function ProfileCheck({ p, ctx }: { p: Profile; ctx: DetailProps }) {
  return (
    <Section title="Check a name">
      <DomainCheck run={(name) => checkName(ctx, p, name)}
        pending={ctx.data.bundles.some((b) => b.behind && bundlesToExplain(p).includes(b.id))} />
    </Section>
  );
}
function DomainCheck({ run, pending }: { run: (name: string) => [string, string]; pending: boolean }) {
  const [result, setResult] = useState<[string, string]>();
  const output = useRef<HTMLDivElement>(null);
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
      <div ref={output} role="status" className="check-result">
        {result && (
          <>
            <State tone={decisionColours[result[0]] ?? (result[0] === "Invalid name" ? "amber" : "gray")}>{result[0]}</State>{" "}
            {result[1]}
            {pending && result[0] !== "Invalid name" && !["Local answer", "Forwarded"].includes(result[0]) &&
              <p>This check uses current lists. The published rules may give a different result until the next build.</p>}
          </>
        )}
      </div>
    </>
  );
}

function StartTrial({ feed, ctx }: { feed: Feed; ctx: DetailProps }) {
  const { data } = ctx;
  const [id, select] = useState("");
  const profile = data.profiles.find((p) => p.id === id);
  function unavailable(id: string) {
    const p = data.profiles.find((p) => p.id === id);
    if ((p?.trial_bundles?.length ?? 0) >= trialLimit) return "Trial limit reached";
    if (data.bundles.some((b) => b.feeds?.length === 1 && b.feeds[0]?.feed === feed.id && p?.trial_bundles?.includes(b.id)))
      return "Already on trial";
  }
  return (
    <PanelAction label="Start trial" icon={<FlaskConical />} title="Start trial" submit="Start trial"
      hint="See what this feed would block without changing DNS replies."
      onOpen={() => select("")} submitDisabled={!profile || !!unavailable(id)}
      apply={() => {
        if (hasDraft()) throw Error("Apply or cancel your changes first.");
        ctx.demo.startTrial(id, feed.id);
        ctx.changed("Trial started");
        ctx.openTrial(id);
      }}>
      <div className="section-title"><h3>{feed.name}</h3></div>
      <div className="field">
        <span>Profile</span>
        <Choice label="Profile" value={id} options={profileOptions(data)} inherited="Select a profile" unavailable={unavailable} onChange={select} />
      </div>
      <p>Picket creates a trial bundle for this feed and checks new logged queries. Blocking stays the same.</p>
      {profile && <TrialLogging p={profile} />}
    </PanelAction>
  );
}

function TrialLogging({ p }: { p: Profile }) {
  if (!p.query_log || p.query_log === "all") return null;
  return <Note severity="warning">{p.query_log === "none" ? "This profile logs no queries." : "This profile logs only blocked and problem queries."} Set Query log to All queries to see what the trial would block.</Note>;
}

function TrialSummary({ p, ctx, logs }: { p: Profile; ctx: DetailProps; logs: Log[] }) {
  const [selected, select] = useState("");
  const [destination, choose] = useState("");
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
    if (hasDraft()) throw Error("Apply or cancel your profile changes first.");
    const next = enforce ? enforceTrial(p, id) : stopTrial(p, id);
    if (!next) throw Error("This trial has ended.");
    ctx.demo.editProfile(p.id, { trial_bundles: next.trial_bundles, ...(enforce && { block: next.block }) });
    ctx.changed(enforce ? "Now enforcing " + name : "Stopped trial of " + name);
  }
  return (
    <Section title="Bundle trial" action={<small>{rangeLabel(ctx.range)}</small>}>
      {bundles.length === 1 ? <strong>{name}</strong> : (
        <Choice label="Trial bundle" value={id} onChange={select} options={bundles.map((b) => [b.id, b.name])} />
      )}
      {started !== undefined && <p>Started {timestamp(started)}{started >= ctx.range.to
        ? " · Outside this time range" : started > ctx.range.from ? " · Earlier queries excluded" : ""}</p>}
      <div className="trial-stats">
        <span>Would block<b>{fmt(matches.length)}</b></span>
        <span>Devices<b>{fmt(clients.size)}</b></span>
        <span>Domains<b>{fmt(domains.size)}</b></span>
      </div>
      <TrialLogging p={p} />
      <div className="trial-actions" key={id}>
        <a className="text-link" {...ctx.go.link("queries", undefined, "trial:" + p.id + "/" + id)}>
          View matches <ArrowUpRight size={14} />
        </a>
        {bundle.trial_profile === p.id && targets.length ? (
          <PanelAction label="Enforce" title="Enforce trial" submit="Enforce" onOpen={() => choose("")}
            apply={() => {
              if (!destination) {
                finish(true);
                return;
              }
              if (hasDraft()) throw Error("Apply or cancel your profile changes first.");
              if (!target) throw Error("Choose a block bundle.");
              ctx.demo.promoteTrial(p.id, id, destination);
              ctx.changed("Added trial feeds to " + target.name);
            }}>
            <div className="section-title"><h3>{name}</h3></div>
            <div className="field">
              <span>Block bundle</span>
              <Choice label="Block bundle" value={destination} onChange={choose}
                options={[["", "Keep as a separate bundle"], ...targets.map((b): [string, string] => [b.id, b.name])]} />
            </div>
            {target ? <>
              <p>Add missing feeds to {target.name}. Existing feed settings stay unchanged.</p>
              <FactList rows={[["Used by", profileChips(ctx.data, affected, "Profiles using " + target.name)]]} />
            </> : <p>Keep this bundle and enable blocking for {p.name}.</p>}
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

export function ProfileDetails({ p, ctx }: { p: Profile; ctx: DetailProps }) {
  const { data, go, range, tab, setTab } = ctx;
  const clients = data.clients.filter((d) => policy(d)?.profile === p.id);
  const networks = data.networks.filter((n) => mainBinding(n)?.profile === p.id);
  const logs = recent(
    data.queries.filter((l) => l.profile === p.id),
    range,
  );
  return (
    <>
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          [
            "Overview",
            <>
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
          ],
          [
            "Assignments",
            <>
              <Section title="Network defaults">
                {networks.map((n) => (
                  <LinkRow key={n.id} id={n.id} page="networks" go={go} icon={<icons.networks />} label={n.name} />
                ))}
                {!networks.length && <p>No network uses this default.</p>}
              </Section>
              <Section title="Client Devices">
                <StationList list={clients} go={go} />
              </Section>
              <Section title="UniFi Devices">
                <StationList list={data.managed.filter((d) => policy(d)?.profile === p.id)} go={go} />
              </Section>
            </>,
          ],
          ["Settings", <Manage key={p.trial_bundles?.join("/")} record={{ page: "profiles", item: p }} ctx={ctx} />],
        ]}
      />
    </>
  );
}
function Trend({ f }: { f: Feed }) {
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
            ["7", "7 days"],
            ["30", "30 days"],
            ["90", "90 days"],
          ]}
        />
      }
    >
      <ChangeChart key={days} series={series} label={`Illustrative changes over ${days} days`} />
      <div className="ticks">
        <span>{timestamp(start.time, day(start.time))}</span>
        <span>{timestamp(middle.time, day(middle.time))}</span>
        <span>{timestamp(end.time, "Today")}</span>
      </div>
      <p>Illustrative daily history for this design. The current total comes from the demo.</p>
    </Section>
  );
}
// Only the DNS total is in the feed API. Keep this proposed breakdown in the
// presentation layer so illustrative counts never affect activity or totals.
function DnsBreakdown({ count, regex = Math.floor(count * 0.002), collapsible = false }: { count: number; regex?: number; collapsible?: boolean }) {
  const [open, toggle] = useState(false);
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
      <button className="text-link" aria-expanded={open} onClick={() => toggle(!open)}>
        <ListFilter />
        {open ? "Hide" : "Show"} rule breakdown
      </button>
      {open && <div className="indent">{breakdown}</div>}
    </>
  );
}
export function FeedDetails({ f, ctx }: { f: Feed; ctx: DetailProps }) {
  const { go, data } = ctx;
  const s = f.status,
    pending = s.pending_update;
  const rejected = s.latest_run?.status === "rejected" ? s.latest_run : undefined;
  const heldAlert = data.alerts.find((a) => matchesUpdate(a, f, pending?.run));
  const failure = rejected
    ? data.alerts.find((a) => a.state === "open" && matchesUpdate(a, f, rejected.id))
    : data.alerts.find((a) => a.state === "open" && a.kind === "feed_down" && a.feed === f.id)
      ?? (f.provider ? providerFailure(data.alerts, f.provider) : undefined);
  const used = data.bundles.filter((b) => b.feeds?.some((m) => m.feed === f.id));
  const canTrial = f.enabled !== false && acceptsFeed("block", f.format);
  return (
    <>
      <Panels
        tab={ctx.tab}
        setTab={ctx.setTab}
        items={[
          [
            "Overview",
            <>
              <FeedIdentity feed={f} total={feedCount(f)} go={go} />
              {f.enabled === false && <Note>Feed disabled</Note>}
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
                <>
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
                  </Note>
                </>
              )}
              {(canTrial || pending) && <QuickActions>
                {pending && <HeldActions feed={f} ctx={ctx} />}
                {canTrial && <StartTrial feed={f} ctx={ctx} />}
              </QuickActions>}
              <Section title="Bundles using this feed">
                {used.map((b) => (
                  <LinkRow key={b.id} go={go} page="bundles" id={b.id} label={b.name} meta={b.trial_profile && "Trial"} icon={<icons.bundles />} />
                ))}
                {!used.length && <p>No bundle uses this feed.</p>}
              </Section>
              <Section title="Query matches" action={<small>{rangeLabel(preset(24))}</small>}>
                <FactList
                  rows={[
                    ["Decided the reply", fmt(s.hits_24h.decisive)],
                    ["Also matched", fmt(s.hits_24h.also_matched)],
                  ]}
                />
              </Section>
              <FeedHistory demo={ctx.demo} feed={f} />
              {f.provider && <Trend f={f} />}
            </>,
          ],
          [
            "Records",
            <FeedRecords key={f.recordVersion} feed={f} ctx={ctx}>
              <section className="section">
                <FactList
                  rows={[
                    ["DNS rules", fmt(s.totals.dns ?? 0)],
                    ["IPs and ranges", fmt(s.totals.ip ?? 0)],
                    ["Browser rules", fmt(s.totals.browser ?? 0)],
                  ]}
                />
                <DnsBreakdown count={s.totals.dns ?? 0} regex={f.regex} />
              </section>
              {f.format === "suricata" && (
                <Section title="IDS source rules" action={<strong>{f.idsRules == null ? "—" : fmt(f.idsRules)}</strong>}>
                  <p>
                    {f.idsMode === "drop"
                      ? "Original signatures are excluded from bundle downloads."
                      : f.idsMode === "aggregate"
                        ? "Bundles retain missing signatures until their configured expiry."
                        : "Bundles publish the latest original signatures in a separate .rules file."}
                    {" "}DNS and IP matches are counted separately.
                  </p>
                </Section>
              )}
            </FeedRecords>,
          ],
          ["Settings", <Manage record={{ page: "feeds", item: f }} ctx={ctx} />],
        ]}
      />{" "}
    </>
  );
}
function BundleCheck({ b, ctx }: { b: Bundle; ctx: DetailProps }) {
  function run(input: string): [string, string] {
    const name = wireName(input);
    if (!name || isAddress(name)) return ["Invalid name", "Enter a domain."];
    const hit = ctx.demo.explain(b.id, { qname: name, qtype: "A" }).matches[0];
    if (!hit) return ["No match", "No rule in this bundle matches this name."];
    return ["Match", ctx.data.feeds.find((f) => f.id === hit.feed)?.name ?? b.name];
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

export function BundleDetails({ b, ctx }: { b: Bundle; ctx: DetailProps }) {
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
          [
            "Overview",
            <>
              {" "}
              <div className="identity">
                <div className="emblem">
                  <icons.bundles />
                </div>
                <div>
                  <div className="under">
                    <State tone={status.tone}>{status.label}</State>
                    {b.build.built_at && (
                      <span>
                        {" · "}
                        {b.build.building || b.build.error || b.behind ? "Last built " : ""}
                        {relativeTime(b.build.built_at)}
                      </span>
                    )}
                  </div>
                </div>
              </div>
              {b.build.error && <Note severity="warning">{escapeControl(b.build.error)}</Note>}
              <Section title="Latest build" action={<small>{purpose(b.purpose)}</small>}>
                {edgeBuild(b) ? (
                  <>
                    <div className="figures">
                      <div>
                        <small>Compiled records</small>
                        <strong>{fmt(b.keys)}</strong>
                      </div>
                      <div>
                        <small>RAM per edge</small>
                        <strong>{memory(b.ram)}</strong>
                      </div>
                    </div>
                    <FactList
                      rows={[
                        ["Disk-backed pages", memory(b.disk)],
                        ["Memory cap", b.hot_max_mib ? `${b.hot_max_mib} MiB` : "None"],
                      ]}
                    />
                    <DnsBreakdown count={b.keys} collapsible />
                  </>
                ) : b.purpose === "ids" ? (
                  <p>
                    {b.rulesUrl
                      ? "IDS only. This bundle doesn’t filter DNS queries."
                      : "Choose a Suricata feed that publishes signatures."}
                  </p>
                ) : b.purpose === "lookup_scope" ? (
                  <p>These rules select which names a lookup provider checks. They don’t block or allow queries on their own.</p>
                ) : (
                  <p>This bundle has no DNS memory allocation on an edge.</p>
                )}
                {(b.suricata_rules !== undefined || b.rulesUrl) && (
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
              {b.purpose === "reference" ? (
                <Section title="Feeds checked against this bundle">
                  {sources.map((f) => (
                    <FeedLink key={f.id} feed={f} go={go} />
                  ))}
                  {!sources.length && <p>No feeds are checked against this bundle.</p>}
                  <a className="text-link" {...go.link("settings", "safety")}>
                    Safety settings
                  </a>
                </Section>
              ) : (
                edgeBuild(b) && (
                  <Section title="Profiles using this bundle">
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
                    {!used.length && <p>No direct profile assignments.</p>}
                  </Section>
                )
              )}
              {(providers.length > 0 || b.purpose === "lookup_scope") && (
                <Section title="Lookup providers using this bundle">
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
                  {!providers.length && <p>No providers use this bundle.</p>}
                </Section>
              )}
            </>,
          ],
          ["Settings", <Manage record={{ page: "bundles", item: b }} ctx={ctx} />],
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

function Record({ l, ctx }: { l: Log; ctx: DetailProps }) {
  const { data, go } = ctx;
  const device = data.stationFor(l);
  const alert = data.alerts.find((a) => a.state === "open" && (a.details as { record?: string } | null)?.record === l.id);
  const check = data.latestCheck(l);
  const proof = check?.proof || check?.ede_text;
  const dnssecAlert =
    check?.outcome === "bogus" &&
    data.alerts.find((a) => {
      const details = a.details as { zone?: string; name?: string; names?: string[] } | null;
      return (
        a.kind === "dnssec_bogus" &&
        a.state === "open" &&
        (details?.name === l.qname ||
          details?.names?.includes(l.qname) ||
          (check.zone && details?.zone === check.zone.replace(/\.$/, "")))
      );
    });
  const rule = data.listed[l.qname];
  const feed = rule && data.feeds.find((f) => f.id === rule.feed);
  const temporary = (l.reason as { kind?: string } | null)?.kind === "temp_allow";
  const bundle = (l.reason as { bundle?: string } | null)?.bundle;
  const overview = (
    <>
      <div className="identity">
        <div className="emblem">
          <Earth />
        </div>
        <div>
          <h2>
            <Outcome l={l} />
          </h2>
          <div className="under">
            {timestamp(l.ts)} · {l.qtype}
          </div>
        </div>
      </div>
      {l.refusal && !isPolicyRefusal(l.refusal) && <Note severity="warning">{reason(l.refusal)} at the time of this query.</Note>}
      <QueryActions log={l} ctx={ctx} />
      <Section title="Recorded decision" action={<AlertLink alert={alert} go={go} />}>
        <FactList
          rows={[
            ...(temporary ? [["Reason", "Temporary allow"] as const] : []),
            ...(l.refusal && isPolicyRefusal(l.refusal) ? [["Reason", reason(l.refusal)] as const] : []),
            ["Protocol", l.proto.toUpperCase()],
            ["Source IP", l.source_addr],
            ["Device", device ? <DeviceLabel device={device} go={go} /> : <UnknownDevice />],
            ["Gateway", <GatewayLabel data={data} edge={l.edge} go={go} />],
            ["Profile", <ProfileLabel data={data} id={l.profile} go={go} />],
            ["Assignment", assignmentAtQuery(l)],
            ["Response", l.rcode],
            ["Answer", l.answers.map(data.display).join(", ") || "—"],
            ["Cached answer", cachedAnswer(l.upstream)],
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
              [
                "Domain result · " + check.qtype,
                <State tone={check.outcome === "bogus" ? "red" : check.outcome === "secure" ? "green" : "muted"}>
                  {check.outcome.charAt(0).toUpperCase() + check.outcome.slice(1)}
                </State>,
              ],
              ["Checked", timestamp(check.at)],
              ["Validator group", data.groups.find((g) => g.id === check.group)?.name ?? check.group ?? "—"],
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
        ["Overview", overview],
        ["Timeline", <QueryTimeline log={l} lookups={data.lookups} />],
      ]}
    />
  );
}
export function Details({ page, id, ctx }: { page: List; id: string; ctx: DetailProps }) {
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
    case "alerts":
      return <AlertInspector alert={required(data.alerts.find((a) => a.id === id), "selected record")} ctx={ctx} />;
  }
}
