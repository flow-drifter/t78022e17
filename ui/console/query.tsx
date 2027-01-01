import { escapeControl } from "../src/lib/text";
import { useState } from "react";
import { Download, Timer, ShieldBan, ShieldCheck, RotateCcwClock, SearchCheck } from "lucide-react";
import { saveFile } from "./recovery";
import { traceOf } from "../demo/trace";
import { rowOutcome, words, type Span } from "../src/features/queries/waterfall-outcomes";
import { ruleSafe, ruleFor, ruleReach, type RuleReach } from "../src/features/bundles/rule";
import { splitRule, withComment } from "../src/features/bundles/rule-comment";
import { outcomeName } from "../src/features/check/preview";
import { ActionHint, PanelAction, QuickActions, UnavailableAction } from "./actions";
import { Choice, DeviceLabel, FactList, ProfileList, Section, ProfileLabel, decisionTone, withUniqueKeys } from "./shared";
import type { DetailProps } from "./inventory";
import { IgnoreRule } from "./ignore-rule";
import { RuleComment } from "./rule-comment";
import { lookupId, names, MAX_ALLOW_HOURS, type Log } from "./model";

const time = (us: number) =>
  us < 1000 ? `${Math.round(us)} µs` : (us / 1000).toLocaleString("en-US", { maximumFractionDigits: 2 }) + " ms";
const operations: Record<string, string> = {
  admission: "Admission and profile",
  query_filter: "Query filter",
  answer_cache: "Answer cache",
  resolution: "DNS resolution",
  upstream_attempt: "Upstream attempt",
  response_checks: "Response checks",
  firewall: "Firewall",
  reply: "Build reply",
  provider: "Lookup provider",
};
function spanTone(s: Span) {
  if (s.operation === "provider") return "inline";
  return s.parent != null ? "nested" : "";
}

function allowDurationLabel(minutes: number) {
  if (minutes === 1) return "1 minute";
  if (minutes < 60) return `${minutes} minutes`;
  if (minutes === 60) return "1 hour";
  return `${minutes / 60} hours`;
}

function preferredFeedRank(feedId: string, action: "block" | "allow") {
  if (feedId === "manual-" + action) return 0;
  if (feedId === "manual-block") return 1;
  return 2;
}

function permanentRuleLabel(log: Log | undefined, block: boolean) {
  if (!log) return "Allow permanently…";
  return block ? "Block" : "Allow permanently";
}

function queryRuleAction(decision: string): "allow" | "block" | null {
  if (decision === "block") return "allow";
  if (decision === "allow" || decision === "rewrite") return "block";
  return null;
}

const titleOf = (span: Span) =>
  span.operation === "upstream_attempt" ? span.source : (operations[span.operation] ?? words(span.operation));

function TimingRow({
  title,
  outcome,
  start,
  end,
  scale,
  tone = "",
  wait,
}: Readonly<{
  title: string;
  outcome?: string;
  start: number;
  end: number;
  scale: number;
  tone?: string;
  wait?: number;
}>) {
  const pos = (us: number) => `${(100 * us) / scale}%`;
  return (
    <details className={"timing-row " + tone}>
      <summary>
        <span>
          <strong>{escapeControl(title)}</strong>
          {outcome && <small>{escapeControl(outcome)}</small>}
        </span>
        <span className="timing-track" aria-hidden>
          {wait != null && wait < start && <i style={{ left: pos(wait), width: pos(start - wait) }} />}
          <b style={{ left: `min(calc(100% - 2px), ${pos(start)})`, width: pos(end - start) }} />
        </span>
        <span>{time(end - start)}</span>
      </summary>
      <div className="timing-detail">
        Start +{time(start)} · Finish +{time(end)}
      </div>
    </details>
  );
}

export function QueryTimeline({ log, lookups }: Readonly<{ log: Log; lookups: { id: string; name: string }[] }>) {
  const rawTrace = traceOf(log);
  const spans = rawTrace.spans.map((span) =>
    span.operation === "provider" && span.source ? { ...span, source: lookupId(span.source) } : span,
  );
  const trace = { ...rawTrace, spans };
  const { delivery } = trace;
  function download() {
    const timeline = { id: log.id, ts: log.ts, trace, async_waterfall: log.async_waterfall ?? null };
    saveFile("picket-timeline-" + log.id + ".json", JSON.stringify(timeline, null, 2), "application/json");
  }
  const providerName = (id?: string | null) => lookups.find((p) => p.id === id)?.name ?? id;
  const total = delivery?.end_us ?? (log.us as { total: number }).total;
  const background = log.async_waterfall?.spans ?? [];
  const asyncTruncated = !!log.async_waterfall?.truncated;
  const groups: readonly [string, readonly string[]][] = [
    ["Request handling", ["admission", "query_filter", "answer_cache"]],
    ["Upstream DNS", ["resolution", "upstream_attempt"]],
    ["Inline lookup providers", ["provider"]],
    ["Reply to client", ["response_checks", "firewall", "reply"]],
  ];
  return (
    <div className="waterfall">
      <section className="section" aria-label="Request waterfall">
        <fieldset
          className={"timing-total " + decisionTone(log)}
          aria-label={names[log.decision] ?? log.decision}
          title={names[log.decision] ?? log.decision}
        >
          <span>Request duration</span>
          <strong>{time(total)}</strong>
        </fieldset>
        <div className="timing-axis">
          <span>Edge request</span>
          <span>
            <b>0</b>
            <b>{time(total)}</b>
          </span>
          <span>Duration</span>
        </div>
        {groups.map(([heading, ops]) => {
          const rows = spans.filter((s) => ops.includes(s.operation));
          const send = heading === "Reply to client" && delivery;
          if (!rows.length && !send) return null;
          return (
            <div key={heading} className="timing-group">
              <h4>{heading}</h4>
              {heading === "Inline lookup providers" && (
                <small>The edge waits for these results. Checks can run alongside DNS resolution.</small>
              )}
              {rows.map((s) => (
                <TimingRow
                  key={s.id}
                  title={(s.operation === "provider" ? providerName(s.source) : titleOf(s)) ?? s.operation}
                  outcome={[
                    s.operation === "resolution" || s.operation === "answer_cache" ? s.source : null,
                    s.operation === "provider" && !s.cached ? "Live" : null,
                    rowOutcome(s),
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                  start={s.start_us}
                  end={s.start_us + s.duration_us}
                  scale={total}
                  tone={spanTone(s)}
                />
              ))}
              {send && (
                <TimingRow
                  title={send.outcome === "http_handoff" ? "HTTP handoff" : "Answer sent"}
                  start={send.start_us}
                  end={send.end_us}
                  scale={total}
                  tone="sent"
                />
              )}
            </div>
          );
        })}
        {trace.truncated && (
          <small>This request trace was truncated.</small>
        )}
        <small>Select a step to see its start and finish times.</small>
      </section>
      <Section title="Background lookups" action={<small>Core · Async</small>}>
        {!background.length && !asyncTruncated ? (
          <small>No background checks recorded for this query.</small>
        ) : (
          <>
            <p>These checks run independently of the reply. Timing starts when core queues the work.</p>
            {asyncTruncated && (
              <small>Background timing trace was truncated.</small>
            )}
            {background.map((s) => {
              if (s.queued_us == null || s.start_us == null || s.end_us == null)
                return (
                  <p key={s.provider}>
                    {escapeControl(providerName(s.provider) ?? s.provider)} · {words(s.outcome)}
                  </p>
                );
              const start = Math.max(s.queued_us, s.start_us);
              return (
                <div className="timing-group" key={s.provider}>
                  <TimingRow
                    title={providerName(s.provider) ?? s.provider}
                    outcome={words(s.outcome) + (s.shared ? " · shared" : "")}
                    start={start}
                    end={s.end_us}
                    wait={s.queued_us}
                    scale={Math.max(1, ...background.map((b) => b.end_us ?? 0))}
                    tone="async"
                  />
                  <small>
                    Queued {time(start - s.queued_us)} · Finished +{time(s.end_us)}
                  </small>
                </div>
              );
            })}
            <small>Illustrative background timing for this demo.</small>
          </>
        )}
      </Section>
      <QuickActions>
        <ActionHint hint="Download this query’s request, delivery and background timings as a JSON file.">
          <button type="button" className="action secondary" onClick={download}><Download /> Export timeline</button>
        </ActionHint>
      </QuickActions>
    </div>
  );
}

function TemporaryAllow({ log, ctx }: Readonly<{ log: Log; ctx: DetailProps }>) {
  const { data, demo, changed } = ctx;
  const [minutes, setMinutes] = useState("15");
  const client = data.clients.find((c) => c.edge === log.edge && c.mac === log.device);
  if (!client || !demo.canGrant(client, log.profile) || !data.edges.some((e) => e.id === log.edge && e.online)) return null;
  const name = log.qname.replace(/\.$/, "");
  const current = data.allowsFor(client).some((a) => a.target === name && a.profile === log.profile);
  if (current)
    return (
      <UnavailableAction reason="Manage active temporary allows on the client.">
        <Timer />
        Temporarily allowed
      </UnavailableAction>
    );
  return (
    <PanelAction
      label="Allow temporarily"
      onOpen={() => setMinutes("15")}
      icon={<Timer />}
      title="Temporary allow"
      hint="Lift this block for one client until the chosen duration expires."
      submit={"Allow for " + allowDurationLabel(Number(minutes))}
      footerNote={<small className="footer-note">{client.name} · {data.display(name)}</small>}
      apply={() => {
        demo.grant(log, Number(minutes));
        changed("Temporary allow added to " + client.name);
      }}
    >
      <DeviceLabel device={client} />
      <p>Allow <strong>{data.display(name)}</strong> on this device only.</p>
      <div className="field">
        Duration
        <Choice
          label="Duration"
          value={minutes}
          onChange={setMinutes}
          options={[1, 5, 15, 30, 60, 240, 480, 1440, 2880, MAX_ALLOW_HOURS * 60].map((n) => ({
            value: String(n),
            label: allowDurationLabel(n),
          }))}
        />
      </div>
    </PanelAction>
  );
}

export function CheckLists({ checking, toggle }: Readonly<{ checking: boolean; toggle: () => void }>) {
  return (
    <ActionHint hint="Show current allow and block matches for this name in the recorded profile. The original decision stays unchanged.">
      <button className="action secondary" aria-pressed={checking} onClick={toggle}>
        <SearchCheck />
        Check lists
      </button>
    </ActionHint>
  );
}

type ManualFeedChoice = {
  feed: DetailProps["data"]["feeds"][number];
  reach: RuleReach;
  uncovered: RuleReach["profiles"];
  preferred: number;
};

type ActiveRewrite = {
  bundleId: string;
  bundleName: string;
  index: number;
  /** Per bundle, the feeds with an exception for the name, which cancels a block they'd add. */
  exempt: ReadonlyMap<string, ReadonlySet<string>>;
  feedId?: string;
  feedName?: string;
};

export function manualDnsFeedIssue(
  feed: Pick<DetailProps["data"]["feeds"][number], "name" | "provider" | "picket" | "format" | "enabled" | "modes">,
): string | null {
  if (feed.provider || feed.picket || feed.format !== "adblock") return `${feed.name} is not a manual Adblock feed.`;
  if (feed.enabled === false) return `${feed.name} is disabled. Enable it before adding this rule.`;
  if (feed.modes?.dns?.mode === "drop") return `${feed.name} ignores DNS rules.`;
  return null;
}

function findActiveRewrite(
  demo: Pick<DetailProps["demo"], "explain">,
  data: Pick<DetailProps["data"], "bundles" | "feeds" | "profiles">,
  name: string,
  log: Pick<Log, "profile" | "qtype" | "source_addr">,
): ActiveRewrite | null {
  const blockOrder = data.profiles.find((p) => p.id === log.profile)?.block ?? [];
  const exempt = new Map<string, ReadonlySet<string>>();
  for (const [index, bundleId] of blockOrder.entries()) {
    const bundle = data.bundles.find((b) => b.id === bundleId);
    if (!bundle) continue;
    const res = demo.explain(bundleId, { qname: name, qtype: log.qtype, source_addr: log.source_addr });
    const kind = outcomeName(res.outcome);
    exempt.set(bundleId, new Set(res.matches.filter((m) => m.rule.startsWith("@@")).map((m) => m.feed)));
    if (kind === "rewrite" || kind === "host_mapping") {
      const decisive = res.matches.find((m) => m.role === "decisive");
      const feedName = decisive ? (data.feeds.find((f) => f.id === decisive.feed)?.name ?? decisive.feed) : undefined;
      return { bundleId, bundleName: bundle.name, index, exempt, feedId: decisive?.feed, feedName };
    }
  }
  return null;
}

function beatsRewrite(choice: ManualFeedChoice, blockOrder: readonly string[], rewrite: ActiveRewrite) {
  return choice.reach.bundles.some((b) => {
    const idx = b.id ? blockOrder.indexOf(b.id) : -1;
    return idx >= 0 && idx < rewrite.index && !rewrite.exempt.get(b.id ?? "")?.has(choice.feed.id);
  });
}

function eligibleManualFeeds(
  data: DetailProps["data"],
  action: "block" | "allow",
  log?: Log,
  blockingReach?: RuleReach,
): ManualFeedChoice[] {
  return data.feeds.flatMap((feed) => {
    if (manualDnsFeedIssue(feed)) return [];
    const reach = ruleReach(action, feed.id, data.dnsBundles, data.profiles);
    const direct = new Set(reach.profiles.map(({ profile }) => profile.id));
    // An exception inside a block bundle lifts blocks of its own feed alone, so only an allow bundle
    // unblocks a name.
    if (log ? !direct.has(log.profile ?? "") : !blockingReach?.profiles.some(({ profile }) => direct.has(profile.id))) return [];
    const uncovered = blockingReach?.profiles.filter(({ profile }) => !direct.has(profile.id) &&
      blockingReach.bundles.some((b) => profile.block?.includes(b.id ?? ""))) ?? [];
    return [{ feed, reach, uncovered, preferred: preferredFeedRank(feed.id, action) }];
  }).sort((a, b) => a.uncovered.length - b.uncovered.length || a.preferred - b.preferred);
}

export function resolvePermanentRuleDestinations(
  demo: Pick<DetailProps["demo"], "explain">,
  data: DetailProps["data"],
  action: "block" | "allow",
  name: string,
  log?: Log,
  blockingReach?: RuleReach,
) {
  const all = eligibleManualFeeds(data, action, log, blockingReach);
  const rewrite = action === "block" && log ? findActiveRewrite(demo, data, name, log) : null;
  if (!rewrite) return { choices: all, overridden: [] as ManualFeedChoice[], rewrite: null };
  const blockOrder = data.profiles.find((p) => p.id === log?.profile)?.block ?? [];
  const choices: ManualFeedChoice[] = [];
  const overridden: ManualFeedChoice[] = [];
  for (const choice of all) {
    if (beatsRewrite(choice, blockOrder, rewrite)) choices.push(choice);
    else overridden.push(choice);
  }
  return { choices, overridden, rewrite };
}

function rewriteSourceLabel(rewrite: ActiveRewrite) {
  return rewrite.feedName ? `${rewrite.feedName} (${rewrite.bundleName})` : rewrite.bundleName;
}

function rewriteBlockedReason(rewrite: ActiveRewrite) {
  const editTarget = rewrite.feedName ? ` in ${rewrite.feedName}` : "";
  return `The rewrite rule in ${rewriteSourceLabel(rewrite)} takes precedence over block rules in available destinations. Edit or remove that rewrite rule${editTarget} instead.`;
}

export function RuleReachDetails({
  data,
  action,
  block,
  reach,
  uncovered,
}: Readonly<{
  data: DetailProps["data"];
  action: "block" | "allow";
  block: boolean;
  reach: RuleReach;
  uncovered: RuleReach["profiles"];
}>) {
  return (
    <>
      {reach.bundles.map((bundle) => {
        const users = reach.profiles.filter(({ profile }) => (profile[action] ?? []).includes(bundle.id ?? ""));
        return (
          <FactList key={bundle.id} rows={[
            { label: block ? "Block bundle" : "Allow bundle", value: bundle.name },
            { label: block ? "Blocks the name for" : "Used by", value: <ProfileList data={data} ids={users.flatMap(({ profile }) => profile.id ?? [])} label={"Profiles using " + (bundle.name ?? "this bundle")} empty="No profiles" /> },
          ]} />
        );
      })}
      {reach.elsewhere.map(({ bundle, what, profiles }) =>
        (bundle.purpose ?? "block") === "block" || bundle.purpose === "allow" ? (
          <FactList key={bundle.id} rows={[
            { label: block ? "Allows the name instead in" : "Lifts this feed’s own blocks in", value: bundle.name },
            { label: "Used by", value: <ProfileList data={data} ids={profiles.flatMap((profile) => profile.id ?? [])} label={"Profiles using " + (bundle.name ?? "this bundle")} empty="No profiles" /> },
          ]} />
        ) : <p key={bundle.id}>{bundle.name} · {what}</p>
      )}
      {uncovered.length > 0 && (
        <FactList rows={[{ label: "Not covered", value: <ProfileList data={data} ids={uncovered.flatMap(({ profile }) => profile.id ?? [])} label="Profiles still blocked" empty="No profiles" /> }]} />
      )}
    </>
  );
}

/** Whether a feed has the rule, whatever comment it ends with. */
const hasRule = (data: Pick<DetailProps["data"], "rules">, feed: string, line: string) =>
  data.rules.some((r) => r.feed === feed && splitRule(r.text).rule === line);

function applyPermanentRule(params: {
  demo: DetailProps["demo"];
  changed: DetailProps["changed"];
  action: "block" | "allow";
  name: string;
  line: string;
  comment: string;
  feedId: string;
  feedName: string;
  log?: Log;
  blockingReach?: RuleReach;
}) {
  const { demo, changed, action, name, line, comment, feedId, feedName, log, blockingReach } = params;
  const latest = demo.read();
  const fresh = resolvePermanentRuleDestinations(demo, latest, action, name, log, blockingReach);
  const current = fresh.choices.find((c) => c.feed.id === feedId);
  if (!current) {
    const overriddenByRewrite = fresh.rewrite && fresh.overridden.some((c) => c.feed.id === feedId);
    throw new Error(
      overriddenByRewrite
        ? `The rewrite rule in ${rewriteSourceLabel(fresh.rewrite)} now takes precedence over ${feedName}. Edit that rewrite rule instead.`
        : `${feedName} is no longer eligible for this rule.`,
    );
  }
  if (hasRule(latest, feedId, line)) {
    throw new Error(`This rule is already in ${current.feed.name}.`);
  }
  const warnings = demo.addRule(feedId, withComment(line, comment));
  changed([`Rule added to ${current.feed.name}`, ...warnings].join(". "), warnings.length > 0);
}

function unavailableDestinationReason(
  name: string,
  block: boolean,
  rewrite: ActiveRewrite | null,
  overriddenCount: number,
) {
  if (!ruleSafe(name)) return "This name cannot be added as a rule.";
  if (block && rewrite && overriddenCount > 0) return rewriteBlockedReason(rewrite);
  return block
    ? "No compatible manual feed can block this name for this profile. A feed that is also in one of its allow bundles would allow the name."
    : "No compatible manual feed covers this profile.";
}

function RuleDestinationField({
  feed,
  choices,
  target,
  setTarget,
}: Readonly<{
  feed: ManualFeedChoice["feed"];
  choices: readonly ManualFeedChoice[];
  target: string | undefined;
  setTarget: (value: string) => void;
}>) {
  return (
    <div className="rule-destination">
      <span>Save to</span>
      {target === undefined ? <>
        <strong>{feed.name}</strong>
        {choices.length > 1 && <button type="button" className="text-link" onClick={() => setTarget(feed.id)}>Change</button>}
      </> : <Choice label="Manual feed" value={feed.id} onChange={setTarget}
        options={choices.map((choice) => ({ value: choice.feed.id, label: choice.feed.name }))} />}
    </div>
  );
}

export function PermanentRule({ ctx, action, name, log, blockingReach }: Readonly<{
  blockingReach?: RuleReach;
  ctx: DetailProps; action: "block" | "allow"; name: string; log?: Log;
}>) {
  const { demo, changed, data } = ctx;
  const [target, setTarget] = useState<string>();
  const [comment, setComment] = useState("");
  const line = ruleFor(action, name);
  const { choices, overridden, rewrite } = resolvePermanentRuleDestinations(demo, data, action, name, log, blockingReach);
  const selected = choices.find((choice) => choice.feed.id === target) ?? choices[0];
  const saved = !!selected && hasRule(data, selected.feed.id, line);
  const block = action === "block";
  const icon = block ? <ShieldBan /> : <ShieldCheck />;
  const label = permanentRuleLabel(log, block);
  if (!ruleSafe(name) || !selected) {
    const unavailable = unavailableDestinationReason(name, block, rewrite, overridden.length);
    return log ? <UnavailableAction reason={unavailable}>{icon}{label}</UnavailableAction> : null;
  }
  const { feed, reach, uncovered } = selected;
  if (saved && choices.length === 1) {
    return log
      ? <UnavailableAction reason={"Already in " + feed.name}>{icon}Rule added</UnavailableAction>
      : <small>Already in {feed.name}</small>;
  }
  return (
    <PanelAction
      label={label}
      hint={`Review a rule to ${action} this name and its subdomains and see which profiles it affects.`}
      compact={!log}
      icon={log && icon}
      title={block ? "New block rule" : "New allow rule"}
      submit={block ? "Add block rule" : "Add allow rule"}
      submitDisabled={saved}
      onOpen={() => {
        setTarget(undefined);
        setComment("");
      }}
      apply={() => applyPermanentRule({ demo, changed, action, name, line, comment, feedId: feed.id, feedName: feed.name, log, blockingReach })}
    >
      <div className="rule-summary">
        <strong>{data.display(name)}</strong>
        <small>Includes subdomains</small>
        <code className="rule">{escapeControl(line)}</code>
      </div>
      <RuleDestinationField feed={feed} choices={choices} target={target} setTarget={setTarget} />
      <RuleReachDetails data={data} action={action} block={block} reach={reach} uncovered={uncovered} />
      {rewrite && overridden.length > 0 && (
        <p>
          Only feeds checked before {rewrite.bundleName} can override its rewrite rule in {rewriteSourceLabel(rewrite)}. Edit that
          rewrite rule if you want to change it there instead.
        </p>
      )}
      {saved && <p>This rule is already in {feed.name}.</p>}
      <RuleComment value={comment} onChange={setComment} />
    </PanelAction>
  );
}

export function QueryActions({ log, ctx }: Readonly<{ log: Log; ctx: DetailProps }>) {
  const { data, go } = ctx;
  const [checking, setChecking] = useState(false);
  const profile = data.profiles.find((p) => p.id === log.profile);
  const name = log.qname.replace(/\.$/, "");
  const action = queryRuleAction(log.decision);
  const listed = log.decision === "block" ? data.listed[log.qname] : undefined;
  const decided = listed?.bundle === (log.reason as { bundle?: string } | null)?.bundle ? listed : undefined;
  return (
    <>
      <QuickActions>
        {log.decision === "block" && <TemporaryAllow log={log} ctx={ctx} />}
        {action && <PermanentRule ctx={ctx} action={action} name={name} log={log} />}
        {decided && <IgnoreRule ctx={ctx} feed={decided.feed} rule={decided.rule} bundle={decided.bundle} name={name} />}
        {profile && (
          <CheckLists checking={checking} toggle={() => setChecking(!checking)} />
        )}
        <ActionHint hint="Filter the query log to this exact name across devices in the selected time range.">
          <a className="action secondary" {...go.link("queries", undefined, "name:" + log.qname)}>
            <RotateCcwClock />
            Same name
          </a>
        </ActionHint>
      </QuickActions>
      {checking && profile && <CurrentLists ctx={ctx} profile={profile} log={log} />}
    </>
  );
}

export function CurrentLists({ ctx, profile, log }: Readonly<{
  ctx: DetailProps;
  profile: DetailProps["data"]["profiles"][number];
  log: Pick<Log, "qname" | "qtype" | "source_addr">;
}>) {
  const { data, demo } = ctx;
  return (
    <Section title="Current profile lists" action={<ProfileLabel id={profile.id} data={data} />}>
      <small>Current bundle matches for this name. The recorded decision stays unchanged.</small>
      {[...(profile.allow ?? []), ...(profile.block ?? [])].map((id) => {
        const bundle = data.bundles.find((b) => b.id === id);
        if (!bundle) return null;
        const result = demo.explain(id, log);
        return (
          <div className="rule-check" key={id}>
            <div>
              {bundle.name}
              <small>{typeof result.outcome === "string" ? result.outcome : "rewrite"}</small>
            </div>
            {withUniqueKeys(result.matches, (m) => `${m.feed}\0${m.rule}`).map(({ item: m, key }) => (
              <code key={key} className="rule">
                {escapeControl(m.rule)}
              </code>
            ))}
          </div>
        );
      })}
      {!profile.allow?.length && !profile.block?.length && <p>No allow or block bundles assigned.</p>}
    </Section>
  );
}
