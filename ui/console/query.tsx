import { escapeControl, prettyJson } from "../src/lib/text";
import { useState } from "react";
import { Timer, ShieldBan, ShieldCheck, RotateCcwClock, SearchCheck } from "lucide-react";
import { traceOf } from "../demo/trace";
import { rowOutcome, words, type Span } from "../src/features/queries/waterfall-outcomes";
import { ruleSafe, ruleFor, ruleReach } from "../src/features/bundles/rule";
import { ActionHint, Action, QuickActions, UnavailableAction } from "./actions";
import { Choice, DeviceLabel, Section, ProfileLabel, decisionTone } from "./shared";
import type { DetailProps } from "./inventory";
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
const titleOf = (span: Span) =>
  span.operation === "upstream_attempt" ? span.source : (operations[span.operation] ?? words(span.operation));

function TimingRow({
  title,
  outcome,
  start,
  end,
  scale,
  record,
  tone = "",
  wait,
}: {
  title: string;
  outcome?: string;
  start: number;
  end: number;
  scale: number;
  record: object;
  tone?: string;
  wait?: number;
}) {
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
        <span>
          Start +{time(start)} · Finish +{time(end)}
        </span>
        <pre>{prettyJson(record)}</pre>
      </div>
    </details>
  );
}

export function QueryTimeline({ log, lookups }: { log: Log; lookups: { id: string; name: string }[] }) {
  const { spans, delivery } = traceOf(log);
  for (const span of spans) if (span.operation === "provider" && span.source) span.source = lookupId(span.source);
  const providerName = (id?: string | null) => lookups.find((p) => p.id === id)?.name ?? id;
  const total = delivery?.end_us ?? (log.us as { total: number }).total;
  const background = log.async_waterfall?.spans ?? [];
  const groups = [
    ["Request handling", ["admission", "query_filter", "answer_cache"]],
    ["Upstream DNS", ["resolution", "upstream_attempt"]],
    ["Inline lookup providers", ["provider"]],
    ["Reply to client", ["response_checks", "firewall", "reply"]],
  ] as const;
  return (
    <div className="waterfall">
      <section className="section" aria-label="Request waterfall">
        <div
          className={"timing-total " + decisionTone(log)}
          role="group"
          aria-label={names[log.decision] ?? log.decision}
          title={names[log.decision] ?? log.decision}
        >
          <span>Request duration</span>
          <strong>{time(total)}</strong>
        </div>
        <div className="timing-axis">
          <span>Edge request</span>
          <span>
            <b>0</b>
            <b>{time(total)}</b>
          </span>
          <span>Duration</span>
        </div>
        {groups.map(([heading, ops]) => {
          const rows = spans.filter((s) => ops.some((op) => op === s.operation));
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
                  record={s}
                  tone={s.operation === "provider" ? "inline" : s.parent != null ? "nested" : ""}
                />
              ))}
              {send && (
                <TimingRow
                  title={send.outcome === "http_handoff" ? "HTTP handoff" : "Answer sent"}
                  start={send.start_us}
                  end={send.end_us}
                  scale={total}
                  tone="sent"
                  record={send}
                />
              )}
            </div>
          );
        })}
        <small>Select a step for start, finish and trace data.</small>
      </section>
      <Section title="Background lookups" action={<small>Core · Async</small>}>
        {!background.length ? (
          <small>No background checks recorded for this query.</small>
        ) : (
          <>
            <p>These checks run independently of the reply. Timing starts when core queues the work.</p>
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
                    record={s}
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
    </div>
  );
}

function TemporaryAllow({ log, ctx }: { log: Log; ctx: DetailProps }) {
  const { data, demo, changed } = ctx;
  const [minutes, setMinutes] = useState("15");
  const client = data.clients.find((c) => c.edge === log.edge && c.mac === log.device);
  if (!client || !demo.canGrant(client, log.profile) || !data.edges.some((e) => e.id === log.edge && e.online)) return null;
  const name = log.qname.replace(/\.$/, "");
  const current = data.allowsFor(client).find((a) => a.target === name && a.profile === log.profile);
  if (current)
    return (
      <UnavailableAction reason="Manage active temporary allows on the client.">
        <Timer />
        Temporarily allowed
      </UnavailableAction>
    );
  return (
    <Action
      label="Allow temporarily"
      icon={<Timer />}
      title={"Allow " + data.display(name) + " temporarily?"}
      hint="Lift this block for one client until the chosen duration expires."
      submit="Allow temporarily"
      apply={() => {
        demo.grant(log, Number(minutes));
        changed("Temporary allow added to " + client.name);
      }}
    >
      <DeviceLabel device={client} />
      <p>Only this name on this client. Revoke access at any time from Client Devices.</p>
      <div className="field">
        Duration
        <Choice
          label="Duration"
          value={minutes}
          onChange={setMinutes}
          options={[1, 5, 15, 30, 60, 240, 480, 1440, 2880, MAX_ALLOW_HOURS * 60].map((n) => [
            String(n),
            n === 1 ? "1 minute" : n < 60 ? `${n} minutes` : n === 60 ? "1 hour" : `${n / 60} hours`,
          ])}
        />
      </div>
    </Action>
  );
}

export function CheckLists({ checking, toggle }: { checking: boolean; toggle: () => void }) {
  return (
    <ActionHint hint="Show current allow and block matches for this name in the recorded profile. The original decision stays unchanged.">
      <button className="action secondary" aria-pressed={checking} onClick={toggle}>
        <SearchCheck />
        Check lists
      </button>
    </ActionHint>
  );
}

export function QueryActions({ log, ctx }: { log: Log; ctx: DetailProps }) {
  const { data, demo, changed, go } = ctx;
  const [checking, check] = useState(false);
  const profile = data.profiles.find((p) => p.id === log.profile);
  const name = log.qname.replace(/\.$/, "");
  const action = log.decision === "block" ? "allow" : log.decision === "allow" || log.decision === "rewrite" ? "block" : null;
  const feed = action && data.feeds.find((f) => f.id === "manual-" + action);
  const line = action && ruleFor(action, name);
  const saved = line && data.rules.some((r) => r.feed === feed?.id && r.text === line);
  const reach = action && feed && ruleReach(action, feed.id, data.bundles, data.profiles);
  const block = action === "block";
  const icon = block ? <ShieldBan /> : <ShieldCheck />;
  const label = block ? "Block" : "Allow permanently";
  const disabled = !ruleSafe(name)
    ? "This name cannot be added as a rule."
    : !feed || feed.enabled === false
      ? "The manual feed is unavailable."
      : !reach?.profiles.length
        ? "No profiles use this feed."
        : null;
  return (
    <>
      <QuickActions>
        {log.decision === "block" && <TemporaryAllow log={log} ctx={ctx} />}
        {action &&
          (saved ? (
            <UnavailableAction reason={"Already in " + (feed?.name ?? "feed")}>{icon}Rule added</UnavailableAction>
          ) : disabled ? (
            <UnavailableAction reason={disabled}>
              {icon}
              {label}
            </UnavailableAction>
          ) : (
            feed &&
            line &&
            reach && (
              <Action
                label={label}
                hint={`Review a rule to ${block ? "block" : "allow"} this name and its subdomains for all profiles using ${feed.name}.`}
                icon={icon}
                title={(block ? "Block " : "Allow ") + data.display(name) + "?"}
                submit={block ? "Add block rule" : "Add allow rule"}
                apply={() => {
                  demo.addRule(feed.id, line);
                  changed("Rule added to " + feed.name);
                }}
              >
                <p>Add this rule to {feed.name} for the name and its subdomains. Recorded queries stay unchanged.</p>
                <code className="rule">{escapeControl(line)}</code>
                <p>Profiles using this {action} rule</p>
                <div>
                  {reach.profiles.map(({ profile: p }) => (
                    <ProfileLabel key={p.id} id={p.id} data={data} />
                  ))}
                </div>
                {!reach.profiles.some((p) => p.profile.id === log.profile) && (
                  <p className="amber">This query’s profile does not use that list.</p>
                )}
                {reach.elsewhere.map(({ bundle, what }) => (
                  <p key={bundle.id}>
                    {bundle.name} · {what}
                  </p>
                ))}
              </Action>
            )
          ))}
        {profile && (
          <CheckLists checking={checking} toggle={() => check(!checking)} />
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

export function CurrentLists({ ctx, profile, log }: {
  ctx: DetailProps;
  profile: DetailProps["data"]["profiles"][number];
  log: Pick<Log, "qname" | "qtype" | "source_addr">;
}) {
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
            {result.matches.map((m, i) => (
              <code key={i} className="rule">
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
