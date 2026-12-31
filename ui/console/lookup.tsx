import { timestamp } from "./time";
import { useState } from "react";
import { Check, Eraser, FlaskConical, Pencil, Plus, X } from "lucide-react";
import { dnsGroups } from "./dns-groups";
import { isIpAddress } from "../src/lib/ip";
import { whyWaiting } from "../src/lib/plugins";
import { HeaderLink } from "./primitives";
import { PanelAction, ActionHint, OrderButtons, QuickActions } from "./actions";
import { AlertLink, FactList, Note, interval, Activity, QueryList, Choice, Section, SettingLabel, TestResult } from "./shared";
import { ruleId, type DnsRule, type Entry, type Values } from "./catalog";
import { lookupsOf, rangeLabel, recent, type Data, type Log } from "./model";
import type { DetailProps } from "./inventory";

const conditions = {
  rcode: ["Response code", "NOERROR, NXDOMAIN, SERVFAIL or REFUSED", "Match the status returned by the lookup server. For example, NXDOMAIN means the server reported that the name does not exist."],
  ede: ["Extended DNS error", "Codes such as 15, 16 or none", "Some servers include an extra reason code. For example, 15 means blocked. Use none to match a reply without an extended error."],
  ede_text: ["Error text contains", "Text to match", "Look for this phrase in the extra explanation sent with an extended DNS error."],
  answers_in: ["All addresses in", "IP addresses or CIDRs", "Every address in the answer must match a listed address or network. This can identify a provider’s block page."],
  cname_suffix: ["CNAME ends in", "Domain suffixes", "Match an alias in the reply that points to one of these domains or a subdomain."],
  soa: ["Authority SOA", "", "Check whether the authority section contains a Start of Authority record. This can help distinguish a missing name from a filtered reply."],
} as const;
type Condition = keyof typeof conditions;
const keys = Object.keys(conditions) as Condition[];

function address(text: string) {
  const [ip = "", bits, ...rest] = text.split("/");
  return (
    !rest.length &&
    isIpAddress(ip) &&
    (bits === undefined || (/^\d+$/.test(bits) && Number(bits) <= (ip.includes(":") ? 128 : 32)))
  );
}
const domain = (text: string) =>
  text.length <= 253 &&
  text
    .replace(/\.$/, "")
    .split(".")
    .every((s) => /^[a-z0-9_-]{1,63}$/i.test(s));

export function validateHeader(v: Values) {
  if (
    v.header &&
    (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(String(v.header)) ||
      /^(host|content-length|transfer-encoding|connection|upgrade|te)$/i.test(String(v.header)))
  )
    throw new Error("Choose a valid HTTP header that the client does not set.");
}
export function normalizeLookupRules(rules: DnsRule[]): DnsRule[] {
  const next = rules.map((rule) => {
    const ede = rule.when.ede;
    if (ede === undefined) return rule;
    const trimmed = ede.trim();
    if (trimmed === ede) return rule;
    return { ...rule, when: { ...rule.when, ede: trimmed } };
  });
  return next.some((rule, i) => rule !== rules[i]) ? next : rules;
}

function isValidConditionValue(key: Condition, value: string) {
  if (!value.trim()) return false;
  if (key === "ede_text") return new TextEncoder().encode(value).length <= 256;
  const parts = value.split(",").map((s) => s.trim());
  if (parts.length > 64 || parts.some((s) => !s)) return false;
  if (key === "rcode") return parts.every((s) => /^(NOERROR|NXDOMAIN|SERVFAIL|REFUSED)$/.test(s));
  if (key === "ede") return value.trim() === "none" || parts.every((s) => /^\d+$/.test(s) && Number(s) <= 65535);
  if (key === "answers_in") return parts.every(address);
  if (key === "cname_suffix") return parts.every(domain);
  return true;
}

function validateLookupRule(rule: DnsRule, index: number) {
  const prefix = `Rule ${index + 1} — `;
  if (!Object.keys(rule.when).length) throw new Error(prefix + "Add a condition.");
  for (const key of keys) {
    const value = rule.when[key];
    if (value !== undefined && !isValidConditionValue(key, value)) {
      throw new Error(prefix + "Check “" + conditions[key][0] + "”.");
    }
  }
}

export function validateLookup(data: Data, v: Values, rules: DnsRule[]): DnsRule[] {
  const problem = dnsGroups(data).lookupProblem(v);
  if (problem) throw new Error(problem);
  if (v.test && !domain(String(v.test))) throw new Error("Enter a valid self-test name.");
  if (v.module !== "dns") {
    validateHeader(v);
    return rules;
  }
  const normalized = normalizeLookupRules(rules);
  for (const [i, rule] of normalized.entries()) validateLookupRule(rule, i);
  return normalized;
}

const edeNames = new Map([
  ["15", "Blocked"],
  ["16", "Censored"],
  ["17", "Filtered"],
]);
function ruleSummary({ when }: DnsRule) {
  const parts = keys
    .filter((k) => when[k] !== undefined)
    .map((k) => {
      const v = when[k];
      if (!v) return conditions[k][0];
      if (k === "soa") return v === "true" ? "SOA present" : "No SOA";
      if (k === "ede") {
        const trimmed = v.trim();
        if (trimmed === "none") return "No EDE";
        const label = edeNames.get(trimmed);
        return label ? label + " (EDE " + trimmed + ")" : "EDE " + trimmed;
      }
      if (k === "rcode") return v;
      return `${conditions[k][0]} ${v}`;
    });
  return parts.join(" · ") || "New rule";
}

export function VerdictRules({ rules, change }: Readonly<{ rules: DnsRule[]; change: (rules: DnsRule[]) => void }>) {
  const [active, setActive] = useState<string>();
  return (
    <div className="verdict-rules">
      <p>First match wins. Each condition must match. Separate multiple values with commas.</p>
      {rules.map((rule, i) => {
        const patch = (delta: Partial<DnsRule>) => change(rules.map((r, n) => (n === i ? { ...r, ...delta } : r)));
        const condition = (key: Condition, value?: string) => {
          const when = { ...rule.when };
          if (value === undefined) Reflect.deleteProperty(when, key);
          else when[key] = value;
          patch({ when });
        };
        const summary = ruleSummary(rule);
        const editing = active === rule.id;
        const remaining = keys.filter((k) => rule.when[k] === undefined);
        return (
          <div key={rule.id} className="verdict-rule">
            <div className="provider-order">
              <button
                type="button"
                className="rule-toggle"
                aria-label={editing ? `Finish editing rule ${i + 1}` : `Edit rule ${i + 1}, ${summary}, ${rule.verdict}`}
                aria-expanded={editing}
                aria-controls={editing ? "rule-" + rule.id : undefined}
                onClick={() => setActive(editing ? undefined : rule.id)}
              >
                {editing ? <Check size={14} /> : <Pencil size={14} />}
                <span title={editing ? undefined : summary}>
                  {editing ? `Rule ${i + 1}` : `${i + 1}. ${summary}`}
                </span>
                {!editing && <small>{rule.verdict}</small>}
              </button>
              {rules.length > 1 && <OrderButtons items={rules} index={i} name={`rule ${(i + 1)}`} move={change} />}
            </div>
            {editing && (
              <div className="rule-edit" id={"rule-" + rule.id}>
                <div className="field">
                  <SettingLabel label="Verdict" help="Block reports a threat. Clean reports no threat. Unknown means this provider cannot decide. The profile determines whether a verdict can stop a request." />
                  <Choice
                    label="Verdict"
                    value={rule.verdict}
                    options={[
                      { value: "block", label: "Block" },
                      { value: "clean", label: "Clean" },
                      { value: "unknown", label: "Unknown" },
                    ]}
                    onChange={(v) => patch({ verdict: v as DnsRule["verdict"] })}
                  />
                </div>
                {keys
                  .filter((key) => rule.when[key] !== undefined)
                  .map((key) => {
                    const [label, hint, help] = conditions[key];
                    return (
                      <div className="field" key={key}>
                        <div className="condition-head">
                          <SettingLabel label={label} help={help} />
                          <button className="icon" type="button" aria-label={"Remove " + label} onClick={() => condition(key)}>
                            <X />
                          </button>
                        </div>
                        {key === "soa" ? (
                          <Choice
                            label={label}
                            options={[
                              { value: "true", label: "Present" },
                              { value: "false", label: "Absent" },
                            ]}
                            value={rule.when[key] ?? ""}
                            onChange={(v) => condition(key, v)}
                          />
                        ) : (
                          <input
                            aria-label={label}
                            value={rule.when[key] ?? ""}
                            placeholder={hint}
                            onChange={(e) => condition(key, e.target.value)}
                          />
                        )}
                      </div>
                    );
                  })}
                {!!remaining.length && (
                  <Choice
                    label="Add condition"
                    inherited="Add condition…"
                    value=""
                    options={remaining.map((k) => ({ value: k, label: conditions[k][0] }))}
                    onChange={(v) => condition(v as Condition, v === "soa" ? "true" : "")}
                  />
                )}
                <button
                  type="button"
                  className="text-link red"
                  onClick={() => {
                    change(rules.filter((_, n) => n !== i));
                    setActive(undefined);
                  }}
                >
                  Remove rule
                </button>
              </div>
            )}
          </div>
        );
      })}
      {rules.length < 32 && (
        <button
          type="button"
          className="text-link"
          onClick={() => {
            const id = ruleId();
            setActive(id);
            change([...rules, { id, verdict: "block", when: {} }]);
          }}
        >
          <Plus size={14} />
          Add rule
        </button>
      )}
      <p>Without a match, NOERROR and NXDOMAIN are clean. Other responses are unknown.</p>
    </div>
  );
}

type LookupCheckSample = { ts: string; decision: string; ms: number | null };

function collectInlineLookupChecks(
  log: Log,
  id: string,
  checks: LookupCheckSample[],
  totals: { hits: number; requests: number },
) {
  for (const l of lookupsOf(log)) {
    if (l.provider !== id) continue;
    if (l.source === "cache") totals.hits++;
    if (l.source === "cache" || l.source === "provider") totals.requests++;
    checks.push({
      ts: log.ts,
      decision: l.timed_out || l.verdict === "error" ? "servfail" : (l.verdict ?? "servfail"),
      ms: l.source === "cache" ? null : l.ms,
    });
  }
}

function collectAsyncLookupChecks(log: Log, id: string, checks: LookupCheckSample[]) {
  for (const l of log.async_waterfall?.spans ?? []) {
    if (l.provider !== id) continue;
    const ms = l.start_us != null && l.end_us != null ? (l.end_us - l.start_us) / 1000 : null;
    checks.push({
      ts: log.ts,
      decision: ["error", "timeout"].includes(l.outcome) ? "servfail" : l.outcome,
      ms,
    });
  }
}

function lookupRangeAction(resetZoom: (() => void) | undefined, range: DetailProps["range"]) {
  if (resetZoom) return <button className="text-link" onClick={resetZoom}>Reset zoom</button>;
  if (range.hours) return <small>{rangeLabel(range)}</small>;
  return undefined;
}

export function LookupOverview({ item, ctx }: Readonly<{ item: Entry; ctx: DetailProps }>) {
  const { id } = item;
  const { range, go, data } = ctx;
  // A background verdict can differ from the answer the client already received.
  const { retryAt, alertId } = ctx.demo.lookupStatus.get(id) ?? {};
  const totals = { hits: 0, requests: 0 };
  const checks: LookupCheckSample[] = [];
  const logs = recent(data.queries, range).filter((log) => {
    const before = checks.length;
    collectInlineLookupChecks(log, id, checks, totals);
    collectAsyncLookupChecks(log, id, checks);
    return checks.length > before;
  });
  const timed = checks.flatMap((c) => c.ms ?? []);
  const meanMs = timed.length ? timed.reduce((a, b) => a + b, 0) / timed.length : null;
  const cacheHitRate = totals.requests ? ((100 * totals.hits / totals.requests).toFixed(1) + "%") : "No cache data";
  return (
    <>
      {item.waiting && (
        <Note
          severity="warning"
          title="Waiting for its plugin"
          action={<HeaderLink label="Open plugin" link={go.link("plugins", String(item.values.module))} />}
        >
          <p>{whyWaiting(item.waiting)}</p>
          <p>New names aren’t looked up until the plugin is back.</p>
        </Note>
      )}
      {retryAt && retryAt > Date.now() && item.values.enabled !== "No" && (
        <Note severity="warning" title="Lookups paused" action={<AlertLink alert={data.alerts.find((a) => a.id === alertId)} go={go} />}>
          Core paused background checks after repeated refusals. It will retry at {timestamp(retryAt)}. Cached verdicts remain available.
        </Note>
      )}
      <Section
        title="Lookup activity"
        action={lookupRangeAction(ctx.resetZoom, range)}
      >
        {!range.hours && <p>{interval({ time: range.from, end: range.to })}</p>}
        {checks.length ? (
          <>
            <Activity logs={checks} size="lookup" range={range} meanMs={meanMs} />
            <FactList rows={[
              { label: "Cache hit rate", value: cacheHitRate },
              { label: "Errors and timeouts", value: checks.filter((c) => c.decision === "servfail").length },
            ]} />
          </>
        ) : (
          <p>No lookups recorded in this time range.</p>
        )}
      </Section>
      <LookupActions item={item} ctx={ctx} />
      {logs.length > 0 && (
        <Section title="Recent queries">
          <QueryList data={data} logs={logs.slice(0, 3)} go={go} scope={"lookup:" + id} />
        </Section>
      )}
    </>
  );
}

function LookupActions({ item, ctx }: Readonly<{ item: Entry; ctx: DetailProps }>) {
  const { data, demo, changed } = ctx;
  const [scope, setScope] = useState("");
  const { last, flush } = demo.lookupStatus.get(item.id) ?? {};
  const test = (item.values.module === "dns" || item.values.module === "http_json") && item.values.test;
  return (
    <>
      <QuickActions>
        {test && (
          <ActionHint hint="Run the saved self-test once on Core. The demo uses a sample blocked response.">
            <button
              type="button"
              className="action secondary"
              onClick={() => {
                demo.testLookup(item);
                const passed = demo.lookupStatus.get(item.id)?.last?.passed;
                changed(passed ? "Self-test passed · Demo" : "Self-test failed · Expected clean, got blocked", !passed);
              }}
            >
              <FlaskConical />
              Test now
            </button>
          </ActionHint>
        )}
        <PanelAction
          label="Clear cache"
          onOpen={() => setScope("")}
          hint="Ask this provider again when a name is next checked."
          icon={<Eraser />}
          title="Clear cached verdicts"
          submit="Clear cache"
          apply={() => {
            demo.clearLookup(item.id, scope);
            changed("Cache clear requested (demo)");
          }}
        >
          <div className="field">
            Clear on
            <Choice
              label="Clear on"
              value={scope}
              onChange={setScope}
              options={[
                { value: "", label: "Core and all gateways" },
                ...data.edges.filter((e) => e.online).map((e) => ({ value: e.id, label: e.name })),
              ]}
            />
          </div>
          <p>
            New queries will check {item.name} again. {scope ? "" : "Offline gateways follow when they reconnect."}
          </p>
        </PanelAction>
      </QuickActions>
      {last && (
        <TestResult target={last.name} at={last.at} passed={last.passed}>
          <p>{last.passed ? "The sample was blocked as expected." : "The sample was blocked. Expected a clean result."}</p>
        </TestResult>
      )}
      {flush && (
        <output className="status-text">
          Cache clear requested (demo) · {flush.edge ? data.edge(flush.edge) : "Core and all gateways"} · {timestamp(flush.at)}
        </output>
      )}
    </>
  );
}
