import { timestamp } from "./time";
import { useState } from "react";
import { Check, Eraser, FlaskConical, Pencil, Plus, X } from "lucide-react";
import { dnsGroups } from "./dns-groups";
import { isIpAddress } from "../src/lib/ip";
import { PanelAction, ActionHint, OrderButtons, QuickActions } from "./actions";
import { AlertLink, FactList, Note, interval, Activity, QueryList, Choice, Section, SettingLabel, TestResult } from "./shared";
import { ruleId, type DnsRule, type Entry, type Values } from "./catalog";
import { lookupsOf, rangeLabel, recent, type Data } from "./model";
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
    throw Error("Choose a valid HTTP header that the client does not set.");
}
export function validateLookup(data: Data, v: Values, rules: DnsRule[]) {
  const problem = dnsGroups(data).lookupProblem(v);
  if (problem) throw Error(problem);
  if (v.module === "http_json") {
    validateHeader(v);
    return;
  }
  if (v.test && !domain(String(v.test))) throw Error("Enter a valid self-test name.");
  for (const [i, rule] of rules.entries()) {
    const fail = (message: string) => {
      throw Error(`Rule ${(i + 1)} — ${message}`);
    };
    if (!Object.keys(rule.when).length) fail("Add a condition.");
    for (const key of keys) {
      const value = rule.when[key];
      if (value === undefined) continue;
      const parts = value.split(",").map((s) => s.trim());
      if (
        !value.trim() ||
        (key === "ede_text"
          ? new TextEncoder().encode(value).length > 256
          : parts.length > 64 ||
            parts.some((s) => !s) ||
            (key === "rcode" && !parts.every((s) => /^(NOERROR|NXDOMAIN|SERVFAIL|REFUSED)$/.test(s))) ||
            (key === "ede" && value !== "none" && !parts.every((s) => /^\d+$/.test(s) && Number(s) <= 65535)) ||
            (key === "answers_in" && !parts.every(address)) ||
            (key === "cname_suffix" && !parts.every(domain)))
      )
        fail("Check “" + conditions[key][0] + "”.");
    }
  }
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
        if (v === "none") return "No EDE";
        const label = edeNames.get(v);
        return label ? label + " (EDE " + v + ")" : "EDE " + v;
      }
      if (k === "rcode") return v;
      return `${conditions[k][0]} ${v}`;
    });
  return parts.join(" · ") || "New rule";
}

export function VerdictRules({ rules, change }: { rules: DnsRule[]; change: (rules: DnsRule[]) => void }) {
  const [active, edit] = useState<string>();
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
                onClick={() => edit(editing ? undefined : rule.id)}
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
                      ["block", "Block"],
                      ["clean", "Clean"],
                      ["unknown", "Unknown"],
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
                              ["true", "Present"],
                              ["false", "Absent"],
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
                    options={remaining.map((k) => [k, conditions[k][0]])}
                    onChange={(v) => condition(v as Condition, v === "soa" ? "true" : "")}
                  />
                )}
                <button
                  type="button"
                  className="text-link red"
                  onClick={() => {
                    change(rules.filter((_, n) => n !== i));
                    edit(undefined);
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
            edit(id);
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

export function LookupOverview({ item, ctx }: { item: Entry; ctx: DetailProps }) {
  const { id } = item;
  const { range, go, data } = ctx;
  // A background verdict can differ from the answer the client already received.
  const { retryAt, alertId } = ctx.demo.lookupStatus.get(id) ?? {};
  let hits = 0, requests = 0;
  const checks: { ts: string; decision: string; ms: number | null }[] = [];
  const logs = recent(data.queries, range).filter((log) => {
    const before = checks.length;
    for (const l of lookupsOf(log)) {
      if (l.provider !== id) continue;
      if (l.source === "cache") hits++;
      if (l.source === "cache" || l.source === "provider") requests++;
      checks.push({
        ts: log.ts,
        decision: l.timed_out || l.verdict === "error" ? "servfail" : (l.verdict ?? "servfail"),
        ms: l.source === "cache" ? null : l.ms,
      });
    }
    for (const l of log.async_waterfall?.spans ?? []) {
      if (l.provider !== id) continue;
      const ms = l.start_us != null && l.end_us != null ? (l.end_us - l.start_us) / 1000 : null;
      checks.push({ ts: log.ts, decision: ["error", "timeout"].includes(l.outcome) ? "servfail" : l.outcome, ms });
    }
    return checks.length > before;
  });
  const timed = checks.flatMap((c) => c.ms ?? []);
  const meanMs = timed.length ? timed.reduce((a, b) => a + b, 0) / timed.length : null;
  return (
    <>
      {retryAt && retryAt > Date.now() && item.values.enabled !== "No" && (
        <Note severity="warning" title="Lookups paused" action={<AlertLink alert={data.alerts.find((a) => a.id === alertId)} go={go} />}>
          Core paused background checks after repeated refusals. It will retry at {timestamp(retryAt)}. Cached verdicts remain available.
        </Note>
      )}
      <Section
        title="Lookup activity"
        action={ctx.resetZoom ? (
          <button className="text-link" onClick={ctx.resetZoom}>Reset zoom</button>
        ) : range.hours ? <small>{rangeLabel(range)}</small> : undefined}
      >
        {!range.hours && <p>{interval({ time: range.from, end: range.to })}</p>}
        {checks.length ? (
          <>
            <Activity logs={checks} size="lookup" range={range} meanMs={meanMs} />
            <FactList rows={[
              ["Cache hit rate", requests ? ((100 * hits / requests).toFixed(1) + "%") : "No cache data"],
              ["Errors and timeouts", checks.filter((c) => c.decision === "servfail").length],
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

function LookupActions({ item, ctx }: { item: Entry; ctx: DetailProps }) {
  const { data, demo, changed } = ctx;
  const [scope, setScope] = useState("");
  const { last, flush } = demo.lookupStatus.get(item.id) ?? {};
  const test = item.values.module === "dns" && item.values.test;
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
                changed("Simulated self-test completed");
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
            changed("Simulated cache cleared");
          }}
        >
          <div className="field">
            Clear on
            <Choice
              label="Clear on"
              value={scope}
              onChange={setScope}
              options={[
                ["", "Core and all gateways"],
                ...data.edges.filter((e) => e.online).map((e) => [e.id, e.name] as [string, string]),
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
        <p role="status">
          Cache cleared (demo) · {flush.edge ? data.edge(flush.edge) : "Core and all gateways"} · {timestamp(flush.at)}
        </p>
      )}
    </>
  );
}
