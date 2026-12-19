import { timestamp, relativeTime } from "./time";
import { escapeControl } from "../src/lib/text";
import { CheckResults } from "./checks";
import { useState } from "react";
import { CloudDownload, Network, Download, ArrowUpRight, Check, ShieldBan, RotateCcw, Layers, Shield, Globe, Files, Search } from "lucide-react";
import { ActionHint, Action, PanelAction, HeldActions, QuickActions, UnavailableAction } from "./actions";
import { Pagination } from "./table";
import { saveFile } from "./recovery";
import { CheckLists, CurrentLists } from "./query";
import { assignmentAtQuery, matchesUpdate, fmt, type Data } from "./model";
import {
  FeedLink,
  Panels,
  Outcome,
  AlertIcon,
  alertColour,
  DeviceLabel,
  GatewayLabel,
  Section,
  FactList,
  LinkRow,
  State,
  ProfileLabel,
} from "./shared";
import type { DetailProps } from "./inventory";

function Overlap({ alert, ctx }: { alert: Data["alerts"][number]; ctx: DetailProps }) {
  const { data, go } = ctx;
  const findings = alert.overlaps ?? [];
  const first = findings[0];
  if (!first) return null;
  const warning = alert.kind === "safety_finding";
  function side(title: string, feedId?: string | null, bundleId?: string | null) {
    const feed = data.feeds.find((f) => f.id === feedId);
    const bundle = data.bundles.find((b) => b.id === bundleId);
    return (
      <Section title={title}>
        {feed && <FeedLink feed={feed} go={go} showType />}
        {bundle && <LinkRow go={go} showType page="bundles" id={bundle.id} label={bundle.name} icon={<Layers />} />}
      </Section>
    );
  }
  return (
    <>
      <Section
        title="Overlapping entries"
        action={
          <small>
            {findings.length > 5 ? "Showing 5 of " : ""}
            {findings.length}
          </small>
        }
      >
        <p>
          {warning && !first.bundle
            ? alert.state === "open"
              ? "This feed is unassigned. These entries have no current impact on DNS traffic."
              : "This feed was unassigned when checked. The entries had no impact on DNS traffic."
            : warning
              ? "The reference list flags these entries for review. It does not change the block."
              : "The allow rule takes precedence in profiles that use both bundles."}
        </p>
        {findings.slice(0, 5).map((f, i) => (
          <LinkRow
            key={`${f.value}-${i}`}
            page="queries"
            go={go}
            search={"name:" + f.value}
            label={data.display(f.value)}
            meta="Queries"
            icon={<Globe />}
          />
        ))}
      </Section>
      {side(first.bundle ? "Block rule" : "Unassigned feed", first.feed, first.bundle)}
      {side(warning ? "Also listed in" : "Allowed by", first.by_feed, first.by_bundle)}
    </>
  );
}

type AlertProps = { alert: Data["alerts"][number]; ctx: DetailProps };
type Evidence = ReturnType<DetailProps["demo"]["evidence"]>;

export function AlertInspector(props: AlertProps) {
  const { alert, ctx } = props;
  const evidence = ctx.demo.evidence(alert.id);
  const hasEvidence = !!(evidence.items.length || evidence.answers.length || evidence.examples.length);
  return (
    <Panels
      tab={ctx.tab}
      setTab={ctx.setTab}
      items={[
        ["Overview", <AlertOverview {...props} />],
        [hasEvidence ? "Recorded evidence" : "History", <>
          {hasEvidence && <RecordedEvidence {...props} evidence={evidence} />}
          <AlertHistory {...props} evidence={evidence} />
        </>],
      ]}
    />
  );
}

function AlertHistory({ alert, ctx, evidence }: AlertProps & { evidence: Evidence }) {
  const edge = ctx.data.edges.find((e) => e.id === alert.edge);
  const [offset, setOffset] = useState(0);
  const events = alert.history.toReversed();
  if (alert.kind === "dns_redirect_repaired") {
    const restored = (alert.details as { protected_at?: string } | null)?.protected_at;
    if (restored) events.splice(events.length - 1, 0, { at: restored, change: "repair_verified" });
  }
  const pageSize = 6;
  const logs = ctx.go.link("diagnostics", edge?.online ? edge.id : "core",
    edge ? (edge.online ? "" : edge.id) : alert.feed_provider || alert.feed || "");
  return (
    <Section title="History" action={<a className="text-link" {...logs}>View logs <ArrowUpRight size={14} /></a>}>
      <FactList rows={[
        ["First seen", relativeTime(alert.first_seen)],
        [alert.kind === "edge_fw_ack_late" ? "Detections" : "Occurrences", alert.count],
        ["Type", alert.type === "security" ? "Security" : "Operational"],
      ]} />
      <div className="check-history">
        <ol>
          {events.slice(offset, offset + pageSize).map((entry, i) => {
            // Live block events share the query time. Replays happen at feed update time.
            const matches = alert.kind === "category_blocked" && entry.change === "raised"
              ? evidence.items.filter((q) => q.ts === entry.at) : [];
            const query = matches.length === 1 && ctx.data.queries.find((q) => q.id === matches[0]?.id);
            let label = "Reopened";
            if (entry.change === "resolved") label = alert.kind === "dns_redirect_repaired" && alert.type === "operational" ? "Repair verified" : "Resolved";
            if (entry.change === "repair_verified") label = "Repair verified";
            if (alert.kind === "edge_fw_ack_late" && entry.change === "resolved" && !alert.resolved_by_hand) label = "Recovered";
            if (entry.change === "raised") {
              label = offset + i === events.length - 1 ? "Alert opened" : "Detected again";
              if (alert.kind === "dns_redirect_repaired") label = "Redirect missing";
              if (alert.kind === "category_blocked") label = "Blocked query";
              if (alert.kind === "category_answered") label = "Feed match";
              if (alert.kind === "edge_fw_ack_late") {
                const observed = (entry.detail as { observed?: number } | null)?.observed;
                if (observed) label = `${observed} late confirmations in 5 min`;
              }
            }
            return (
              <li key={offset + i} className="row">
                {query ? <a className="text-link" {...ctx.go.link("queries", query.id)}>
                  {label} <ArrowUpRight size={14} />
                </a> : label}
                {relativeTime(entry.at)}
              </li>
            );
          })}
        </ol>
        {events.length > pageSize && <Pagination count={events.length} total={events.length} start={offset}
          setPage={setOffset} pageSize={pageSize} noun="events" />}
      </div>
    </Section>
  );
}

function RecordedEvidence({ alert, ctx, evidence }: AlertProps & { evidence: Evidence }) {
  const [index, select] = useState(0);
  const [checking, check] = useState(false);
  const { items, answers, examples } = evidence;
  const record = items[index];
  const profile = ctx.data.profiles.find((p) => p.id === record?.profile);
  const live = record && ctx.data.queries.some((q) => q.id === record.id);
  const match = record?.match;
  function download() {
    saveFile("picket-alert-" + alert.id + ".json", JSON.stringify({ exported_at: new Date().toISOString(), alert: { ...alert, name: alert.title }, evidence }, null, 2), "application/json");
  }
  return (
    <>
      <Section title="Recorded evidence">
        {evidence.total > 0 && evidence.total < alert.count && (
          <p>{fmt(evidence.total)} {evidence.total === 1 ? "copy" : "copies"} saved for {fmt(alert.count)} occurrences.</p>
        )}
        {record && (
          <>
            {items.length > 1 && (
              <Pagination count={items.length} total={items.length} start={index} pageSize={1}
                setPage={(i) => { select(i); check(false); }} noun="copies" />
            )}
            <div className="evidence-record">
              <div>
                <h3>{ctx.data.display(record.qname)}</h3>
                <small>{timestamp(record.ts)} · {record.qtype}</small>
              </div>
              <Outcome l={record} />
            </div>
            <FactList rows={[
              ["Client", record.clientName ?? record.source_addr],
              ...(record.clientName ? [["Source IP", record.source_addr] as const] : []),
              ["Profile", record.profileName ?? record.profile],
              ["Assignment", assignmentAtQuery(record)],
              ["Response", record.rcode],
              ["Answer", record.answers.map(ctx.data.display).join(", ") || "—"],
              ...(match ? [
                ["Block bundle", match.bundleName] as const,
                ["Matching feed", match.feedName] as const,
              ] : []),
            ]} />
            {match && <code className="rule">{escapeControl(match.rule)}</code>}
            {!live && <p>The original query is no longer in the log.</p>}
          </>
        )}
        <p>Evidence stays with this alert when the query log expires.</p>
      </Section>
      {answers.map((answer) => (
        <Section key={answer.answer_id} title={answer.source === "validator" ? "DNSSEC validator" : "Recorded answer"}>
          {answer.records.map((line, i) => <code className="rule" key={i}>{ctx.data.display(line)}</code>)}
        </Section>
      ))}
      {examples.map((example, i) => (
        <Section key={i} title="Answer mismatch">
          <small>{relativeTime(example.at)}</small>
          <FactList rows={[["Query", ctx.data.display((example.record as { qname?: string }).qname ?? "")], ["Mismatch", example.kind]]} />
        </Section>
      ))}
      <QuickActions>
        {live && (
          <ActionHint hint="Open the original request in Queries.">
            <a className="action secondary" {...ctx.go.link("queries", record.id)}><Globe /> View query</a>
          </ActionHint>
        )}
        {profile && <CheckLists checking={checking} toggle={() => check(!checking)} />}
        <ActionHint hint="Download the alert and all retained evidence as a JSON file. Captured DNS replies are included as Base64.">
          <button type="button" className="action secondary" onClick={download}><Download /> Export evidence</button>
        </ActionHint>
      </QuickActions>
      {record && profile && checking && <CurrentLists ctx={ctx} profile={profile} log={record} />}
    </>
  );
}

function AlertOverview({ alert: a, ctx }: AlertProps) {
  const { data, demo, changed, go } = ctx;
  const open = a.state === "open";
  const d = (a.details ?? {}) as {
    name?: string;
    qname?: string;
    profile?: string;
    device?: string;
    lookup?: string;
    retryAt?: number;
    record?: string;
    network?: string;
    unprotected_from?: string;
    protected_at?: string;
    rule?: string;
    reason?: string;
    feeds?: { feed: string; category?: string }[];
    add_to_manual_block?: { feed: string; line: string };
    status?: string;
    run?: number;
    changes?: NonNullable<Data["feeds"][number]["status"]["pending_update"]>["changes"];
    skipped?: string[];
    unrecorded_answers?: number;
    observed?: number;
    window_s?: number;
  };
  const crosscheck = a.kind === "crosscheck_paused";
  const late = a.kind === "edge_fw_ack_late";
  const repaired = a.kind === "dns_redirect_repaired";
  const network = repaired ? data.networks.find((n) => n.edge === a.edge && n.id === d.network) : undefined;
  const edge = data.edges.find((e) => e.id === a.edge);
  const feed = data.feeds.find((f) => f.id === a.feed);
  const bundle = data.bundles.find((b) => b.id === a.bundle);
  const device = data.clients.find((c) => c.mac === d.device);
  const profile = data.profiles.find((p) => p.id === d.profile);
  const domain = d.name || d.qname;
  const suggestion = d.add_to_manual_block;
  const saved = suggestion && data.rules.some((r) => r.feed === suggestion.feed && r.text === suggestion.line);
  const held = feed && matchesUpdate(a, feed, feed.status.pending_update?.run) && feed.status.pending_update;
  const rejected = feed && d.status === "rejected" && matchesUpdate(a, feed, feed.status.latest_run?.id)
    ? feed.status.latest_run : undefined;
  const guidance: Record<string, string> = {
    guard_missing:
      "Install Picket Guard on this gateway. Check that its self-test passes and the status changes to Enforcing. Resolving this alert alone leaves the gateway unprotected by Guard.",
    edge_offline:
      "Check power and connectivity at the site, then check when the edge last reported. Resolving this alert won’t reconnect the edge. The demo raises it again after eight seconds if still offline.",
    category_blocked: d.feeds?.some((f) => f.category === "security")
      ? "A security feed blocked this DNS request. Review the recorded reply and check the device for repeated attempts."
      : "The request was blocked. Check the query and the matching feed before deciding whether the device needs attention.",
    category_answered: d.unrecorded_answers
      ? "No full query was retained. Review the provider’s suggested rule before applying it."
      : "Check the device and its DNS profile. The feed now lists the requested domain.",
    dnssec_bogus: "Check the domain’s signatures and compare recent queries for validation failures.",
    wire_mismatch: "Compare the edge release and the logged answer. Check for further mismatches before resolving.",
    feed_added:
      a.severity === "info"
        ? "Review the new files together. Add the ones you want to a bundle or ignore them."
        : "The feed limit prevented this check from creating some feeds. You can still select these files. Review capacity under Settings → Feed limits.",
  };
  function change(action: "resolve" | "reopen" | "delete") {
    demo.updateAlert(a.id, action);
    if (action === "delete") go("alerts");
    changed(action === "delete" ? "Alert deleted" : action === "resolve" ? "Alert resolved" : "Alert reopened");
  }
  const relatedFeeds = data.feeds.filter(
    (f) => f.id !== feed?.id && (d.feeds?.some((m) => m.feed === f.id) || f.id === suggestion?.feed),
  );
  const query = domain && !d.unrecorded_answers ? domain : undefined;
  const recorded = query && d.record && data.queries.find((q) => q.id === d.record);
  const provider = open && a.kind === "feed_added" && data.providers.find((p) => p.id === a.feed_provider);
  const failedProvider = a.kind === "feed_provider_down" && data.providers.find((p) => p.id === a.feed_provider);
  const lookup = data.lookups.find((p) => p.id === d.lookup);
  const links = [
    lookup && "Related lookup provider",
    failedProvider ? "Related feed provider" : undefined,
    a.edge && "Affected device",
    network && "Affected network",
    device && "Affected device",
    a.feed && "Related feed",
    a.bundle && "Related bundle",
    profile && "Related profile",
    recorded && "Related query",
    ...relatedFeeds.map(() => "Related feed"),
  ].filter(Boolean);
  const related = { go, showType: links.length > 1 };
  const resolution = open ? (
    <ActionHint hint="Mark this alert as resolved. It can return if the problem continues.">
      <button className="action secondary" onClick={() => change("resolve")}>
        <Check /> Resolve
      </button>
    </ActionHint>
  ) : a.resolved_by_hand ? (
    <ActionHint hint="Move this alert back to the open list for further investigation.">
      <button className="action secondary" onClick={() => change("reopen")}>
        <RotateCcw /> Reopen
      </button>
    </ActionHint>
  ) : (
    <UnavailableAction reason="Only alerts resolved by hand can be reopened.">
      <RotateCcw /> Reopen
    </UnavailableAction>
  );
  return (
    <>
      <div className="identity">
        <div className={"emblem " + alertColour(a)}>
          <AlertIcon severity={a.severity} state={a.state} />
        </div>
        <div>
          <h2>{a.name}</h2>
          <div className="under">
            <State tone={open ? "amber" : "green"}>
              {open ? "Open" : a.resolved_by_hand ? "Resolved" : "Cleared automatically"}
            </State>{" "}
            · {a.severity} · {relativeTime(a.last_seen)}
          </div>
        </div>
      </div>
      {a.kind === "temporary_allow_refused" && (
        <Section title="Temporary allow refused">
          <p>{data.display(d.name ?? "")} · {escapeControl(d.reason ?? "")}</p>
          <p>Check the device’s current network before requesting access again.</p>
        </Section>
      )}
      {late && (
        <Section title="Firewall delay" action={edge && (
          <a className="text-link" {...go.link("diagnostics", edge.id, "firewall")}>View logs <ArrowUpRight size={14} /></a>
        )}>
          <p>{d.observed} late confirmations in {(d.window_s ?? 300) / 60} minutes. DNS replied before the firewall confirmed access. Some devices may have had to retry.</p>
          <p>{open ? "Check firewall helper load and the gateway’s acknowledgement timeout."
            : a.resolved_by_hand ? "Resolved manually." : "The gateway reported five minutes without a late confirmation."}</p>
        </Section>
      )}
      {crosscheck && (
        <Section title="Provider conflict" action={
          <a className="text-link" {...go.link("settings", "crosscheck")}>Settings <ArrowUpRight /></a>
        }>
          <p>{escapeControl(d.reason ?? "")} Device DNS continued to work.</p>
          <p>{open ? "Choose a separate provider for independent checks or finish changing device DNS. Checks resume automatically."
            : d.status === "disabled" ? "Independent checks were turned off." : "The providers are separate again. Independent checks resumed automatically."}</p>
        </Section>
      )}
      {a.kind === "lookup_paused" && (
        <Section title="Lookups paused">
          <p>Core paused background checks after repeated refusals. Cached verdicts remained available.</p>
          {d.retryAt && <p>Scheduled retry · {timestamp(d.retryAt)}</p>}
        </Section>
      )}
      {a.kind === "safety_check_incomplete" && (
        <Section title="Check skipped">
          <p>{escapeControl(d.reason ?? "")} No results were recorded for this comparison. DNS filtering continues.</p>
          {open && <p>Review the feed and reduce the size of the reference bundle before the next check.</p>}
        </Section>
      )}
      {a.kind === "network_cleanup_failed" && (
        <Section title="Network cleanup">
          <p>{escapeControl(d.reason ?? "")}</p>
          {open && <p>Check the gateway’s UniFi write permissions. Picket will retry automatically.</p>}
        </Section>
      )}
      {a.kind === "edge_activation_failed" && (
        <Section title="Application failure">
          <p>{escapeControl(d.reason ?? "")}</p>
          <p>{open ? "Check the gateway logs for the failed change." : "The gateway later confirmed the settings were active."}</p>
        </Section>
      )}
      {repaired && (
        <Section title="Action taken">
          <code className="rule">{escapeControl(d.rule ?? "")}</code>
          {d.unprotected_from && d.protected_at ? (
            <>
              <p>Picket restored the DNS redirect and the gateway firewall rule. Both were missing for {Math.round((Date.parse(d.protected_at) - Date.parse(d.unprotected_from)) / 1000)} seconds.</p>
              <p>DNS requests could have reached the gateway unfiltered. Traffic during this interval is unknown.</p>
              <FactList rows={[
                ["Protection lost", timestamp(d.unprotected_from)],
                ["Protection restored", timestamp(d.protected_at)],
              ]} />
              {open && <p>Review UniFi traffic logs for this interval before resolving the alert.</p>}
            </>
          ) : (
            <p>Picket recreated the missing UniFi rule and verified the redirect. The firewall blocked direct DNS requests throughout the repair.</p>
          )}
        </Section>
      )}
      {a.checks ? (
        <CheckResults
          title={rejected ? "Feed check" : "Provider check"}
          rows={a.checks}
          failure={rejected ? "Rejected" : "Failed"}
          facts={[
            ["Checked", relativeTime(a.last_seen)],
            ...(rejected?.parse ? [
              ["Feed update", `#${rejected.id}`] as const,
              ["Unreadable lines", fmt(rejected.parse.errors ?? 0) + " of " + fmt(rejected.parse.rule_lines ?? 0)] as const,
            ] : []),
          ]}
          details={<>
            {rejected?.parse?.error_samples?.map((line) => (
              <div className="rejected-line" key={line.line_no}>
                <small>Line {line.line_no} · {escapeControl(line.reason)}</small>
                <code className="rule">{escapeControl(line.text)}</code>
              </div>
            ))}
            {open && <p className="check-advice">{rejected
              ? "Check the file format and correct the source before retrying."
              : "Open the provider and select Check now. A successful check clears this alert."}</p>}
          </>}
        />
      ) : a.kind === "feed_held" && d.status === "held" ? (
        <Section title={held ? "Review held update" : "Update at time of alert"} action={d.run && <small>Feed update #{d.run}</small>}>
          {(d.changes ?? (held ? held.changes : [])).map((c) => (
            <div key={c.rule_type}>
              <div className="figures">
                <div>
                  <small>{c.rule_type.toUpperCase()} rules added</small>
                  <strong className="green">+{fmt(c.added)}</strong>
                </div>
                <div>
                  <small>Removed</small>
                  <strong className="red">−{fmt(c.removed)}</strong>
                </div>
              </div>
              <FactList rows={[
                ["Total changes", fmt(c.added + c.removed)],
                ["Change limit", fmt(c.limit)],
                ["Previous total", fmt(c.previous)],
                ["Proposed total", fmt(c.previous + c.added - c.removed)],
              ]} />
            </div>
          ))}
          {held && <p>The previous list is still active. Resolving the alert alone leaves the update on hold.</p>}
        </Section>
      ) : (
        open &&
        guidance[a.kind] && (
          <Section title="Recommended action">
            <p>{guidance[a.kind]}</p>
            {a.kind === "feed_added" &&
              d.skipped?.map((path) => (
                <code key={path} className="rule">
                  {escapeControl(path)}
                </code>
              ))}
            {saved && <p className="green">Rule added to manual block feed</p>}
          </Section>
        )
      )}
      {!late && !crosscheck && (!repaired || a.type === "security") && <QuickActions>
        {provider && (
          <ActionHint hint={"Open " + provider.name + " files to create feeds, assign them to a bundle or ignore them."}>
            <a className="action secondary" {...go.link("providers", provider.id, "", "Files")}>
              <Files /> Review files
            </a>
          </ActionHint>
        )}
        {query && !recorded && (
          <ActionHint hint={"Find queries for " + data.display(query) + " in the query log."}>
            <a className="action secondary" {...go.link("queries", undefined, query)}>
              <Search /> Search queries
            </a>
          </ActionHint>
        )}
        {held && <HeldActions feed={feed} ctx={ctx} />}
        {open && suggestion && !saved && (
          <PanelAction
            label="Add to manual block feed"
            hint="Review a rule to block the domain and its subdomains for every profile using the manual block feed."
            icon={<ShieldBan />}
            title="New block rule"
            submit="Add rule"
            apply={() => {
              demo.addRule(suggestion.feed, suggestion.line);
              changed("Rule added to manual block feed");
            }}
          >
            <code className="rule">{escapeControl(suggestion.line)}</code>
            <p>
              This covers the domain and its subdomains for all profiles using this feed. Resolve the alert separately after
              review.
            </p>
          </PanelAction>
        )}
        {resolution}
      </QuickActions>}
      {a.overlaps ? (
        <Overlap alert={a} ctx={ctx} />
      ) : (
        links.length > 0 && (
          <Section title={links.length === 1 ? links[0] : "Related items"}>
            {lookup && <LinkRow {...related} page="lookups" id={lookup.id} label={lookup.name} icon={<Globe />} />}
            {failedProvider && (
              <LinkRow {...related} page="providers" id={failedProvider.id} label={failedProvider.name} icon={<CloudDownload />} />
            )}
            {feed && <FeedLink feed={feed} {...related} />}
            {bundle && <LinkRow {...related} page="bundles" id={bundle.id} label={bundle.name} icon={<Layers />} />}
            {edge && <LinkRow {...related} page="unifi" id={edge.gatewayId} label={<GatewayLabel data={data} edge={edge.id} />} />}
            {network && <LinkRow {...related} page="networks" id={network.id} label={network.name} meta="Network" icon={<Network />} />}
            {device && <LinkRow {...related} page="clients" id={device.id} label={<DeviceLabel device={device} />} />}
            {profile && (
              <LinkRow
                {...related}
                page="profiles"
                id={profile.id}
                label={<ProfileLabel data={data} id={profile.id} />}
                icon={<Shield />}
              />
            )}
            {relatedFeeds.map((f) => (
              <FeedLink key={f.id} feed={f} {...related} />
            ))}
            {recorded && <LinkRow {...related} page="queries" id={recorded.id} label={data.display(query)} icon={<Globe />} />}
            {a.edge && !edge && <p>Edge removed</p>}
            {a.feed && !feed && <p>Feed removed</p>}
            {a.bundle && !bundle && <p>Bundle removed</p>}
          </Section>
        )
      )}
      {!((late || crosscheck) && open) && <div className="delete-row">
        <Action danger label="Delete" title="Delete this alert?" submit="Delete alert" apply={() => change("delete")}>
          <p>{a.name}</p>
          <p>Its history and evidence will be removed. The cause can still trigger another alert.</p>
        </Action>
      </div>}
    </>
  );
}
