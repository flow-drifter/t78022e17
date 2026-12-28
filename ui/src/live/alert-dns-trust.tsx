import {
  FileCheck,
  Globe,
  Network,
  Radar,
  Server,
  ShieldCheck,
} from "lucide-react";
import type { Alert, AlertKindView, EdgeView } from "@/api/types";
import { displayText } from "@/lib/defang";
import { escapeControl } from "@/lib/text";
import { CopyValue } from "../../console/copy";
import { FactList, type FactRow, HeaderLink, LinkRow, Note, Section } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { timestamp } from "../../console/time";
import {
  AlertGatewayRow,
  boolVal,
  formatAlertEdgeName,
  formatZoneDisplay,
  objArray,
  ResolutionHint,
  strVal,
  VerifiedEntityRow,
} from "./alert-findings";
import { EntityName } from "./entity-name";
import { asRecord, numField, strArrayField } from "./helpers";

function formatServerSummary(server: Record<string, unknown>): string {
  const upstream = strVal(server, "upstream");
  const ip = strVal(server, "ip");
  const port = numField(server, "port");
  const tlsHost = strVal(server, "tls_host");
  const route = strVal(server, "route");
  const parts: string[] = [];
  if (upstream) parts.push(escapeControl(upstream));
  if (ip) parts.push(port !== undefined ? `${escapeControl(ip)}:${fmt(port)}` : escapeControl(ip));
  if (tlsHost) parts.push(`TLS ${escapeControl(tlsHost)}`);
  if (route) parts.push(`route ${escapeControl(route)}`);
  return parts.join(" · ");
}

function ServerList({ title, servers }: Readonly<{ title: string; servers: readonly Record<string, unknown>[] }>) {
  if (servers.length === 0) return null;
  return (
    <div className="run-detail-block">
      <strong>{title}</strong>
      <ul className="sample-list">
        {servers.map((srv, idx) => {
          const text = formatServerSummary(srv);
          if (!text) return null;
          return (
            <li key={`${text}-${idx}`}>
              <code>{text}</code>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function BogusNamesList({
  names,
  leftOut,
  flagged,
}: Readonly<{
  names: readonly Record<string, unknown>[];
  /** Times the alert had no room for a name. */
  leftOut: number;
  flagged: ReadonlySet<string>;
}>) {
  if (names.length === 0) return null;
  const incomplete = names.filter((entry) => entry.incomplete === true).length;
  return (
    <div className="run-detail-block">
      <strong>Affected names ({fmt(names.length)})</strong>
      <ul className="sample-list">
        {names.slice(0, 10).map((entry, idx) => {
          const qname = strVal(entry, "qname") ?? strVal(entry, "name");
          const qtype = strVal(entry, "qtype");
          const label = qname ? formatZoneDisplay(qname, flagged) : undefined;
          if (!label) return null;
          return (
            <li key={`${qname}-${qtype ?? ""}-${idx}`}>
              <code>
                {label}
                {qtype ? ` ${escapeControl(qtype)}` : ""}
              </code>
            </li>
          );
        })}
      </ul>
      {leftOut > 0 && (
        <p>
          Not every name fits in the alert. Times one was left out: {fmt(leftOut)}.
        </p>
      )}
      {incomplete > 0 && (
        <p>
          Names that may lack some of their clients: {fmt(incomplete)}.
        </p>
      )}
    </div>
  );
}

export function DnssecBogusDetailsBlock({
  alert,
  flagged,
  go,
}: Readonly<{
  alert: Alert;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const zone = strVal(d, "zone");
  const ede = numField(d, "ede");
  const edeText = strVal(d, "ede_text");
  const proof = strVal(d, "proof");
  const check = strVal(d, "check");
  const validatorGroup = strVal(d, "validator_group");
  const answeredBy = objArray(d, "validator_answered_by");
  const names = objArray(d, "names");

  const facts: FactRow[] = [];
  const zoneDisplay = formatZoneDisplay(zone, flagged);
  if (zoneDisplay) facts.push({ label: "Zone", value: <code>{zoneDisplay}</code> });
  if (ede !== undefined) {
    facts.push({
      label: "Extended DNS error",
      value: edeText ? `EDE ${fmt(ede)} (${escapeControl(edeText)})` : `EDE ${fmt(ede)}`,
    });
  }
  if (proof) facts.push({ label: "Validation failure", value: escapeControl(proof) });
  if (check) facts.push({ label: "Validated view", value: escapeControl(check) });
  if (validatorGroup) facts.push({ label: "Validator group", value: <EntityName kind="upstream-groups" id={validatorGroup} noun="upstream group" /> });

  if (facts.length === 0 && answeredBy.length === 0 && names.length === 0) return null;

  return (
    <Section title="DNSSEC validation details">
      <FactList rows={facts} />
      <BogusNamesList names={names} leftOut={numField(d, "names_left_out") ?? 0} flagged={flagged} />
      <ServerList title="Validator servers" servers={answeredBy} />
      {validatorGroup && (
        <VerifiedEntityRow
          kind="upstream-groups"
          id={validatorGroup}
          page="groups"
          meta="Validator group"
          icon={<Globe size={16} />}
          go={go}
        />
      )}
      <LinkRow
        go={go}
        page="settings"
        id="dnssec"
        label="DNSSEC audit settings"
        meta="Settings · DNSSEC audit"
        icon={<FileCheck size={16} />}
      />
    </Section>
  );
}

function formatAnswerSide(side: Record<string, unknown>): string | undefined {
  const rcode = strVal(side, "rcode");
  const addrs = strArrayField(side, "addresses");
  const rawEde = side.ede;
  const edes = Array.isArray(rawEde)
    ? rawEde.filter((x): x is number => typeof x === "number" && Number.isFinite(x))
    : [];
  const parts: string[] = [];
  if (rcode) parts.push(escapeControl(rcode));
  if (addrs.length > 0) parts.push(addrs.map(escapeControl).join(", "));
  if (edes.length > 0) parts.push(`EDE ${edes.map((n) => fmt(n)).join(", ")}`);
  return parts.length > 0 ? parts.join(" · ") : undefined;
}

export function UpstreamDisagreesDetailsBlock({
  alert,
  flagged,
  go,
}: Readonly<{
  alert: Alert;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const check = strVal(d, "check");
  const qtype = strVal(d, "qtype");
  const name = strVal(d, "name");
  const domain = strVal(d, "domain");
  const upstreamGroup = strVal(d, "upstream_group");
  const upstream = asRecord(d.upstream);
  const resolver = asRecord(d.resolver);
  const resolverServer = asRecord(resolver.server);
  const upstreamText = formatAnswerSide(upstream);
  const resolverText = formatAnswerSide(resolver);
  const serverText = formatServerSummary(resolverServer);
  const resolverGroup = strVal(resolverServer, "group");

  const facts: FactRow[] = [];
  if (check) facts.push({ label: "Check", value: escapeControl(check) });
  if (name) facts.push({ label: "Query name", value: <code>{formatZoneDisplay(name, flagged)}</code> });
  if (qtype) facts.push({ label: "Record type", value: escapeControl(qtype) });
  if (domain && domain !== name) facts.push({ label: "Domain", value: <code>{formatZoneDisplay(domain, flagged)}</code> });
  if (upstreamGroup) facts.push({ label: "Upstream group", value: <EntityName kind="upstream-groups" id={upstreamGroup} noun="upstream group" /> });
  if (upstreamText) facts.push({ label: "Upstream answer", value: <code>{upstreamText}</code> });
  if (resolverText) facts.push({ label: "Cross-check resolver answer", value: <code>{resolverText}</code> });
  if (serverText) facts.push({ label: "Cross-check server", value: <code>{serverText}</code> });

  if (facts.length === 0) return null;

  return (
    <Section title="Cross-check disagreement">
      <FactList rows={facts} />
      {upstreamGroup && (
        <VerifiedEntityRow
          kind="upstream-groups"
          id={upstreamGroup}
          page="groups"
          meta="Upstream group"
          icon={<Globe size={16} />}
          go={go}
        />
      )}
      {resolverGroup && resolverGroup !== upstreamGroup && (
        <VerifiedEntityRow
          kind="upstream-groups"
          id={resolverGroup}
          page="groups"
          meta="Independent check group"
          icon={<Radar size={16} />}
          go={go}
        />
      )}
      <LinkRow
        go={go}
        page="settings"
        id="crosscheck"
        label="Independent DNS check settings"
        meta="Settings · Independent DNS check"
        icon={<Radar size={16} />}
      />
    </Section>
  );
}

export function DnssecUnavailableSection({
  alert,
  kindInfo,
  go,
}: Readonly<{
  alert: Alert;
  kindInfo: AlertKindView | undefined;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const waiting = numField(d, "waiting");
  const group = strVal(d, "group");
  const hint = strVal(d, "hint");
  const members = objArray(d, "members");
  const upstreamIds = members
    .map((m) => strVal(m, "upstream"))
    .filter((id): id is string => Boolean(id));
  const uniqueUpstreams = [...new Set(upstreamIds)];

  const facts: FactRow[] = [];
  if (waiting !== undefined) facts.push({ label: "Candidates waiting", value: fmt(waiting) });
  if (group) facts.push({ label: "Validator group", value: <EntityName kind="upstream-groups" id={group} noun="upstream group" /> });
  facts.push({ label: "Validator members", value: fmt(members.length) });

  return (
    <>
      <Section
        title="DNSSEC validation stalled"
        action={
          <HeaderLink link={go.link("diagnostics", "core", group ?? "")} label="View logs" />
        }
      >
        <FactList rows={facts} />
        <ServerList title="Stalled validator members" servers={members} />
        {hint && <p>{escapeControl(hint)}</p>}
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      <Section title="Related">
        <LinkRow
          go={go}
          page="settings"
          id="dnssec"
          label="DNSSEC audit settings"
          meta="Settings · DNSSEC audit"
          icon={<FileCheck size={16} />}
        />
        {group && (
          <VerifiedEntityRow
            kind="upstream-groups"
            id={group}
            page="groups"
            meta="Validator group"
            icon={<Globe size={16} />}
            go={go}
          />
        )}
        {uniqueUpstreams.map((id) => (
          <VerifiedEntityRow
            key={id}
            kind="upstreams"
            id={id}
            page="upstreams"
            meta="Validator upstream"
            icon={<Server size={16} />}
            go={go}
          />
        ))}
      </Section>
    </>
  );
}

function ConflictItem({
  conflict,
  flagged,
}: Readonly<{
  conflict: Record<string, unknown>;
  flagged: ReadonlySet<string>;
}>) {
  const code = strVal(conflict, "code");
  const message = strVal(conflict, "message");
  const upstream = strVal(conflict, "upstream");
  const fwdUpstream = strVal(conflict, "forwarding_upstream");
  const fwdGroups = strArrayField(conflict, "forwarding_groups");
  const zone = strVal(conflict, "zone");
  const detail = strVal(conflict, "detail");
  const zoneDisplay = formatZoneDisplay(zone, flagged);
  const detailDisplay = formatZoneDisplay(detail, flagged);

  const metaParts: string[] = [];
  if (code) metaParts.push(escapeControl(code));
  if (upstream) metaParts.push(`check upstream ${escapeControl(upstream)}`);
  if (fwdUpstream) metaParts.push(`forwarding upstream ${escapeControl(fwdUpstream)}`);
  if (fwdGroups.length > 0) metaParts.push(`groups: ${fwdGroups.map(escapeControl).join(", ")}`);
  if (zoneDisplay) metaParts.push(`zone ${zoneDisplay}`);
  if (detailDisplay && detailDisplay !== upstream) metaParts.push(detailDisplay);

  return (
    <li>
      {message && <div>{displayText(message, flagged)}</div>}
      {metaParts.length > 0 && <small className="muted">{metaParts.join(" · ")}</small>}
    </li>
  );
}

export function CrosscheckPausedSection({
  alert,
  kindInfo,
  flagged,
  go,
}: Readonly<{
  alert: Alert;
  kindInfo: AlertKindView | undefined;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const group = strVal(d, "group");
  const reason = strVal(d, "reason");
  const status = strVal(d, "status");
  const zone = strVal(d, "zone");
  const conflicts = objArray(d, "conflicts");

  const facts: FactRow[] = [];
  if (status) facts.push({ label: "Status", value: escapeControl(status) });
  if (group) facts.push({ label: "Independent check group", value: <EntityName kind="upstream-groups" id={group} noun="upstream group" /> });
  const zoneDisplay = formatZoneDisplay(zone, flagged);
  if (zoneDisplay) facts.push({ label: "Zone", value: <code>{zoneDisplay}</code> });
  if (reason) facts.push({ label: "Reason", value: displayText(reason, flagged) });

  return (
    <>
      <Section
        title="Independent DNS checks paused"
        action={
          <HeaderLink link={go.link("diagnostics", "core", group ?? "")} label="View logs" />
        }
      >
        <FactList rows={facts} />
        {conflicts.length > 0 && (
          <div className="run-detail-block">
            <strong>Conflicting routes ({fmt(conflicts.length)})</strong>
            <ul className="sample-list">
              {conflicts.map((conflict, idx) => (
                <ConflictItem key={`${strVal(conflict, "code") ?? "c"}-${idx}`} conflict={conflict} flagged={flagged} />
              ))}
            </ul>
          </div>
        )}
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      <Section title="Related">
        <LinkRow
          go={go}
          page="settings"
          id="crosscheck"
          label="Independent DNS check settings"
          meta="Settings · Independent DNS check"
          icon={<Radar size={16} />}
        />
        {group && (
          <VerifiedEntityRow
            kind="upstream-groups"
            id={group}
            page="groups"
            meta="Independent check group"
            icon={<Globe size={16} />}
            go={go}
          />
        )}
      </Section>
    </>
  );
}

function proxyErrorDetail(d: Record<string, unknown>): string | undefined {
  const direct = strVal(d, "error");
  if (direct) return direct;
  const nested = asRecord(d.detail);
  return strVal(nested, "error") ?? strVal(nested, "reason") ?? strVal(nested, "message");
}

export function ProxyUnreachableSection({
  alert,
  edges,
  kindInfo,
  go,
}: Readonly<{
  alert: Alert;
  edges: EdgeView[] | undefined;
  kindInfo: AlertKindView | undefined;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const isEdge = alert.kind === "edge_proxy_unreachable";
  const edgeId = alert.edge ?? strVal(d, "edge");
  const proxyId = strVal(d, "proxy") ?? strVal(d, "key");
  const errText = proxyErrorDetail(d);
  const since = strVal(d, "since");
  const steps = strVal(d, "steps");

  const facts: FactRow[] = [];
  if (proxyId) facts.push({ label: "Proxy", value: <EntityName kind="proxies" id={proxyId} noun="proxy" /> });
  if (edgeId) facts.push({ label: "Gateway", value: formatAlertEdgeName(edges, edgeId) });
  if (since) facts.push({ label: "Unreachable since", value: timestamp(since) });

  return (
    <>
      {errText && (
        <Note severity={alert.state === "open" ? "warning" : undefined} title="Connection error">
          <p>{escapeControl(errText)}</p>
        </Note>
      )}
      <Section
        title={isEdge ? "Gateway cannot reach proxy" : "Core cannot reach proxy"}
        action={
          <HeaderLink link={go.link("diagnostics", "core", proxyId || edgeId || "")} label="View logs" />
        }
      >
        <FactList rows={facts} />
        <p>
          Connections routed through this proxy fail rather than falling back directly. Check the proxy's address,
          credentials, and <code>reachable_from</code> scope.
        </p>
        {steps && <p>{escapeControl(steps)}</p>}
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      <Section title="Related">
        {proxyId ? (
          <VerifiedEntityRow
            kind="proxies"
            id={proxyId}
            page="proxies"
            meta="Proxy"
            icon={<Network size={16} />}
            go={go}
          />
        ) : (
          <Note title="Proxy ID not recorded">
            <p>This alert does not record a proxy ID; inspect the Proxies list to locate the affected proxy.</p>
          </Note>
        )}
        {edgeId && <AlertGatewayRow edgeId={edgeId} edges={edges} go={go} />}
      </Section>
    </>
  );
}

function listenerCertStateLabel(state: string | undefined): string {
  if (state === "other_root") return "Signed by another LAN CA root";
  if (state === "none") return "No LAN CA certificate";
  return state ? escapeControl(state) : "Unknown state";
}

export function LanCaListenerAlertSection({
  alert,
  edges,
  kindInfo,
  go,
}: Readonly<{
  alert: Alert;
  edges: EdgeView[] | undefined;
  kindInfo: AlertKindView | undefined;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const edgeId = alert.edge ?? strVal(d, "edge");
  const currentRoot = strVal(d, "current_root");
  const clockSynced = boolVal(d, "clock_synced");
  const hint = strVal(d, "hint");
  const listeners = objArray(d, "listeners");

  const facts: FactRow[] = [];
  if (edgeId) facts.push({ label: "Gateway", value: formatAlertEdgeName(edges, edgeId) });
  if (currentRoot) facts.push({ label: "Current LAN CA root", value: <CopyValue label="Copy LAN CA root" value={currentRoot} /> });
  if (clockSynced !== undefined) {
    facts.push({
      label: "Core clock",
      value: clockSynced
        ? "Synchronised"
        : "Not synchronised (Core refuses certificate requests with 503 until synced)",
    });
  }

  return (
    <>
      <Section
        title="LAN CA listener certificates"
        action={
          <HeaderLink link={go.link("diagnostics", "core", edgeId ?? "")} label="View logs" />
        }
      >
        <FactList rows={facts} />
        {listeners.length > 0 && (
          <div className="run-detail-block">
            <strong>Affected listeners ({fmt(listeners.length)})</strong>
            <ul className="sample-list">
              {listeners.map((item, idx) => {
                const name = strVal(item, "listener") ?? `Listener #${idx + 1}`;
                const state = listenerCertStateLabel(strVal(item, "state"));
                const root = strVal(item, "root");
                return (
                  <li key={`${name}-${idx}`}>
                    <strong>{escapeControl(name)}</strong> · {state}
                    {root ? (
                      <>
                        {" "}
                        · root <code>{escapeControl(root)}</code>
                      </>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          </div>
        )}
        {hint && <p>{escapeControl(hint)}</p>}
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      <Section title="Related">
        <LinkRow go={go} page="ca" label="LAN CA" meta="Certificate authority" icon={<ShieldCheck size={16} />} />
        {edgeId && <AlertGatewayRow edgeId={edgeId} edges={edges} go={go} />}
      </Section>
    </>
  );
}

function formatTrustStoreUser(entry: Record<string, unknown>): string | undefined {
  const name = strVal(entry, "name");
  const id = strVal(entry, "id");
  const kind = strVal(entry, "kind");
  const label = name ?? id;
  if (!label) return undefined;
  const kindLabel = kind ? escapeControl(kind.replaceAll("_", " ")) : undefined;
  return kindLabel ? `${escapeControl(label)} (${kindLabel})` : escapeControl(label);
}

export function TrustStoreExpirySection({
  alert,
  kindInfo,
  go,
}: Readonly<{
  alert: Alert;
  kindInfo: AlertKindView | undefined;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const isExpired = alert.kind === "trust_store_certificate_expired";
  const storeId = strVal(d, "trust_store");
  const storeName = strVal(d, "trust_store_name");
  const subject = strVal(d, "subject");
  const issuer = strVal(d, "issuer");
  const notAfter = strVal(d, "not_after");
  const fingerprint = strVal(d, "fingerprint");
  const usedBy = objArray(d, "used_by")
    .map(formatTrustStoreUser)
    .filter((consumer): consumer is string => Boolean(consumer));

  const facts: FactRow[] = [];
  if (storeName || storeId) facts.push({ label: "Trust store", value: escapeControl(storeName || storeId || "") });
  if (subject) facts.push({ label: "Certificate subject", value: escapeControl(subject) });
  if (issuer) facts.push({ label: "Issuer", value: escapeControl(issuer) });
  if (notAfter) facts.push({ label: isExpired ? "Expired at" : "Expires at", value: timestamp(notAfter) });
  if (fingerprint) facts.push({ label: "Fingerprint", value: <CopyValue label="Copy fingerprint" value={fingerprint} /> });

  return (
    <>
      <Section
        title={isExpired ? "Trust store certificate expired" : "Trust store certificate expires soon"}
        action={
          <HeaderLink link={go.link("diagnostics", "core", storeId ?? "")} label="View logs" />
        }
      >
        <FactList rows={facts} />
        {usedBy.length > 0 && (
          <div className="run-detail-block">
            <strong>Used by ({fmt(usedBy.length)})</strong>
            <ul className="sample-list">
              {usedBy.map((consumer, idx) => (
                <li key={`${consumer}-${idx}`}>{escapeControl(consumer)}</li>
              ))}
            </ul>
          </div>
        )}
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      <Section title="Related">
        {storeId ? (
          <VerifiedEntityRow
            kind="trust-stores"
            id={storeId}
            page="stores"
            meta="Trust store"
            fallbackName={storeName}
            icon={<ShieldCheck size={16} />}
            go={go}
          />
        ) : (
          <Note title="Trust store not recorded">
            <p>This alert did not record a trust store ID; inspect Trust stores to locate the certificate.</p>
          </Note>
        )}
      </Section>
    </>
  );
}
