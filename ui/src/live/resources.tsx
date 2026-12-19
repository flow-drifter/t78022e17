import type { MouseEvent as ReactMouseEvent } from "react";
import { ArrowUpRight, Layers, Radar, Router, ScrollText, X } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { useEdges, useEdgeStatus } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import { useBundleStatuses } from "@/api/queries/lists";
import type { ActivationFailure, BundleDef, BundleStatus, EdgeStatusView } from "@/api/types";
import { conditionsOf, conditionWords, connectionWords, releaseOf } from "@/features/edges/facts";
import { escapeControl } from "@/lib/text";
import {
  FactList,
  Identity,
  LinkRow,
  ListSearch,
  Note,
  Panels,
  QuickActions,
  Section,
  State,
  UnavailableAction,
  type FactRow,
} from "../../console/primitives";
import {
  bundlePurpose,
  fmt,
  lowerLabel,
  pages,
  type Go,
  type LinkProps,
  type Page,
  type SelectTab,
} from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import type { TimeSpan } from "../../console/time-span";
import { LiveEdgeActivity, LiveEdgePerformance } from "./edge-telemetry";

function connectionBadgeTone(tone: string): string {
  if (tone === "ok") return "green";
  if (tone === "critical") return "red";
  return "amber";
}

function shouldSelectLiveRow(event: ReactMouseEvent<HTMLTableRowElement>): boolean {
  if (!(event.target instanceof Element)) return true;
  return event.currentTarget.contains(event.target) && !event.target.closest("a, button");
}

function liveListCount(shown: number, total: number, singular: string, plural: string): string {
  if (shown === total) {
    return `Showing ${fmt(total)} ${total === 1 ? singular : plural} (read-only)`;
  }
  return `Showing ${fmt(shown)} of ${fmt(total)} ${plural} (read-only)`;
}

export function LiveEdgesPage({
  selectedId,
  rowLink,
  selectRow,
  search,
  onSearchChange,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
}>) {
  const edgesQuery = useEdges();
  const edges = edgesQuery.data ?? [];
  const needle = search.trim().toLowerCase();
  const visible = needle
    ? edges.filter((e) => {
        const conn = connectionWords(e.status?.online, e.status?.last_seen);
        return [e.name, e.id, conn.word].some((v) => typeof v === "string" && v.toLowerCase().includes(needle));
      })
    : edges;

  return (
    <>
      <div className="log-tools">
        <ListSearch
          label={"Search " + lowerLabel(pages.unifi)}
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
      </div>
      {edgesQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load gateways">
            <p>{errorMessage(edgesQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void edgesQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}
      <div className="grid-scroll">
        <table aria-label="Gateways" className="grid unifi">
          <thead>
            <tr>
              <th>Gateway</th>
              <th>Status</th>
              <th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((e) => {
              const id = e.id ?? "";
              const conn = connectionWords(e.status?.online, e.status?.last_seen);
              return (
                <tr
                  key={id}
                  aria-selected={selectedId === id || undefined}
                  onClick={(event) => {
                    if (shouldSelectLiveRow(event)) selectRow(id);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(id)}>
                      <Router size={16} />
                      <span>{escapeControl(e.name || id)}</span>
                    </a>
                  </td>
                  <td>
                    <State tone={connectionBadgeTone(conn.tone)}>{conn.word}</State>
                  </td>
                  <td>{relativeTime(e.status?.last_seen, undefined, { inline: true })}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {edgesQuery.isPending && <p className="log-empty">Loading gateways…</p>}
        {!edgesQuery.isPending && !edgesQuery.error && visible.length === 0 && (
          <p className="log-empty">{edges.length > 0 ? "No matching UniFi devices." : "No gateways registered."}</p>
        )}
      </div>
      <footer className="live-pager">
        <output>{liveListCount(visible.length, edges.length, "gateway", "gateways")}</output>
      </footer>
    </>
  );
}

function EdgeActivationFailureSection({ failure, go }: Readonly<{ failure: ActivationFailure; go: Go }>) {
  const rows: FactRow[] = [];
  if (failure.component) rows.push({ label: "Component", value: escapeControl(failure.component) });
  if (failure.id) rows.push({ label: "Resource", value: escapeControl(failure.id) });
  if (failure.stage) rows.push({ label: "Stage", value: escapeControl(failure.stage) });
  if (failure.part) rows.push({ label: "Part", value: escapeControl(failure.part) });
  if (failure.head) rows.push({ label: "Version", value: escapeControl(failure.head.slice(0, 16)) });
  if (failure.attempts != null) rows.push({ label: "Attempts", value: fmt(failure.attempts) });
  if (failure.retry_at) rows.push({ label: "Next retry", value: timestamp(failure.retry_at) });

  return (
    <Section title="Activation failure">
      {failure.reason && <p>{escapeControl(failure.reason)}</p>}
      <FactList rows={rows} />
      {failure.component === "bundle" && failure.id && (
        <LinkRow
          go={go}
          page="bundles"
          id={failure.id}
          label={escapeControl(failure.id)}
          meta="Bundle"
          icon={<Layers size={16} />}
        />
      )}
      {failure.component === "verdict_set" && failure.id && (
        <LinkRow
          go={go}
          page="lookups"
          id={failure.id}
          label={escapeControl(failure.id)}
          meta="Lookup provider"
          icon={<Radar size={16} />}
        />
      )}
    </Section>
  );
}

function externalHealthTone(status: string | undefined): string {
  if (status === "ok") return "green";
  if (status === "repaired" || status === "stale") return "amber";
  return "red";
}

function apGuardTone(state: string | undefined): string {
  if (state === "deployed") return "green";
  return "red";
}

function EdgeStatusDetails({
  edgeId,
  online,
  status,
  go,
}: Readonly<{
  edgeId: string;
  online: boolean;
  status: EdgeStatusView;
  go: Go;
}>) {
  const rel = releaseOf(status);
  const conditions = conditionsOf(status.conditions);
  const activation = status.activation;
  const failure = activation?.failure;
  const externalHealth = Array.isArray(status.external_health) ? status.external_health : [];
  const apGuards = Object.entries(typeof status.ap_guard === "object" ? status.ap_guard : {}).toSorted(([a], [b]) =>
    a.localeCompare(b),
  );

  return (
    <>
      <Section
        title="Status"
        action={
          <a className="text-link" {...go.link("diagnostics", online ? edgeId : "core", online ? "" : edgeId)}>
            View logs <ArrowUpRight size={14} />
          </a>
        }
      >
        <FactList
          rows={[
            { label: "Gateway ID", value: escapeControl(edgeId) },
            { label: "Running release", value: rel.running ? escapeControl(rel.running) : "—" },
            { label: "Offered release", value: rel.offered ? escapeControl(rel.offered) : "—" },
            { label: "Config", value: status.config ? escapeControl(status.config.slice(0, 16)) : "—" },
            { label: "Activation", value: activation?.state ? escapeControl(activation.state) : "—" },
          ]}
        />
      </Section>

      {failure && <EdgeActivationFailureSection failure={failure} go={go} />}

      {externalHealth.length > 0 && (
        <Section title="Guard health">
          <FactList
            rows={externalHealth.map((entry): FactRow => {
              const name = entry.name ? escapeControl(entry.name) : "unknown";
              const statusWord = entry.status ? escapeControl(entry.status) : "unknown";
              const version = entry.version ? ` v${escapeControl(entry.version)}` : "";
              const summary = entry.summary ? ` — ${escapeControl(entry.summary)}` : "";
              return {
                label: name,
                value: (
                  <>
                    <State tone={externalHealthTone(entry.status)}>{statusWord}</State>
                    {version}
                    {summary}
                  </>
                ),
              };
            })}
          />
        </Section>
      )}

      {apGuards.length > 0 && (
        <Section title="AP guard rollout">
          <FactList
            rows={apGuards.map(([mac, result]): FactRow => {
              const stateWord = result.state ? escapeControl(result.state) : "unknown";
              const version = result.version ? ` v${escapeControl(result.version)}` : "";
              const error = result.error ? ` — ${escapeControl(result.error)}` : "";
              return {
                label: escapeControl(mac),
                value: (
                  <>
                    <State tone={apGuardTone(result.state)}>{stateWord}</State>
                    {version}
                    {error}
                  </>
                ),
              };
            })}
          />
        </Section>
      )}

      {conditions.length > 0 && (
        <Section title="Open conditions">
          {conditions.map((c) => {
            const words = conditionWords(c);
            return (
              <Note key={`${c.kind}:${c.key ?? ""}`} severity="warning" title={escapeControl(words.title)}>
                <p>{escapeControl(words.effect)}</p>
              </Note>
            );
          })}
        </Section>
      )}
    </>
  );
}

export function LiveEdgeInspector({
  edgeId,
  tab,
  setTab,
  range,
  onRangeChange,
  go,
  dismiss,
}: Readonly<{
  edgeId: string;
  tab: string;
  setTab: SelectTab;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
  dismiss: () => void;
}>) {
  const edgesQuery = useEdges();
  const statusQuery = useEdgeStatus(edgeId);
  const edge = edgesQuery.data?.find((e) => e.id === edgeId);
  const status = statusQuery.data;
  const conn = connectionWords(status?.online ?? edge?.status?.online, status?.last_seen ?? edge?.status?.last_seen);
  const online = status?.online ?? edge?.status?.online ?? false;
  const hasReported = Boolean(status?.last_seen ?? edge?.status?.last_seen ?? online);
  const displayName = escapeControl(edge?.name || status?.name || edgeId);

  const overviewContent = (
    <>
      <Identity icon={<Router size={22} />} title={displayName}>
        <State tone={connectionBadgeTone(conn.tone)}>{conn.word}</State>
        {status?.last_seen && <> · {relativeTime(status.last_seen)}</>}
      </Identity>

      {statusQuery.error && (
        <Note severity="critical" title="Could not load gateway status">
          <p>{errorMessage(statusQuery.error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={() => void statusQuery.refetch()}>
              Retry
            </button>
          </div>
        </Note>
      )}

      {statusQuery.isPending && !status && <p>Loading gateway status…</p>}

      {status && <EdgeStatusDetails edgeId={edgeId} online={online} status={status} go={go} />}

      <Section title="Diagnostics">
        <LinkRow
          go={go}
          page="diagnostics"
          id={online ? edgeId : "core"}
          search={online ? "" : edgeId}
          label={online ? "Open gateway logs" : "Search Core logs for this gateway"}
          meta="Diagnostics"
          icon={<ScrollText size={16} />}
        />
      </Section>

      <QuickActions>
        <UnavailableAction reason="Gateway configuration changes are not connected yet.">
          Edit gateway
        </UnavailableAction>
      </QuickActions>
    </>
  );

  return (
    <>
      <div className="panel-head">
        <strong>{displayName}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <Panels
          tab={tab}
          setTab={setTab}
          items={[
            { label: "Overview", content: overviewContent },
            {
              label: "Activity",
              content: (
                <LiveEdgeActivity
                  edgeId={edgeId}
                  edge={edge}
                  edgesLoading={edgesQuery.isPending}
                  edgesError={edgesQuery.error}
                  onRetryEdges={() => void edgesQuery.refetch()}
                  range={range}
                  onRangeChange={onRangeChange}
                  go={go}
                />
              ),
            },
            {
              label: "Performance",
              content: (
                <LiveEdgePerformance
                  edgeId={edgeId}
                  online={online}
                  hasReported={hasReported}
                  range={range}
                  onRangeChange={onRangeChange}
                />
              ),
            },
          ]}
        />
      </div>
    </>
  );
}

export function LiveBundlesPage({
  selectedId,
  rowLink,
  selectRow,
  search,
  onSearchChange,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
}>) {
  const bundlesQuery = useEntities("bundles");
  const statusesQuery = useBundleStatuses();
  const bundles = bundlesQuery.data ?? [];
  const statuses = new Map((statusesQuery.data ?? []).map((s) => [s.bundle, s]));
  const needle = search.trim().toLowerCase();
  const visible = needle
    ? bundles.filter((b) => {
        const id = b.id ?? "";
        const st = statuses.get(id);
        return [b.name, id, b.purpose, st?.status].some((v) => typeof v === "string" && v.toLowerCase().includes(needle));
      })
    : bundles;

  return (
    <>
      <div className="log-tools">
        <ListSearch
          label={"Search " + lowerLabel(pages.bundles)}
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
      </div>
      {bundlesQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load bundles">
            <p>{errorMessage(bundlesQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void bundlesQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}
      <div className="grid-scroll">
        <table aria-label="Bundles" className="grid bundles">
          <thead>
            <tr>
              <th>Bundle</th>
              <th>Purpose</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((b) => {
              const id = b.id ?? "";
              const st = statuses.get(id);
              return (
                <tr
                  key={id}
                  aria-selected={selectedId === id || undefined}
                  onClick={(event) => {
                    if (shouldSelectLiveRow(event)) selectRow(id);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(id)}>
                      <Layers size={16} />
                      <span>{escapeControl(b.name || id)}</span>
                    </a>
                  </td>
                  <td>{escapeControl(b.purpose ?? "block")}</td>
                  <td>{st ? escapeControl(st.status) : "—"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {bundlesQuery.isPending && <p className="log-empty">Loading bundles…</p>}
        {!bundlesQuery.isPending && !bundlesQuery.error && visible.length === 0 && (
          <p className="log-empty">{bundles.length > 0 ? "No matching bundles." : "No bundles configured."}</p>
        )}
      </div>
      <footer className="live-pager">
        <output>{liveListCount(visible.length, bundles.length, "bundle", "bundles")}</output>
      </footer>
    </>
  );
}

function BundleInspectorBody({
  bundleId,
  bundle,
  status,
  isPending,
  isError,
  error,
  onRetry,
}: Readonly<{
  bundleId: string;
  bundle: BundleDef | undefined;
  status: BundleStatus | undefined;
  isPending: boolean;
  isError: boolean;
  error: unknown;
  onRetry: () => void;
}>) {
  if (isPending) return <p>Loading bundle…</p>;
  if (isError && !bundle) {
    return (
      <Note severity="critical" title="Could not load bundle">
        <p>{errorMessage(error)}</p>
        <div className="live-banner-actions">
          <button type="button" className="action secondary" onClick={onRetry}>
            Retry
          </button>
        </div>
      </Note>
    );
  }
  if (!bundle) {
    return (
      <Note severity="warning" title="Bundle not found">
        <p>Core has no bundle named {escapeControl(bundleId)}.</p>
      </Note>
    );
  }
  return (
    <>
      {isError && (
        <Note
          severity="warning"
          title="Could not refresh bundle"
          action={
            <button type="button" className="text-link" onClick={onRetry}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(error)}</p>
        </Note>
      )}
      <Identity icon={<Layers size={22} />} title={`${bundlePurpose(bundle.purpose)} bundle`}>
        <span>{escapeControl(bundle.name || bundleId)}</span>
        {status && <> · {escapeControl(status.status)}</>}
      </Identity>
      <Section title="Bundle details">
        <FactList
          rows={[
            { label: "ID", value: escapeControl(bundleId) },
            { label: "Feeds", value: fmt(bundle.feeds?.length ?? 0) },
            { label: "Version", value: status?.head ? escapeControl(status.head.slice(0, 16)) : "—" },
            { label: "Last built", value: status?.built_at ? relativeTime(status.built_at) : "—" },
          ]}
        />
        {status?.error && (
          <Note severity="warning" title="Last build error">
            <p>{escapeControl(status.error)}</p>
          </Note>
        )}
      </Section>
      <QuickActions>
        <UnavailableAction reason="Bundle editing and builds are not connected yet.">Edit bundle</UnavailableAction>
      </QuickActions>
    </>
  );
}

export function LiveBundleInspector({ bundleId, dismiss }: Readonly<{ bundleId: string; dismiss: () => void }>) {
  const bundlesQuery = useEntities("bundles");
  const statusesQuery = useBundleStatuses();
  const bundle = bundlesQuery.data?.find((b) => b.id === bundleId);
  const status = statusesQuery.data?.find((s) => s.bundle === bundleId);

  return (
    <>
      <div className="panel-head">
        <strong>{escapeControl(bundle?.name || bundleId)}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <div className="tab-body">
          <BundleInspectorBody
            bundleId={bundleId}
            bundle={bundle}
            status={status}
            isPending={bundlesQuery.isPending}
            isError={bundlesQuery.isError}
            error={bundlesQuery.error}
            onRetry={() => void bundlesQuery.refetch()}
          />
        </div>
      </div>
    </>
  );
}

export function LiveLookupsPage({
  selectedId,
  rowLink,
  selectRow,
  search,
  onSearchChange,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
}>) {
  const providersQuery = useEntities("lookup-providers");
  const providers = providersQuery.data ?? [];
  const needle = search.trim().toLowerCase();
  const visible = needle
    ? providers.filter((p) =>
        [p.name, p.id, p.module, p.category].some((v) => typeof v === "string" && v.toLowerCase().includes(needle)),
      )
    : providers;

  return (
    <>
      <div className="log-tools">
        <ListSearch
          label={"Search " + lowerLabel(pages.lookups)}
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
      </div>
      {providersQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load lookup providers">
            <p>{errorMessage(providersQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void providersQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}
      <div className="grid-scroll">
        <table aria-label="Lookup providers" className="grid lookups">
          <thead>
            <tr>
              <th>Provider</th>
              <th>Module</th>
              <th>Category</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((p) => {
              const id = p.id ?? "";
              return (
                <tr
                  key={id}
                  aria-selected={selectedId === id || undefined}
                  onClick={(event) => {
                    if (shouldSelectLiveRow(event)) selectRow(id);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(id)}>
                      <Radar size={16} />
                      <span>{escapeControl(p.name || id)}</span>
                    </a>
                  </td>
                  <td>{escapeControl(p.module ?? "—")}</td>
                  <td>{escapeControl(p.category ?? "—")}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {providersQuery.isPending && <p className="log-empty">Loading lookup providers…</p>}
        {!providersQuery.isPending && !providersQuery.error && visible.length === 0 && (
          <p className="log-empty">
            {providers.length > 0 ? "No matching lookup providers." : "No lookup providers configured."}
          </p>
        )}
      </div>
      <footer className="live-pager">
        <output>{liveListCount(visible.length, providers.length, "provider", "providers")}</output>
      </footer>
    </>
  );
}

export function LiveLookupInspector({ providerId, dismiss }: Readonly<{ providerId: string; dismiss: () => void }>) {
  const providersQuery = useEntities("lookup-providers");
  const provider = providersQuery.data?.find((p) => p.id === providerId);

  function renderBody() {
    if (providersQuery.isPending) return <p>Loading lookup provider…</p>;
    if (providersQuery.isError && !provider) {
      return (
        <Note severity="critical" title="Could not load lookup provider">
          <p>{errorMessage(providersQuery.error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={() => void providersQuery.refetch()}>
              Retry
            </button>
          </div>
        </Note>
      );
    }
    if (!provider) {
      return (
        <Note severity="warning" title="Lookup provider not found">
          <p>Core has no lookup provider named {escapeControl(providerId)}.</p>
        </Note>
      );
    }
    return (
      <>
        {providersQuery.isError && (
          <Note
            severity="warning"
            title="Could not refresh lookup provider"
            action={
              <button type="button" className="text-link" onClick={() => void providersQuery.refetch()}>
                Retry
              </button>
            }
          >
            <p>{errorMessage(providersQuery.error)}</p>
          </Note>
        )}
        <Identity icon={<Radar size={22} />} title={escapeControl(provider.name || providerId)}>
          <span>{escapeControl(provider.module ?? "—")}</span>
        </Identity>
        <Section title="Provider details">
          <FactList
            rows={[
              { label: "ID", value: escapeControl(providerId) },
              { label: "Module", value: escapeControl(provider.module ?? "—") },
              { label: "Category", value: escapeControl(provider.category ?? "—") },
            ]}
          />
        </Section>
        <QuickActions>
          <UnavailableAction reason="Lookup provider editing is not connected yet.">
            Edit lookup provider
          </UnavailableAction>
        </QuickActions>
      </>
    );
  }

  return (
    <>
      <div className="panel-head">
        <strong>{escapeControl(provider?.name || providerId)}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <div className="tab-body">{renderBody()}</div>
      </div>
    </>
  );
}

export function UnavailablePage({ page, go }: Readonly<{ page: Page; go: Go }>) {
  return (
    <div className="live-scroll">
      <div className="unavailable-page">
        <h2>{pages[page]} is not connected yet</h2>
        <p>
          This section of the redesigned console is not wired to live Picket Core data yet. No demo or sample records
          are shown here.
        </p>
        <div className="row">
          <a className="action secondary" {...go.link("overview")}>
            Back to Overview
          </a>
          <a className="action secondary" {...go.link("alerts")}>
            Open Alerts
          </a>
          <a className="action secondary" {...go.link("diagnostics", "core")}>
            Core Diagnostics
          </a>
          <a className="action secondary" {...go.link("admin")}>
            Administration
          </a>
        </div>
      </div>
    </div>
  );
}

export function NotFoundPage({ path, go }: Readonly<{ path: string; go: Go }>) {
  return (
    <div className="live-scroll">
      <div className="unavailable-page">
        <h2>Unknown route</h2>
        <p>
          No live console screen matches <code>{escapeControl(path)}</code>.
        </p>
        <div className="row">
          <a className="action primary" {...go.link("overview")}>
            Go to Overview
          </a>
        </div>
      </div>
    </div>
  );
}
