import { Layers, X } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { useEntities } from "@/api/queries/entities";
import { useBundleStatuses } from "@/api/queries/lists";
import type { BundleDef, BundleStatus } from "@/api/types";
import { escapeControl } from "@/lib/text";
import {
  FactList,
  Identity,
  ListSearch,
  Note,
  QuickActions,
  Section,
  UnavailableAction,
} from "../../console/primitives";
import { bundlePurpose, fmt, lowerLabel, pages, type Go, type LinkProps, type Page } from "../../console/routes";
import { relativeTime } from "../../console/time";
import { liveListCount, shouldSelectLiveRow } from "./helpers";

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
        <output>{liveListCount(visible.length, bundles.length, "bundle", "bundles", " (read-only)")}</output>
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
