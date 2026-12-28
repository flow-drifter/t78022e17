import { errorMessage } from "@/api/errors";
import { useEntities } from "@/api/queries/entities";
import { useBundleDetail, useBundleStatuses } from "@/api/queries/lists";
import type { BundleDetail } from "@/api/types";
import { BUNDLE_PURPOSE } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { CopyValue } from "../../console/copy";
import { icons } from "../../console/icons";
import { Choice, Note } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { resolveListDownloadUrl, unavailableDownloadsMessage } from "./download-url";
import { Loading } from "./loading";
import { useLiveSession } from "./provider";

function OriginalSignaturesSection({
  detail,
  detailPending,
  detailError,
  rulesUrl,
}: Readonly<{
  detail: BundleDetail | undefined;
  detailPending: boolean;
  detailError: unknown;
  rulesUrl: string | null;
}>) {
  if (detailPending && !detail) {
    return <Loading>Loading original Suricata signatures…</Loading>;
  }
  if (detailError && !detail) return null;
  if (rulesUrl) {
    return (
      <div className="suricata-download subscription">
        <strong>Original Suricata signatures (.rules)</strong>
        <p>
          Rules supplied directly by this bundle’s Suricata feeds
          {detail ? ` (${fmt(detail.compiled_totals.suricata_signatures)} active)` : ""}.
        </p>
        <CopyValue key={rulesUrl} value={rulesUrl} label="Copy Suricata rules URL" />
      </div>
    );
  }
  if (detail?.rules_file) {
    return (
      <div className="suricata-download">
        <strong>Original Suricata signatures (.rules)</strong>
        <p>{unavailableDownloadsMessage("copy original Suricata rules links")}</p>
      </div>
    );
  }
  return <p>No original Suricata signatures are published for this bundle yet.</p>;
}

export function LiveIdsPage({ selectedId, go }: Readonly<{ selectedId?: string; go: Go }>) {
  const { identity } = useLiveSession();
  const bundlesQuery = useEntities("bundles");
  const statusesQuery = useBundleStatuses();

  const statusesById = new Map((statusesQuery.data ?? []).map((s) => [s.bundle, s]));
  const eligible = (bundlesQuery.data ?? []).filter((b) => {
    if (b.purpose === "ids") return true;
    // Without the statuses a link still opens its bundle.
    if (!statusesQuery.data) return b.id === selectedId;
    return Boolean(b.id && statusesById.get(b.id)?.rules_file);
  });

  const selected = selectedId ? eligible.find((b) => b.id === selectedId) : eligible[0];
  const detailQuery = useBundleDetail(selected?.id);
  const detail = detailQuery.data;
  const rulesUrl = resolveListDownloadUrl(identity, detail?.rules_file);
  const allRulesUrl = resolveListDownloadUrl(identity, identity?.suricata_rules);

  return (
    <div className="live-scroll">
      <div className="browser-integration">
        <section>
          <h2>
            <icons.ids /> Suricata rules
          </h2>
          {bundlesQuery.error && (
            <Note
              severity="critical"
              title={bundlesQuery.data ? "Could not refresh bundles" : "Could not load bundles"}
              action={
                <button type="button" className="text-link" onClick={() => void bundlesQuery.refetch()}>
                  Retry
                </button>
              }
            >
              <p>{errorMessage(bundlesQuery.error)}</p>
            </Note>
          )}
          {statusesQuery.error && (
            <Note
              severity="warning"
              title="Could not load bundle statuses"
              action={
                <button type="button" className="text-link" onClick={() => void statusesQuery.refetch()}>
                  Retry
                </button>
              }
            >
              <p>{errorMessage(statusesQuery.error)}</p>
            </Note>
          )}
          {detailQuery.error && (
            <Note
              severity="warning"
              title={detail ? "Could not refresh bundle details" : "Could not load bundle details"}
              action={
                <button type="button" className="text-link" onClick={() => void detailQuery.refetch()}>
                  Retry
                </button>
              }
            >
              <p>{errorMessage(detailQuery.error)}</p>
            </Note>
          )}
          {(bundlesQuery.isPending || statusesQuery.isPending) && <Loading>Loading bundles…</Loading>}
          {bundlesQuery.data && !statusesQuery.isPending && eligible.length > 0 && (
            <>
              <div className="browser-controls">
                <Choice
                  label="Bundle"
                  value={selected?.id ?? ""}
                  inherited="Select a bundle"
                  options={eligible.map((b) => ({
                    value: b.id ?? "",
                    label: `${escapeControl(b.name || b.id || "")} · ${BUNDLE_PURPOSE[b.purpose ?? "block"]?.label ?? (b.purpose ?? "Block")}`,
                  }))}
                  onChange={(next) => go("ids", next)}
                />
              </div>
              {allRulesUrl && (statusesQuery.data ?? []).some((s) => s.rules_file) && (
                <div className="suricata-download subscription">
                  <strong>Original signatures of every feed (.rules)</strong>
                  <p>
                    For a Suricata sensor: add this address to suricata-update. It has the signatures of all Suricata
                    feeds, whatever bundle they are in, since some depend on others.
                  </p>
                  <CopyValue key={allRulesUrl} value={allRulesUrl} label="Copy URL of all Suricata rules" />
                </div>
              )}
              {selected && (
                <OriginalSignaturesSection
                  detail={detail}
                  detailPending={detailQuery.isPending}
                  detailError={detailQuery.error}
                  rulesUrl={rulesUrl}
                />
              )}
              {!selected && <p>This bundle is unavailable. Select another bundle.</p>}
            </>
          )}
          {bundlesQuery.data && statusesQuery.data && eligible.length === 0 && (
            <p>Add a Suricata feed to a bundle to publish its rules file.</p>
          )}
        </section>
      </div>
    </div>
  );
}
