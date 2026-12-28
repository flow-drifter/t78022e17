import type {
  BundleDef,
  FeedDef,
  PendingFeed,
  ReviewAction,
  ReviewResult,
} from "@/api/types";
import { ApiError, errorMessage } from "@/api/errors";
import { useReviewProviderDiscoveries } from "@/api/queries/lists";
import { escapeControl } from "@/lib/text";
import { Choice, Note, Section, State } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { relativeTime } from "../../console/time";
import { Loading } from "./loading";
import { bundleAcceptsFormat } from "./download-url";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

export type DiscoveryReviewChoice = "keep" | "add_to_bundle" | "disable" | "delete";

export interface DiscoveryReviewState {
  selected: Set<string>;
  action: DiscoveryReviewChoice;
  targetBundle: string;
  deleteConfirmed: boolean;
  error: string;
  failures: ReviewResult[];
}

export function initialDiscoveryReviewState(): DiscoveryReviewState {
  return {
    selected: new Set(),
    action: "keep",
    targetBundle: "",
    deleteConfirmed: false,
    error: "",
    failures: [],
  };
}

function reviewSuccessNotice(
  action: DiscoveryReviewChoice,
  count: number,
  bundleLabel: string,
): string {
  const noun = count === 1 ? "feed" : "feeds";
  if (action === "keep") return `Kept ${fmt(count)} ${noun} outside bundles`;
  if (action === "disable") return `Disabled ${fmt(count)} ${noun}`;
  if (action === "delete") return `Deleted ${fmt(count)} ${noun}`;
  return `Added ${fmt(count)} ${noun} to ${bundleLabel}`;
}

function reviewFailureMessage(succeeded: number, failedCount: number): string {
  if (succeeded > 0) {
    const noun = succeeded === 1 ? "feed" : "feeds";
    return `${fmt(succeeded)} ${noun} reviewed; ${fmt(failedCount)} failed and remain selected for retry.`;
  }
  const noun = failedCount === 1 ? "feed" : "feeds";
  return `${fmt(failedCount)} ${noun} failed review and remain selected for retry.`;
}

function reviewSubmitLabel(pending: boolean, action: DiscoveryReviewChoice, selectedCount: number): string {
  if (pending) return "Applying review…";
  if (action === "delete") {
    const noun = selectedCount === 1 ? "feed" : "feeds";
    return `Delete ${fmt(selectedCount)} discovered ${noun}`;
  }
  return "Apply review";
}

export function ProviderDiscoveryReviewSection({
  providerId,
  pending,
  loading,
  error,
  onRetry,
  feeds,
  bundles,
  go,
  writesBlocked,
  sourceVersion,
  onSourceConflict,
  state,
  onStateChange,
}: Readonly<{
  providerId: string;
  pending: readonly PendingFeed[];
  loading: boolean;
  error: unknown;
  onRetry: () => void;
  feeds: readonly FeedDef[];
  bundles: readonly BundleDef[];
  go: Go;
  writesBlocked: boolean;
  sourceVersion?: string | null;
  onSourceConflict?: () => void;
  state: DiscoveryReviewState;
  onStateChange: (updater: (prev: DiscoveryReviewState) => DiscoveryReviewState) => void;
}>) {
  const { notify } = useLiveSession();
  const reviewMutation = useReviewProviderDiscoveries();

  const selectedPending = pending.filter((p) => state.selected.has(p.feed));
  const reopenedCount = pending.filter((p) => p.reopened).length;

  const formatForPending = (item: PendingFeed) =>
    feeds.find((f) => f.id === item.feed)?.format ?? null;

  const compatibleBundles = bundles.filter(
    (b) =>
      !b.trial_profile &&
      selectedPending.every((item) => bundleAcceptsFormat(b.purpose, formatForPending(item))),
  );
  const validBundle =
    state.targetBundle && compatibleBundles.some((b) => b.id === state.targetBundle)
      ? state.targetBundle
      : "";
  const validBundleName =
    compatibleBundles.find((b) => b.id === validBundle)?.name || validBundle;

  function toggleFeed(feedId: string) {
    onStateChange((prev) => {
      const next = new Set(prev.selected);
      if (next.has(feedId)) next.delete(feedId);
      else next.add(feedId);
      return { ...prev, selected: next, deleteConfirmed: false, error: "" };
    });
  }

  function selectAll() {
    onStateChange((prev) => ({
      ...prev,
      selected: new Set(pending.map((p) => p.feed)),
      deleteConfirmed: false,
      error: "",
    }));
  }

  function clearSelection() {
    onStateChange((prev) => ({
      ...prev,
      selected: new Set(),
      deleteConfirmed: false,
      error: "",
      failures: [],
    }));
  }

  async function handleSubmitReview() {
    if (writesBlocked || selectedPending.length === 0) return;
    if (state.action === "add_to_bundle" && !validBundle) return;
    if (state.action === "delete" && !state.deleteConfirmed) return;

    const actionPayload: ReviewAction =
      state.action === "add_to_bundle" ? { add_to_bundle: validBundle } : state.action;
    const targetIds = selectedPending.map((p) => p.feed);

    onStateChange((prev) => ({ ...prev, error: "", failures: [] }));
    try {
      const result = await reviewMutation.mutateAsync({
        id: providerId,
        body: {
          feeds: targetIds,
          action: actionPayload,
          ...(sourceVersion ? { source_version: sourceVersion } : {}),
        },
      });
      const failed = result.results.filter((r) => !r.ok);
      const succeeded = result.results.length - failed.length;
      // A feed ticked while the review ran stays ticked.
      const withoutReviewed = (selected: ReadonlySet<string>) =>
        [...selected].filter((feed) => !targetIds.includes(feed));
      if (failed.length > 0) {
        onStateChange((prev) => ({
          ...prev,
          selected: new Set([...withoutReviewed(prev.selected), ...failed.map((r) => r.feed)]),
          deleteConfirmed: false,
          failures: failed,
          error: reviewFailureMessage(succeeded, failed.length),
        }));
      } else {
        onStateChange((prev) => ({
          ...prev,
          selected: new Set(withoutReviewed(prev.selected)),
          deleteConfirmed: false,
          error: "",
          failures: [],
        }));
        notify(reviewSuccessNotice(state.action, succeeded || targetIds.length, validBundleName));
      }
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && e.code === "source_changed" && onSourceConflict) {
        onSourceConflict();
        return;
      }
      onStateChange((prev) => ({ ...prev, error: mapWriteError(e).message }));
    }
  }

  const submitDisabled =
    writesBlocked ||
    reviewMutation.isPending ||
    selectedPending.length === 0 ||
    (state.action === "add_to_bundle" && !validBundle) ||
    (state.action === "delete" && !state.deleteConfirmed);

  return (
    <Section title={`Discovered feeds awaiting review (${fmt(pending.length)})`}>
      {error ? (
        <Note
          severity="warning"
          title="Could not load pending discoveries"
          action={
            <button type="button" className="text-link" onClick={onRetry}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(error)}</p>
        </Note>
      ) : null}
      {loading && <Loading>Loading discovered feeds…</Loading>}
      {!loading && !error && pending.length === 0 && (
        <p className="muted">No discovered feeds are awaiting review.</p>
      )}
      {pending.length > 0 && (
        <>
          <p className="under">
            Enabled provider feeds outside any bundle wait here until you keep them, add them to a bundle, disable
            them, or delete them.
            {reopenedCount > 0 ? ` ${fmt(reopenedCount)} reopened after an earlier review.` : ""}
          </p>
          <div className="row">
            <span>{fmt(selectedPending.length)} selected for review</span>
            <span>
              <button
                type="button"
                className="text-link"
                disabled={selectedPending.length === pending.length}
                onClick={selectAll}
              >
                Select all pending
              </button>
              {selectedPending.length > 0 && (
                <>
                  {" · "}
                  <button type="button" className="text-link" onClick={clearSelection}>
                    Clear review selection
                  </button>
                </>
              )}
            </span>
          </div>
          <div className="check-history">
            <ol>
              {pending.map((item) => {
                const checked = state.selected.has(item.feed);
                const label = item.name || item.feed;
                return (
                  <li key={item.feed}>
                    <div className="row">
                      <label className="checkbox-row">
                        <input
                          type="checkbox"
                          aria-label={`Select discovered feed ${label}`}
                          checked={checked}
                          onChange={() => toggleFeed(item.feed)}
                        />
                        <span>
                          <a className="text-link" {...go.link("feeds", item.feed)}>
                            {escapeControl(label)}
                          </a>
                          {item.file && (
                            <>
                              {" · "}
                              <code>{escapeControl(item.file)}</code>
                            </>
                          )}
                        </span>
                      </label>
                      <span>
                        <State tone={item.reopened ? "amber" : "blue"}>
                          {item.reopened ? "Reopened" : "Pending review"}
                        </State>
                        {item.alert != null && (
                          <>
                            {" "}
                            <a className="text-link" {...go.link("alerts", String(item.alert))}>
                              Alert #{item.alert}
                            </a>
                          </>
                        )}
                      </span>
                    </div>
                    {item.discovered_at && (
                      <div className="under">
                        Discovered {relativeTime(item.discovered_at, undefined, { inline: true })}
                      </div>
                    )}
                  </li>
                );
              })}
            </ol>
          </div>

          <div className="file-selection">
            <Choice
              label="Review outcome"
              value={state.action}
              options={[
                { value: "keep", label: "Keep outside bundles" },
                { value: "add_to_bundle", label: "Add to bundle" },
                { value: "disable", label: "Disable feeds" },
                { value: "delete", label: "Delete feeds and exclude files" },
              ]}
              onChange={(v) =>
                onStateChange((prev) => ({
                  ...prev,
                  action: v as DiscoveryReviewChoice,
                  deleteConfirmed: false,
                  error: "",
                }))
              }
            />

            {state.action === "add_to_bundle" && (
              <Choice
                label="Review target bundle"
                value={validBundle}
                inherited="Select a bundle…"
                options={compatibleBundles.map((b) => ({
                  value: b.id ?? "",
                  label: escapeControl(b.name || b.id || ""),
                }))}
                onChange={(val) =>
                  onStateChange((prev) => ({ ...prev, targetBundle: val, error: "" }))
                }
              />
            )}

            {state.action === "delete" && selectedPending.length > 0 && (
              <>
                <Note severity="warning" title="Confirm deleting discovered feeds">
                  <p>
                    Delete {fmt(selectedPending.length)}{" "}
                    {selectedPending.length === 1 ? "discovered feed" : "discovered feeds"} (
                    {selectedPending.map((p) => escapeControl(p.name || p.feed)).join(", ")}) and exclude{" "}
                    {selectedPending.length === 1 ? "its file" : "their files"} from future discovery.
                  </p>
                </Note>
                <label className="field checkbox-row">
                  <input
                    type="checkbox"
                    checked={state.deleteConfirmed}
                    onChange={(e) =>
                      onStateChange((prev) => ({ ...prev, deleteConfirmed: e.target.checked }))
                    }
                  />
                  <span>
                    Confirm deleting {fmt(selectedPending.length)} discovered{" "}
                    {selectedPending.length === 1 ? "feed" : "feeds"}
                  </span>
                </label>
              </>
            )}

            {state.error && (
              <Note severity="warning" title="Discovery review error">
                <p>{state.error}</p>
                {state.failures.length > 0 && (
                  <ul>
                    {state.failures.map((f) => (
                      <li key={f.feed}>
                        <code>{escapeControl(f.feed)}</code>:{" "}
                        {escapeControl(f.message ?? f.code ?? "review failed")}
                      </li>
                    ))}
                  </ul>
                )}
              </Note>
            )}

            <button
              type="button"
              className={state.action === "delete" ? "action secondary danger" : "action primary"}
              disabled={submitDisabled}
              onClick={() => void handleSubmitReview()}
            >
              {reviewSubmitLabel(reviewMutation.isPending, state.action, selectedPending.length)}
            </button>
          </div>
        </>
      )}
    </Section>
  );
}
