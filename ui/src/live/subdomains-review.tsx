import { useEffect, useRef, useState } from "react";
import { Dialog } from "@base-ui/react/dialog";
import { onSubdomainsReview, type SubdomainsReview, type WidePlace } from "@/api/subdomains-review";
import { escapeControl } from "@/lib/text";
import { useEntities } from "@/api/queries/entities";
import { fmt } from "../../console/routes";

function placeText(place: WidePlace, name: (kind: "bundles" | "providers" | "profiles", id: string) => string): string {
  const bundle = name("bundles", place.bundle);
  if (place.role === "allow") return `Allowed by bundle ${bundle}`;
  const where = place.profile ? ` for profile ${name("profiles", place.profile)}` : "";
  return `Not looked up by ${name("providers", place.provider)}${where} (excludes bundle ${bundle})`;
}

function namesText(names: SubdomainsReview["feeds"][number]["names"]) {
  if (!names) return "Its list has not been read yet.";
  const count = `${fmt(names.names)} names`;
  if (!names.samples[0]) return count;
  const sample = escapeControl(names.samples[0]);
  return `${count}, such as ${sample} with anything.${sample}`;
}

/**
 * Asks before a save lets the subdomains of a feed's names through: one dialog for every form whose
 * save can put a feed in an allow bundle or a lookup exclusion.
 */
export function SubdomainsReviewDialog() {
  const [review, setReview] = useState<SubdomainsReview | null>(null);
  const answer = useRef<((accepted: boolean) => void) | null>(null);
  const open = review !== null;
  const feeds = useEntities("feeds", { enabled: open }).data;
  const bundles = useEntities("bundles", { enabled: open }).data;
  const providers = useEntities("lookup-providers", { enabled: open }).data;
  const profiles = useEntities("profiles", { enabled: open }).data;

  useEffect(
    () =>
      onSubdomainsReview((next) => {
        answer.current?.(false);
        setReview(next);
        return new Promise((resolve) => {
          answer.current = resolve;
        });
      }),
    [],
  );
  // A save that waits when the console goes away is not accepted.
  useEffect(() => () => answer.current?.(false), []);

  function finish(accepted: boolean) {
    answer.current?.(accepted);
    answer.current = null;
    setReview(null);
  }

  const lists = { bundles, providers, profiles };
  const name = (kind: keyof typeof lists, id: string) => escapeControl(lists[kind]?.find((x) => x.id === id)?.name ?? id);

  return (
    <Dialog.Root
      open={open}
      onOpenChange={(next) => {
        if (!next) finish(false);
      }}
    >
      <Dialog.Portal>
        <Dialog.Backdrop forceRender className="scrim nested-create-scrim" />
        <Dialog.Popup className="popup nested-create-dialog">
          <div className="panel-head">
            <Dialog.Title>Let subdomains through?</Dialog.Title>
          </div>
          <div className="nested-create-body">
            <p>
              {review?.total === 1 ? "This feed matches" : `These ${fmt(review?.total ?? 0)} feeds match`} each listed name and
              everything under it. Here that allows names, or skips a check of them, that the list never gave.
            </p>
            <ul className="sample-list">
              {review?.feeds.map((f) => (
                <li key={f.feed}>
                  <strong>{escapeControl(feeds?.find((x) => x.id === f.feed)?.name ?? f.feed)}</strong>
                  {f.places.map((p) => (
                    <span key={JSON.stringify(p)} className="sample-meta">
                      {placeText(p, name)}
                    </span>
                  ))}
                  <small>
                    {namesText(f.names)}
                  </small>
                </li>
              ))}
            </ul>
            {review && review.total > review.feeds.length && <p>And {fmt(review.total - review.feeds.length)} more.</p>}
            <p className="under">To match only the listed names, cancel and set the feed&apos;s domain matching to the name itself.</p>
            <div className="live-conflict-actions">
              <button type="button" className="action secondary" onClick={() => finish(false)}>
                Cancel
              </button>
              <button type="button" className="action primary" onClick={() => finish(true)}>
                Accept and save
              </button>
            </div>
          </div>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
