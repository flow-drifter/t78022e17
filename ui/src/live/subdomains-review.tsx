import { useEffect, useRef, useState } from "react";
import { Dialog } from "@base-ui/react/dialog";
import { onSubdomainsReview, type SubdomainsReview, type WidePlace } from "@/api/subdomains-review";
import { allRulesOf } from "@/lib/feed-formats";
import { escapeControl } from "@/lib/text";
import { useEntities } from "@/api/queries/entities";
import { fmt } from "../../console/routes";
import { useLiveSession } from "./provider";

function placeText(place: WidePlace, name: (kind: "bundles" | "providers" | "profiles", id: string) => string): string {
  const bundle = name("bundles", place.bundle);
  if (place.role === "allow") return `Allowed by bundle ${bundle}`;
  const where = place.profile ? ` for profile ${name("profiles", place.profile)}` : "";
  return `Not looked up by ${name("providers", place.provider)}${where} (excludes bundle ${bundle})`;
}

type WideFeed = SubdomainsReview["feeds"][number];

function sampleText(count: number, what: string, sample: string | undefined): string {
  const text = `${fmt(count)} ${what}`;
  if (!sample) return text;
  const name = escapeControl(sample);
  return `${text}, such as ${name} with anything.${name}`;
}

/** What each of the feed's options makes cover subdomains. */
function reachTexts({ options, names, all_rules: all }: WideFeed): string[] {
  if (!names && !all) return ["Its list has not been read yet."];
  const texts = [];
  if (options.includes("domains_as") && names) texts.push(sampleText(names.names, "names", names.samples[0]));
  const on = { all_as_dns: options.includes("all_as_dns"), important_all_as_dns: options.includes("important_all_as_dns") };
  for (const [option, what] of [["all_as_dns", "$all, $document and $popup rules"], ["important_all_as_dns", "$all, $document and $popup rules with $important"]] as const) {
    if (!on[option] || !all) continue;
    const { count, samples } = allRulesOf(all, option, on);
    texts.push(sampleText(count, what, samples[0]));
  }
  return texts;
}

/**
 * Asks before a save lets the subdomains of a feed's names through: one dialog for every form whose
 * save can put a feed in an allow bundle or a lookup exclusion. It goes with the session, which
 * cancels the save that waits: once that has ended, the save would be refused.
 */
export function SubdomainsReviewDialog() {
  return useLiveSession().signedIn ? <ReviewDialog /> : null;
}

function ReviewDialog() {
  const [review, setReview] = useState<(SubdomainsReview & { again: boolean }) | null>(null);
  const answer = useRef<((accepted: boolean) => void) | null>(null);
  const open = review !== null;
  const feeds = useEntities("feeds", { enabled: open }).data;
  const bundles = useEntities("bundles", { enabled: open }).data;
  const providers = useEntities("lookup-providers", { enabled: open }).data;
  const profiles = useEntities("profiles", { enabled: open }).data;

  useEffect(
    () =>
      onSubdomainsReview((next, again) => {
        answer.current?.(false);
        setReview({ ...next, again });
        return new Promise((resolve) => {
          answer.current = resolve;
        });
      }),
    [],
  );
  // A save that waits when the console goes away or the session ends is not accepted.
  useEffect(() => () => answer.current?.(false), []);

  function finish(accepted: boolean) {
    answer.current?.(accepted);
    answer.current = null;
    setReview(null);
  }

  const options = new Set(review?.feeds.flatMap((f) => f.options));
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
            {review?.again && <p>What this save lets through changed since you accepted it. Nothing is saved yet.</p>}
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
                  {reachTexts(f).map((text) => (
                    <small key={text}>{text}</small>
                  ))}
                </li>
              ))}
            </ul>
            {review && review.total > review.feeds.length && <p>And {fmt(review.total - review.feeds.length)} more.</p>}
            {options.has("domains_as") && (
              <p className="under">To match only the listed names, cancel and set the feed&apos;s domain matching to the name itself.</p>
            )}
            {(options.has("all_as_dns") || options.has("important_all_as_dns")) && (
              <p className="under">To leave $all, $document and $popup rules to browsers, cancel and turn off blocking them in DNS in the feed&apos;s settings.</p>
            )}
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
