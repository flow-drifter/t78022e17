import { useState } from "react";
import { EyeOff } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { useEntities } from "@/api/queries/entities";
import { useAppendFeedLines, useIgnorePreview, type IgnoreTarget } from "@/api/queries/lists";
import type { IgnorePreview } from "@/api/types";
import { withComment } from "@/features/bundles/rule-comment";
import { escapeControl } from "@/lib/text";
import { IgnoreCard, ignoreRefusal } from "../../console/ignore-card";
import { Note, PanelAction, UnavailableAction } from "../../console/primitives";
import { nameIn } from "./entity-name";
import { Loading } from "./loading";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

/** Leaves a provider's rule out of the block bundles, by an entry of their ignore bundle. */
export function LiveIgnoreRule({
  compact,
  ...target
}: Readonly<
  IgnoreTarget & {
    /** Beside a record, where the actions are links. */
    compact?: boolean;
  }
>) {
  const { notify } = useLiveSession();
  const preview = useIgnorePreview(target);
  const feeds = useEntities("feeds").data;
  const bundles = useEntities("bundles").data;
  const append = useAppendFeedLines();
  const [opened, setOpened] = useState(false);
  const [comment, setComment] = useState("");

  const feedName = (id: string) => escapeControl(nameIn(feeds, id));
  const { data, error, fetchStatus } = preview;
  const failed = error ? `Could not check this rule: ${escapeControl(errorMessage(error))}` : undefined;
  const unavailable = data
    ? ignoreRefusal(data, feedName(target.feed), target.bundle && escapeControl(nameIn(bundles, target.bundle)))
    : (failed ?? "Checking this rule…");
  // What was found before may not hold any more: the entry could be a block where its feed is now.
  const problem = failed ?? unavailable;

  if (unavailable && !opened) {
    return (
      <UnavailableAction reason={unavailable} compact={compact}>
        {!compact && <EyeOff />}
        {compact ? "Ignore this rule…" : "Ignore this rule"}
      </UnavailableAction>
    );
  }

  async function save({ save_to, entry }: IgnorePreview) {
    if (!save_to || !entry) return;
    try {
      const saved = await append.mutateAsync({ id: save_to, lines: [withComment(entry, comment)] });
      notify(saved.changed ? `Rule ignored in ${nameIn(feeds, save_to)}` : `Already present in ${nameIn(feeds, save_to)}`);
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <PanelAction
      label={compact ? "Ignore this rule…" : "Ignore this rule"}
      hint="Leave this rule out of the block bundles, as if its list didn't have it."
      compact={compact}
      icon={compact ? undefined : <EyeOff />}
      title="Ignore this rule"
      submit="Ignore rule"
      submitDisabled={!data || fetchStatus !== "idle" || Boolean(problem) || data.exists || append.isPending}
      unsaved={comment !== ""}
      onOpen={() => {
        setComment("");
        void preview.refetch();
      }}
      onOpenChange={setOpened}
      apply={async () => {
        if (data) await save(data);
      }}
    >
      {data && !problem && <IgnoreCard preview={data} feedName={feedName} comment={comment} onComment={setComment} />}
      {(data || failed) && problem && (
        <Note severity="warning" title="This rule can't be ignored now">
          <p>{problem}</p>
        </Note>
      )}
      {!data && !failed && <Loading layout="text">Checking this rule…</Loading>}
    </PanelAction>
  );
}
