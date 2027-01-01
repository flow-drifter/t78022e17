import { useEffect, useEffectEvent, useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { EyeOff } from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { useEntities } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import { useAppendFeedLines, useIgnorePreview, type IgnoreTarget } from "@/api/queries/lists";
import type { IgnorePreview, LogDetail } from "@/api/types";
import { withComment } from "@/features/bundles/rule-comment";
import { asReason } from "@/features/queries/reason";
import { escapeControl } from "@/lib/text";
import { IgnoreCard, ignoreRefusal } from "../../console/ignore-card";
import { Note, PanelAction, UnavailableAction } from "../../console/primitives";
import type { Go } from "../../console/routes";
import { nameIn } from "./entity-name";
import { Loading } from "./loading";
import { asResponseStage, stageQtype, stageValueType } from "./profile-check";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

function UnknownRule({ reason = "The rule that decided this query isn't known." }: Readonly<{ reason?: string }>) {
  return (
    <UnavailableAction reason={reason}>
      <EyeOff />
      Ignore this rule
    </UnavailableAction>
  );
}

/** Ignores the rule that decided a block, which may be written for a parent of the name or for a part of the answer. */
export function IgnoreDecidingRule({ detail, onHold, go }: Readonly<{ detail: LogDetail; onHold?: (hold: boolean) => void; go: Go }>) {
  const reason = asReason(detail.reason);
  if (detail.decision !== "block" || !reason?.bundle) return null;
  const { matches = [], self_check } = detail.attribution ?? {};
  // Without all its evidence, Core can find another rule than the edge did.
  const decisive = self_check === "mismatch" ? undefined : matches.find((m) => m.role === "decisive" && m.bundle === reason.bundle);
  if (!decisive) return <UnknownRule />;
  // A part of the answer, if it isn't the name itself.
  const stage = reason.value ? asResponseStage(reason.stage) : null;
  const name = (stage && reason.value) || detail.qname;
  return (
    <LiveIgnoreRule
      key={detail.id}
      feed={decisive.feed}
      rule={decisive.text}
      bundle={decisive.bundle}
      name={name}
      profile={detail.profile ?? undefined}
      qtype={stage ? stageQtype(stage, name, detail.qtype) : detail.qtype}
      answer={stage ? true : undefined}
      value_type={stage ? stageValueType(stage) : undefined}
      source_addr={detail.source_addr}
      onHold={onHold}
      go={go}
    />
  );
}

/** The same for an alert, by the query that it recorded. Its own details name other feeds too, or cut the rule. */
export function IgnoreRecordedRule({ record: latest, go }: Readonly<{ record: string | undefined; go: Go }>) {
  // Each new hit brings another query. It must not take the place of the one in an open dialog, or of what was saved.
  const [held, setHeld] = useState<string>();
  const record = held ?? latest;
  const query = useQuery({
    queryKey: qk.logRecord(record ?? ""),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/logs/{id}", { params: { path: { id: record ?? "" } }, signal })),
    enabled: Boolean(record),
    placeholderData: keepPreviousData,
    retry: false,
  });
  const detail = query.data;
  if (detail) return <IgnoreDecidingRule detail={detail} onHold={(hold) => setHeld(hold ? detail.id : undefined)} go={go} />;
  if (record && query.isPending) return <UnknownRule reason="Checking this rule…" />;
  const gone = query.error instanceof ApiError && query.error.status === 404;
  return <UnknownRule reason={query.error && !gone ? `Could not check this rule: ${escapeControl(errorMessage(query.error))}` : undefined} />;
}

/** Leaves a provider's rule out of the block bundles, by an entry of their ignore bundle. */
export function LiveIgnoreRule({
  compact,
  onHold,
  go,
  ...target
}: Readonly<
  IgnoreTarget & {
    go: Go;
    /** Whether the rule has to stay the one that it is: the dialog is open, or says what was saved. */
    onHold?: (hold: boolean) => void;
    /** Beside a record, where the actions are links. */
    compact?: boolean;
  }
>) {
  const { notify } = useLiveSession();
  const preview = useIgnorePreview(target);
  const feeds = useEntities("feeds").data;
  const bundles = useEntities("bundles").data;
  const profiles = useEntities("profiles").data;
  const append = useAppendFeedLines();
  const [opened, setOpened] = useState(false);
  const [comment, setComment] = useState("");
  const [saved, setSaved] = useState<{ entry: string; feed: string } | null>(null);

  const hold = opened || saved !== null;
  const tell = useEffectEvent((next: boolean) => onHold?.(next));
  useEffect(() => tell(hold), [hold]);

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
      const answer = await append.mutateAsync({ id: save_to, lines: [withComment(entry, comment)] });
      notify(answer.changed ? `Rule ignored in ${nameIn(feeds, save_to)}` : `Already present in ${nameIn(feeds, save_to)}`);
      setSaved({ entry, feed: save_to });
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <>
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
        {data && !problem && (
          <IgnoreCard
            preview={data}
            feedName={feedName}
            bundleName={(id) => escapeControl(nameIn(bundles, id))}
            profileName={(id) => escapeControl(nameIn(profiles, id))}
            comment={comment}
            onComment={setComment}
          />
        )}
        {(data || failed) && problem && (
          <Note severity="warning" title="This rule can't be ignored now">
            <p>{problem}</p>
          </Note>
        )}
        {!data && !failed && <Loading layout="text">Checking this rule…</Loading>}
      </PanelAction>
      {saved && (
        <output className="action-done">
          <code>{escapeControl(saved.entry)}</code> is in{" "}
          <a className="text-link" {...go.link("feeds", saved.feed, undefined, "Records")}>
            {feedName(saved.feed)}
          </a>
          . It takes effect with the next build.
        </output>
      )}
    </>
  );
}
