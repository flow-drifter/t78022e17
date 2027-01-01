import { usePicketRules, useSwitchPicketRule } from "@/api/queries/lists";
import { PicketRuleList } from "@/features/feeds/picket-rules";
import { Loading } from "./loading";
import { ReadErrorNote } from "./read-note";
import { mapWriteError } from "./write-feedback";

/** The rules of one of Picket's own lists, in place of a manual feed's records and editor. */
export function PicketRules({ feed }: Readonly<{ feed: string }>) {
  const rules = usePicketRules(feed);
  const change = useSwitchPicketRule(feed);
  if (rules.isPending) return <Loading layout="list">Loading rules…</Loading>;
  return (
    <>
      {rules.error && (
        <ReadErrorNote title="Could not load rules" error={rules.error} inCard={!rules.data} onRetry={() => void rules.refetch()} />
      )}
      {rules.data && (
        <PicketRuleList
          rules={rules.data}
          error={change.error ? mapWriteError(change.error).message : ""}
          onSwitch={(rule, on) => change.mutate({ rule, on })}
        />
      )}
    </>
  );
}
