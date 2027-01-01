import { useState } from "react";
import { EyeOff } from "lucide-react";
import { withComment } from "../src/features/bundles/rule-comment";
import { escapeControl } from "../src/lib/text";
import { PanelAction, UnavailableAction } from "./actions";
import { IgnoreCard, ignoreRefusal } from "./ignore-card";
import type { DetailProps } from "./inventory";

/** Leaves a provider's rule out of the block bundles, by an entry of their ignore bundle. */
export function IgnoreRule({ ctx, compact, feed, rule, bundle, name }: Readonly<{
  ctx: DetailProps;
  /** Beside a record, where the actions are links. */
  compact?: boolean;
  feed: string;
  rule: string;
  bundle?: string;
  name?: string;
}>) {
  const { demo, data, changed } = ctx;
  const [comment, setComment] = useState("");
  const preview = demo.previewIgnore({ feed, rule, bundle, name });
  const feedName = (id: string) => escapeControl(data.feeds.find((f) => f.id === id)?.name ?? id);
  const unavailable = ignoreRefusal(preview, feedName(feed), data.bundles.find((b) => b.id === bundle)?.name);
  const label = compact ? "Ignore this rule…" : "Ignore this rule";
  const icon = compact ? undefined : <EyeOff />;
  if (unavailable) return <UnavailableAction reason={unavailable} compact={compact}>{icon}{label}</UnavailableAction>;
  return (
    <PanelAction
      label={label}
      hint="Leave this rule out of the block bundles, as if its list didn't have it."
      compact={compact}
      icon={icon}
      title="Ignore this rule"
      submit="Ignore rule"
      submitDisabled={preview.exists}
      onOpen={() => setComment("")}
      apply={() => {
        const { save_to, entry } = demo.previewIgnore({ feed, rule, bundle, name });
        if (!save_to || !entry) throw new Error("This rule can't be ignored now.");
        demo.addRule(save_to, withComment(entry, comment));
        changed("Rule ignored in " + feedName(save_to));
      }}
    >
      <IgnoreCard preview={preview} feedName={feedName} comment={comment} onComment={setComment} />
    </PanelAction>
  );
}
