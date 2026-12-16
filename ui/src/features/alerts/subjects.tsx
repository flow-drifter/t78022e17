import * as React from "react";
import { Link } from "@tanstack/react-router";
import { SafeText } from "@/components/patterns/text";
import type { Alert } from "@/api/types";
import { detailsOf, seenOnSeveralEdges, text, useKindCatalogue } from "./kinds";
import { EdgeLink } from "@/features/edges/edge-link";

/** Links to the edge, provider, feed or bundle an alert concerns. */
export function AlertSubjects({ alert: a }: { alert: Alert }) {
  const kinds = useKindCatalogue();
  const parts: React.ReactNode[] = [];
  const link = "underline underline-offset-2";
  const lookupProvider = a.kind === "lookup_self_test_failed" ? text(detailsOf(a).provider) : null;
  if (a.edge)
    parts.push(
      <EdgeLink key="e" edge={a.edge} className={link}>
        edge <SafeText>{a.edge}</SafeText>
      </EdgeLink>,
    );
  else if (seenOnSeveralEdges(a, kinds.of(a.kind)))
    parts.push(
      <span key="e" title="Records from more than one edge raised it; each evidence copy names its edge">
        several edges
      </span>,
    );
  if (a.feed_provider)
    parts.push(
      <Link key="p" to="/feed-providers/$providerId" params={{ providerId: a.feed_provider }} className={link}>
        provider <SafeText>{a.feed_provider}</SafeText>
      </Link>,
    );
  if (a.feed)
    parts.push(
      <Link key="f" to="/feeds/$feedId" params={{ feedId: a.feed }} className={link}>
        feed <SafeText>{a.feed}</SafeText>
      </Link>,
    );
  if (lookupProvider)
    parts.push(
      <Link key="lookup-provider" to="/lookup-providers/$providerId" params={{ providerId: lookupProvider }} className={link}>
        lookup provider <SafeText>{lookupProvider}</SafeText>
      </Link>,
    );
  if (a.bundle)
    parts.push(
      <Link key="b" to="/bundles/$bundleId" params={{ bundleId: a.bundle }} className={link}>
        bundle <SafeText>{a.bundle}</SafeText>
      </Link>,
    );
  const mac = a.kind === "unifi_member_without_client" ? text(detailsOf(a).mac) : null;
  if (mac) parts.push(<span key="mac">client <SafeText mono>{mac}</SafeText></span>);
  if (parts.length === 0) return <span className="text-muted-foreground">Picket itself</span>;
  return <span className="flex flex-col gap-0.5">{parts}</span>;
}
