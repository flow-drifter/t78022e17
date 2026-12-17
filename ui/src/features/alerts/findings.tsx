// What an alert found, per kind, in words and tables read from the alert's details (core's
// JSON, read defensively): what blocked a request, a bundle's cold share, the public suffixes a
// bundle blocks, a refused TLS handshake. Kinds without a view here show their details as recorded.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useInfiniteQuery } from "@tanstack/react-query";
import { CollectionTable } from "@/components/patterns/collection";
import { Facts, Panel } from "@/components/patterns/page";
import { ErrorState, LoadingState, PagedListError, RefetchError } from "@/components/patterns/states";
import { JsonBlock, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { client, unwrap } from "@/api/http";
import type { PublicSuffixItem, PublicSuffixRule } from "@/api/types";
import { formatNumber, formatPercent } from "@/lib/format";
import { names, num, text } from "./kinds";

const link = "underline underline-offset-2";

/** A feed that blocked a `category_blocked` alert's query (`details.feeds[]`). */
export interface BlockingFeed {
  feed: string;
  category: string | null;
}

/** A sync lookup provider that blocked it (`details.providers[]`). */
export interface BlockingProvider {
  provider: string;
  category: string | null;
  score: number | null;
  reason: string | null;
  detail: unknown;
  cached: boolean | null;
}

const plain = (v: unknown) => (typeof v === "string" ? v : null);

/**
 * What blocked a `category_blocked` alert's query, from its details: the feeds (`feeds[]`: feed,
 * category) or the sync lookup providers (`providers[]`: provider, category, score, reason,
 * detail, cached), at most 64 of each.
 */
export function blockedBy(details: Record<string, unknown>): { feeds: BlockingFeed[]; providers: BlockingProvider[] } {
  const list = (v: unknown) => (Array.isArray(v) ? v.slice(0, 64).filter((x): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x)) : []);
  const feeds = list(details.feeds)
    .filter((f) => typeof f.feed === "string")
    .map((f) => ({ feed: f.feed as string, category: plain(f.category) }));
  const providers = list(details.providers)
    .filter((p) => typeof p.provider === "string")
    .map((p) => ({
      provider: p.provider as string,
      category: plain(p.category),
      score: typeof p.score === "number" && Number.isFinite(p.score) ? p.score : null,
      reason: plain(p.reason),
      detail: p.detail ?? null,
      cached: typeof p.cached === "boolean" ? p.cached : null,
    }));
  return { feeds, providers };
}

const NONE = <span className="text-muted-foreground">Not stated</span>;

/** A `category_blocked` alert's feeds and lookup providers: the ones the profile's alert settings name that blocked the request. */
export function BlockedBy({ details }: { details: Record<string, unknown> }) {
  const { feeds, providers } = blockedBy(details);
  if (feeds.length === 0 && providers.length === 0) return null;
  return (
    <Panel title="What blocked it" description="The feeds and lookup providers the device's profile alerts on that blocked the request, as of the latest time this alert was raised.">
      <div className="panel-table-group space-y-4">
        {feeds.length > 0 && (
          <CollectionTable
            label="Blocking feeds"
            rows={feeds}
            rowKey={(f) => f.feed}
            rowLabel={(f) => f.feed}
            columns={[
              {
                id: "feed",
                header: "Feed",
                priority: "primary",
                cell: (f) => (
                  <Link to="/feeds/$feedId" params={{ feedId: f.feed }} className={link}>
                    <SafeText mono>{f.feed}</SafeText>
                  </Link>
                ),
              },
              { id: "category", header: "Category", priority: "status", cell: (f) => (f.category ? <SafeText>{f.category}</SafeText> : NONE) },
            ]}
          />
        )}
        {providers.length > 0 && (
          <CollectionTable
            label="Blocking lookup providers"
            rows={providers}
            rowKey={(p) => p.provider}
            rowLabel={(p) => p.provider}
            columns={[
              {
                id: "provider",
                header: "Lookup provider",
                priority: "primary",
                cell: (p) => (
                  <Link to="/lookup-providers/$providerId" params={{ providerId: p.provider }} className={link}>
                    <SafeText mono>{p.provider}</SafeText>
                  </Link>
                ),
              },
              { id: "category", header: "Category", priority: "status", cell: (p) => (p.category ? <SafeText>{p.category}</SafeText> : NONE) },
              { id: "score", header: "Score", priority: "detail", from: "md", align: "right", className: "tabular-nums", cell: (p) => (p.score === null ? NONE : String(p.score)) },
              { id: "reason", header: "Reason", priority: "detail", from: "md", cell: (p) => (p.reason ? <SafeText>{p.reason}</SafeText> : NONE) },
              {
                id: "verdict",
                header: "Verdict",
                priority: "detail",
                from: "lg",
                cell: (p) => (p.cached === null ? NONE : p.cached ? <span title="The edge had this verdict cached">cached</span> : <span title="The provider was asked for this request">fresh</span>),
              },
              { id: "detail", header: "Detail", priority: "detail", from: "xl", className: "max-w-xs", cell: (p) => (p.detail === null ? NONE : <JsonBlock value={p.detail} className="max-h-32" />) },
            ]}
          />
        )}
      </div>
    </Panel>
  );
}

const PUBLIC_SUFFIX_PAGE = 50;

/**
 * A grouped public-suffix warning (compiler/guard.rs `psl_summarise`): how many public suffixes
 * the bundle blocks from the feed and through how many rules, the preview and the suffixes added
 * since it was last shown, then the full list with each suffix's rules, a page at a time
 * (`GET /bundles/{id}/public-suffixes`).
 */
export function PublicSuffixes({ details: d }: { details: Record<string, unknown> }) {
  const bundle = text(d.bundle);
  const feed = text(d.feed);
  const section = d.section === "icann" || d.section === "private" ? d.section : undefined;
  const suffixes = num(d.suffixes);
  const rules = num(d.rules);
  const preview = names(d.preview);
  const more = num(d.more) ?? 0;
  const added = names(d.added);
  const addedCount = num(d.added_count) ?? added.length;
  const [open, setOpen] = React.useState(false);
  const pages = useInfiniteQuery({
    queryKey: ["bundlePublicSuffixes", bundle, feed, section],
    queryFn: ({ pageParam, signal }) =>
      unwrap(
        client.GET("/api/ui/v1/bundles/{id}/public-suffixes", {
          params: {
            path: { id: bundle ?? "" },
            query: { feed: feed ?? undefined, section, cursor: pageParam, limit: PUBLIC_SUFFIX_PAGE },
          },
          signal,
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (p) => p.next_cursor ?? undefined,
    enabled: open && bundle !== null,
  });
  const items = pages.data?.pages.flatMap((p) => p.items) ?? [];
  const total = pages.data?.pages[pages.data.pages.length - 1]?.total;
  const isPrivate = section === "private";
  return (
    <Panel
      title={isPrivate ? "Private public suffixes blocked" : "Public suffixes blocked"}
      description={
        isPrivate
          ? "A private public suffix is a shared hosting or dynamic-DNS domain listed in the Public Suffix List's private section. Blocking one blocks every subdomain under it. Each is listed once, with every rule of the feed that blocks it."
          : "A public suffix is a name sites are registered under, like co.uk. Blocking one blocks every site under it. Each is listed once, with every rule of the feed that blocks it."
      }
      actions={
        bundle && (
          <Link to="/bundles/$bundleId" params={{ bundleId: bundle }} className={`text-small ${link}`}>
            Open the bundle
          </Link>
        )
      }
    >
      <div className="panel-table-group space-y-3 text-body" data-testid="public-suffixes">
        {suffixes !== null && (
          <p>
            {`${formatNumber(suffixes)} public suffix${suffixes === 1 ? "" : "es"}`}
            {rules !== null && ` through ${formatNumber(rules)} rule${rules === 1 ? "" : "s"}`}
            {feed && (
              <>
                {" from feed "}
                <Link to="/feeds/$feedId" params={{ feedId: feed }} className={link}>
                  <SafeText>{feed}</SafeText>
                </Link>
              </>
            )}
            .
          </p>
        )}
        {preview.length > 0 && (
          <p>
            <SafeText mono>{preview.join(", ")}</SafeText>
            {more > 0 && <span className="text-muted-foreground">{` and ${formatNumber(more)} more`}</span>}
          </p>
        )}
        {addedCount > 0 && (
          <p data-testid="public-suffixes-added">
            {`New since it was last shown (${formatNumber(addedCount)}): `}
            <SafeText mono>{added.join(", ")}</SafeText>
            {addedCount > added.length && <span className="text-muted-foreground">{` and ${formatNumber(addedCount - added.length)} more`}</span>}
          </p>
        )}
        {!open ? (
          <Button variant="outline" size="sm" onClick={() => setOpen(true)} disabled={bundle === null}>
            Show every suffix and its rules
          </Button>
        ) : pages.isPending ? (
          <LoadingState rows={3} />
        ) : pages.error && !pages.isFetchNextPageError ? (
          <ErrorState error={pages.error} onRetry={() => void pages.refetch()} />
        ) : (
          <>
            {total !== undefined && <p className="text-muted-foreground">{`${formatNumber(items.length)} of ${formatNumber(total)} shown.`}</p>}
            <CollectionTable
              label="Public suffixes and their rules"
              rows={items}
              rowKey={(i) => `${i.feed}\n${i.suffix}`}
              rowLabel={(i) => i.suffix}
              columns={[
                { id: "suffix", header: "Suffix", priority: "primary", cell: (i) => <SafeText mono>{i.suffix}</SafeText> },
                { id: "rules", header: "Rules (line)", priority: "status", cell: (i) => <SuffixRules bundle={bundle ?? ""} item={i} /> },
              ]}
            />
            <PagedListError query={pages} placement="bottom" what="more suffixes" />
            {pages.hasNextPage && (
              <Button variant="outline" size="sm" onClick={() => void pages.fetchNextPage()} disabled={pages.isFetching}>
                Load more suffixes
              </Button>
            )}
          </>
        )}
      </div>
    </Panel>
  );
}

function RuleLine({ rule: r }: { rule: PublicSuffixRule }) {
  return (
    <li>
      <SafeText mono>{r.rule ?? "(no longer in the feed)"}</SafeText>
      {r.line !== null && r.line !== undefined && <span className="text-muted-foreground">{` (${r.line})`}</span>}
    </li>
  );
}

/**
 * One suffix's rules: the first few that come with the suffix page, then the rest a page at a
 * time from `GET /bundles/{id}/public-suffixes/rules` when asked for.
 */
function SuffixRules({ bundle, item }: { bundle: string; item: PublicSuffixItem }) {
  const [open, setOpen] = React.useState(false);
  const more = useInfiniteQuery({
    // Under the suffix list's key, so the events that refresh the list refresh these too.
    queryKey: ["bundlePublicSuffixes", bundle, item.feed, "rules", item.suffix, item.rules_cursor],
    queryFn: ({ pageParam, signal }) =>
      unwrap(
        client.GET("/api/ui/v1/bundles/{id}/public-suffixes/rules", {
          params: { path: { id: bundle }, query: { feed: item.feed, suffix: item.suffix, cursor: pageParam, limit: PUBLIC_SUFFIX_PAGE } },
          signal,
        }),
      ),
    initialPageParam: item.rules_cursor ?? undefined,
    getNextPageParam: (p) => p.next_cursor ?? undefined,
    enabled: open && !!item.rules_cursor,
  });
  // Pages cached from an earlier visit show only once asked for again, like the list above.
  const loaded = open ? (more.data?.pages.flatMap((p) => p.items) ?? []) : [];
  const rules = [...item.rules, ...loaded];
  const count = typeof item.rule_count === "number" ? item.rule_count : rules.length;
  const left = Math.max(count - rules.length, 0);
  const hasMore = !!item.rules_cursor && (!open || more.hasNextPage);
  return (
    <div className="space-y-1">
      <ul>
        {rules.map((r, k) => (
          <RuleLine key={k} rule={r} />
        ))}
      </ul>
      {open && more.error && !more.isFetchNextPageError && <RefetchError error={more.error} onRetry={() => void more.refetch()} />}
      {open && <PagedListError query={more} placement="bottom" what="more rules" />}
      {hasMore && (
        <Button variant="link" size="sm" className="h-auto p-0" onClick={() => (open ? void more.fetchNextPage() : setOpen(true))} disabled={open && more.isFetching}>
          {left > 0 ? `Show ${formatNumber(left)} more rule${left === 1 ? "" : "s"}` : "Show more rules"}
        </Button>
      )}
    </div>
  );
}

/** A feed's cold blocks in a `bundle_cold_share` alert (`details.feeds[]`). */
interface ColdFeed {
  feed: string;
  cold: number;
  share: number | null;
}

/**
 * A `bundle_cold_share` alert's figures (logs/cold_share.rs): the bundle's logged blocks over the
 * window, those answered from its cold part and their share against the limit, each deciding
 * feed's cold blocks and share, and the cold blocks no feed is known to have decided yet.
 */
export function ColdShare({ details: d }: { details: Record<string, unknown> }) {
  const feeds: ColdFeed[] = (Array.isArray(d.feeds) ? d.feeds : [])
    .filter((f): f is Record<string, unknown> => !!f && typeof f === "object" && typeof (f as { feed?: unknown }).feed === "string")
    .map((f) => ({ feed: f.feed as string, cold: num(f.cold_blocks) ?? 0, share: num(f.share) }));
  const blocks = num(d.blocks);
  const cold = num(d.cold_blocks);
  const unattributed = num(d.unattributed_cold_blocks) ?? 0;
  const bundle = text(d.bundle);
  return (
    <Panel
      title="Blocks answered from disk"
      description="A bundle keeps the rules it expects to need in memory and the rest on disk (its cold part). A block answered from the cold part is slower. Counted from the logged blocks."
      actions={
        bundle && (
          <Link to="/bundles/$bundleId" params={{ bundleId: bundle }} search={{ tab: "advanced" } as never} className={`text-small ${link}`}>
            The bundle&apos;s cold part
          </Link>
        )
      }
    >
      <div className="panel-table-group space-y-3 text-body" data-testid="cold-share">
        {blocks !== null && cold !== null && (
          <p>{`${formatNumber(cold)} of ${formatNumber(blocks)} blocks (${formatPercent(num(d.share))}) over the last ${num(d.window_h) ?? 24} h came from the cold part; the limit is ${formatPercent(num(d.limit))}.`}</p>
        )}
        {feeds.length > 0 && (
          <CollectionTable
            label="Cold blocks per feed"
            rows={feeds}
            rowKey={(f) => f.feed}
            rowLabel={(f) => f.feed}
            columns={[
              {
                id: "feed",
                header: "Feed",
                priority: "primary",
                cell: (f) => (
                  <Link to="/feeds/$feedId" params={{ feedId: f.feed }} className={link}>
                    <SafeText>{f.feed}</SafeText>
                  </Link>
                ),
              },
              { id: "cold", header: "Cold blocks", priority: "status", align: "right", className: "tabular-nums", cell: (f) => formatNumber(f.cold) },
              { id: "share", header: "Share of the bundle's blocks", priority: "detail", from: "sm", align: "right", className: "tabular-nums", cell: (f) => formatPercent(f.share) },
            ]}
          />
        )}
        {unattributed > 0 && (
          <p className="text-muted-foreground">{`${formatNumber(unattributed)} cold block${unattributed === 1 ? " has" : "s have"} no deciding feed yet (attribution hasn't run or couldn't tell).`}</p>
        )}
      </div>
    </Panel>
  );
}

/**
 * Why a listener refused a client's handshake (`tls_version_refused`'s `offered`, as the
 * listener's TLS library refused its ClientHello), as the "Offered" row says it and, where known,
 * as the versions it supports. A hello without signature algorithms is refused before its
 * versions are looked at: TLS 1.1 and older clients send one, and so may a TLS 1.3 client offering
 * only a PSK. So it claims no version, has a hint of its own, and the edge learns no server name
 * from it (`noSni`): its row says so rather than "none sent".
 */
const TLS_OFFERED: Record<string, { offered: string; supports?: string; hint?: string; noSni?: true }> = {
  tls12: { offered: "TLS 1.2", supports: "TLS 1.2" },
  tls11_or_older: { offered: "TLS 1.1 or older", supports: "TLS 1.1 or older" },
  no_tls13: { offered: "a version list without TLS 1.3" },
  no_signature_algorithms: {
    offered: "a handshake without signature algorithms",
    hint: "This client's handshake has no signature algorithms, which Picket's listeners require. TLS 1.1 and older clients send such handshakes. Update the client, or point it at plain DNS on port 53.",
    noSni: true,
  },
};

const TRANSPORTS: Record<string, string> = { dot: "DoT", doh: "DoH" };

/**
 * An `edge_tls_version_refused` alert (logs/ingest.rs): the device a DoT or DoH listener (or the
 * bypass API on a DoH listener) refused because its ClientHello offered no TLS 1.3 or no signature
 * algorithms, the listener, the name it asked for, what it offered, and what to do about it.
 */
export function TlsVersionRefused({ details: d }: { details: Record<string, unknown> }) {
  const device = text(d.device);
  const source = text(d.source_addr);
  const mac = text(d.mac);
  const listener = text(d.listener);
  const transport = text(d.transport);
  const offered = text(d.offered);
  const known = offered && Object.hasOwn(TLS_OFFERED, offered) ? TLS_OFFERED[offered] : undefined;
  const via = transport && Object.hasOwn(TRANSPORTS, transport) ? TRANSPORTS[transport] : transport;
  const items: [React.ReactNode, React.ReactNode][] = [["Device", <SafeText>{device && source && device !== source ? `${device} (${source})` : (device ?? source ?? "Not reported")}</SafeText>]];
  if (mac && mac !== device) items.push(["MAC", <SafeText mono>{mac}</SafeText>]);
  items.push(
    ["Listener", <SafeText>{listener ? (via ? `${listener} (${via})` : listener) : "Not reported"}</SafeText>],
    ["Server name", <SafeText>{text(d.sni) ?? (known?.noSni ? "Not reported for this refusal" : "none sent")}</SafeText>],
    ["Offered", <SafeText>{known?.offered ?? offered ?? "Not reported"}</SafeText>],
  );
  return (
    <Panel title="Refused TLS handshake" description="The latest refused connection, as the edge logged it.">
      <div className="space-y-3" data-testid="tls-version-refused">
        <Facts items={items} />
        <p className="text-body">
          {known?.supports
            ? `This client only supports ${known.supports}; Picket's listeners require TLS 1.3. Update the client, or point it at plain DNS on port 53.`
            : (known?.hint ?? "This client doesn't support TLS 1.3, which Picket's listeners require. Update the client, or point it at plain DNS on port 53.")}
        </p>
      </div>
    </Panel>
  );
}

/** The helper reports redirect gaps by family and unsafe jump placement by interface. */
export function NetworkCoverage({ kind, details }: { kind: string; details: Record<string, unknown> }) {
  const key = text(details.key);
  const detail = details.detail;
  if (!key || !detail || typeof detail !== "object" || Array.isArray(detail)) return null;
  const fields = detail as Record<string, unknown>;
  if (kind === "edge_redirect_missing") {
    const missing = names(fields.interfaces).filter(Boolean);
    if (!missing.length) return null;
    return (
      <Panel title="Unverified DNS interception">
        <Facts items={[
          ["Address family", <SafeText key="address-family">{new Map([["ipv4", "IPv4"], ["ipv6", "IPv6"]]).get(key) ?? key}</SafeText>],
          ["Interfaces", <SafeText key="interfaces" mono>{missing.join(", ")}</SafeText>],
        ]} />
      </Panel>
    );
  }
  if (kind !== "edge_fw_layout_unknown") return null;
  const items: [string, React.ReactNode][] = [["Interface", <SafeText key="interface" mono>{key}</SafeText>]];
  for (const [family, label] of [["ipv4", "IPv4"], ["ipv6", "IPv6"]] as const) {
    const reason = text(fields[family]);
    if (reason) items.push([label, <SafeText key={label}>{reason}</SafeText>]);
  }
  if (items.length === 1) return null;
  return (
    <Panel title="Destination enforcement unavailable">
      <Facts items={items} />
    </Panel>
  );
}
