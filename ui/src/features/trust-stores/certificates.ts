// Named trust stores (#11, decision record 0220): PEM certificates trusted by whatever names the
// store, beside Mozilla's list unless the store turns that off (#73). No store means the public
// certificate authorities (Mozilla's list) alone.
export { MAX_PEM_BYTES, pemProblem } from "@/lib/pem";
import type { Consumer } from "@/components/patterns/impact";
import type { EdgeView, FeedProviderDef, LookupProviderDef, ProxyDef, TrustStoreDef, UpstreamDef } from "@/api/types";
import { edgePlace } from "@/features/edges/edge-link";
import { parseTime } from "@/lib/format";

/** What "no trust store" means, in words: the picker's default choice. */
export const PUBLIC_ROOTS = "Public certificate authorities (Mozilla's list)";

/** Core warns about a certificate that expires within this many days (config/trust.rs). */
export const EXPIRY_WARNING_DAYS = 30;

export type Certificate = NonNullable<TrustStoreDef["certificates"]>[number];

/** The certificate that expires first, if the store's certificates were read. */
export function earliest(store: Pick<TrustStoreDef, "certificates">): Certificate | null {
  let first: Certificate | null = null;
  for (const c of store.certificates ?? []) {
    if (!first || (parseTime(c.not_after)?.getTime() ?? Infinity) < (parseTime(first.not_after)?.getTime() ?? Infinity)) first = c;
  }
  return first;
}

/** Whether a certificate has expired, expires within 30 days, or neither. */
export function expiryOf(notAfter: string, now = Date.now()): "expired" | "soon" | "valid" {
  const t = parseTime(notAfter)?.getTime();
  if (t === undefined) return "valid";
  if (t <= now) return "expired";
  return t <= now + EXPIRY_WARNING_DAYS * 86_400_000 ? "soon" : "valid";
}

/** "1 certificate", "3 certificates". */
export function certificateCount(n: number): string {
  return n === 1 ? "1 certificate" : `${n} certificates`;
}

/** Whether a store trusts Mozilla's roots beside its certificates (#73): on unless set off. */
export const addsMozilla = (store: Pick<TrustStoreDef, "mozilla_roots">): boolean => store.mozilla_roots !== false;

/** What a store with `n` certificates trusts, in words (#73): "Mozilla's roots + 2 certificates", "1 certificate only". */
export function rootsWords(mozillaRoots: boolean, n: number): string {
  if (!mozillaRoots) return n === 0 ? "nothing" : `${certificateCount(n)} only`;
  return n === 0 ? "Mozilla's roots" : `Mozilla's roots + ${certificateCount(n)}`;
}

/** What a saved store trusts, in words, from the certificates core read. */
export const effectiveRoots = (store: Pick<TrustStoreDef, "mozilla_roots" | "certificates">): string => rootsWords(addsMozilla(store), store.certificates?.length ?? 0);

/**
 * The upstreams and providers that trust a store: core refuses to delete it while any does
 * (config/store.rs, from the references graph), so its page lists them and says so.
 */
export function trustStoreUsers(id: string, upstreams: UpstreamDef[], feedProviders: FeedProviderDef[], lookupProviders: LookupProviderDef[], proxies: ProxyDef[], controllers: readonly { trust_store?: string | null; edge: string }[] = [], edges: readonly EdgeView[] = []): Consumer[] {
  const label = (x: { name?: string | null; id?: string | null }) => x.name || x.id || "";
  return [
    ...controllers
      .filter((c) => c.trust_store === id)
      .map((c) => ({ kind: "UniFi controller", label: c.edge, ...edgePlace(edges, c.edge, { tab: "unifi" }), effect: "verifies the controller certificate on its edge" })),
    ...upstreams
      .filter((u) => u.trust_store === id)
      .map((u) => ({ kind: "Upstream", label: label(u), to: "/upstreams/$upstreamId" as const, params: { upstreamId: u.id ?? "" }, effect: "checks its resolver's certificate against it" })),
    ...feedProviders
      .filter((p) => p.trust_store === id)
      .map((p) => ({ kind: "Feed provider", label: label(p), to: "/feed-providers/$providerId" as const, params: { providerId: p.id ?? "" }, effect: "checks its downloads against it" })),
    ...lookupProviders
      .filter((p) => p.trust_store === id)
      .map((p) => ({ kind: "Lookup provider", label: label(p), to: "/lookup-providers/$providerId" as const, params: { providerId: p.id ?? "" }, effect: "checks its HTTPS requests against it" })),
    ...proxies
      .filter((p) => p.trust_store === id)
      .map((p) => ({ kind: "Proxy", label: label(p), to: "/proxies" as const, effect: "checks the proxy's own certificate against it" })),
  ];
}
