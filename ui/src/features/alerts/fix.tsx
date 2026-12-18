// What to do about an alert, on its own page: a sentence and the pages where its cause is
// corrected, by kind, and for a held feed update the decision itself. Every kind core raises has an
// entry (fix.test.tsx checks it against the catalogue).
import { Link } from "@tanstack/react-router";
import { ArrowRightIcon } from "lucide-react";
import { Panel } from "@/components/patterns/page";
import { RefetchError } from "@/components/patterns/states";
import { Button } from "@/components/ui/button";
import type { Alert, AlertKindView } from "@/api/types";
import { EdgeLink, type EdgePart } from "@/features/edges/edge-link";
import type { EdgeTab } from "@/features/edges/search";
import { deviceFilter } from "@/features/devices/link";
import { useFeedStatus } from "@/features/feeds/data";
import { PendingActions } from "@/features/feeds/updates";
import { LeftBehindMemberships } from "@/features/unifi/left-behind";
import { escapeControl } from "@/lib/text";
import { detailsOf, num, text } from "./kinds";

/** A place to act: a page's path with its ids filled in, or an edge's page. */
interface Place {
  label: string;
  to: string;
  params?: Record<string, string>;
  search?: Record<string, unknown>;
  hash?: string;
}
interface EdgePlace {
  label: string;
  edge: string;
  search: EdgePart;
}
interface Fix {
  /** What corrects the cause. */
  how: string;
  places: (Place | EdgePlace | null)[];
}
type Details = Record<string, unknown>;

const feed = (a: Alert, label: string, search?: Place["search"], hash?: string): Place | null => (a.feed ? { label, to: "/feeds/$feedId", params: { feedId: a.feed }, search, hash } : null);
const feedProvider = (a: Alert, label: string, search?: Place["search"]): Place | null =>
  a.feed_provider ? { label, to: "/feed-providers/$providerId", params: { providerId: a.feed_provider }, search } : null;
const bundleOf = (id: string | null, label: string, tab?: string): Place | null => (id ? { label, to: "/bundles/$bundleId", params: { bundleId: id }, search: { tab } } : null);
const bundle = (a: Alert, label: string, tab?: string) => bundleOf(a.bundle ?? null, label, tab);
const edge = (a: Alert, label: string, tab?: EdgeTab, step?: string): EdgePlace | null => (a.edge ? { label, edge: a.edge, search: { tab, step } } : null);
const edgeLog = (a: Alert): Place => ({ label: "Read its log", to: "/system/diagnostics", search: { edge: a.edge ?? undefined } });
const lookupProvider = (d: Details, label: string, tab?: string, step?: string): Place | null => {
  const id = text(d.provider);
  return id ? { label, to: "/lookup-providers/$providerId", params: { providerId: id }, search: { tab, step } } : null;
};
const group = (id: string | null): Place => (id ? { label: "Open the upstream group", to: "/upstream-groups/$groupId", params: { groupId: id } } : { label: "Open upstreams", to: "/upstreams" });
const trustStore = (d: Details): Place => {
  const id = text(d.trust_store);
  return id ? { label: "Open the trust store", to: "/trust-stores/$storeId", params: { storeId: id } } : { label: "Open trust stores", to: "/trust-stores" };
};
const settings = (label: string, tab: string): Place => ({ label, to: "/settings", search: { tab } });
const PROXIES: Place = { label: "Open proxies", to: "/proxies" };
const DEVICES: Place = { label: "Open client devices", to: "/client-devices" };
const STATUS: Place = { label: "Open Status", to: "/system" };
const NETWORKS: Place = { label: "Open networks", to: "/networks" };
/** The alert's device, by the controller's ID core found for it; else the queries of the address it asked from. */
const device = (d: Details, id: string | null): Place | null => {
  const filter = deviceFilter(id, text(d.source_addr));
  if (!filter) return null;
  return "device" in filter ? { label: "Open the device", to: "/devices/$id", params: { id: filter.device } } : { label: "See its address's queries", to: "/queries", search: filter };
};
/** A profile's settings say which of its blocks raise an alert. */
const alertRules = (d: Details): Place | null => {
  const id = text(d.profile);
  return id ? { label: "Change what raises an alert", to: "/profiles/$profileId", params: { profileId: id }, search: { tab: "settings", step: "alerts" } } : null;
};

const findings = (a: Alert): Fix => ({
  how: "Review the rules it found. Take out the feed they come from, or change how the bundle takes it, if they should not be there.",
  places: [bundle(a, "Review the findings", "findings"), feed(a, "Open the feed")],
});
const trafficRefusal = (a: Alert): Fix => ({ how: "Check what the edge reports about its UniFi setup, and correct it there or in UniFi.", places: [edge(a, "Open its UniFi tab", "unifi"), NETWORKS] });
const firewall = (a: Alert): Fix => ({ how: "Check the edge's firewall settings, and what it reports about its firewall.", places: [edge(a, "Open the edge"), edge(a, "Open its settings", "settings", "firewall")] });
const helper = (a: Alert): Fix => ({ how: "Check on the edge's device that Picket's helper is installed, running and enabled.", places: [edge(a, "Open the edge"), edgeLog(a)] });
const disk = (a: Alert): Fix => ({ how: "Check the disk on the edge's device: that it is attached, has room, and that Picket may write to it.", places: [edge(a, "Open its disk figures", "traffic"), edgeLog(a)] });
const memory = (a: Alert): Fix => ({ how: "Give Picket's data a smaller memory budget on this edge, or have its profiles use fewer or smaller bundles.", places: [edge(a, "Change its memory budget", "settings", "memory"), { label: "Open bundles", to: "/bundles" }] });
const listenerFix = (a: Alert): Fix => ({ how: "Find what else on the gateway uses the port, or set another port for every edge.", places: [settings("Change the edges' DNS ports", "web"), edge(a, "Open the edge")] });
const externalHealth = (a: Alert): Fix => ({ how: "Look at the check on the edge's device. What it reported is below, as core recorded it.", places: [edge(a, "Open the edge"), edgeLog(a)] });
const controller = (a: Alert): Fix => ({ how: "Check the controller's address and certificate, and that its API key is an admin's: one that can only read is refused.", places: [edge(a, "Open its controller settings", "unifi")] });
const certificate = (_: Alert, d: Details): Fix => ({ how: "Put the certificate's replacement in the trust store and take the old one out.", places: [trustStore(d)] });
/** A disagreement between two parts of Picket: no setting corrects it. */
const picketFault = (a: Alert): Fix => ({
  how: "This is a fault in Picket, not in your settings: nothing needs to be changed. Keep what this page shows for a report, then resolve the alert.",
  places: [edge(a, "Open the edge"), edgeLog(a)],
});

const FIX: Record<string, (a: Alert, d: Details, deviceId: string | null) => Fix> = {
  feed_held: (a, d) => {
    const run = num(d.run);
    return {
      how:
        d.status === "rejected"
          ? "A rejected update cannot be accepted. Change the gate that rejected it, or wait for the next download."
          : "Accept the update if the change is right, or discard it to keep what the feed has.",
      places: [feed(a, "Review the update", { tab: "updates", update: run === null ? undefined : String(run) }), feed(a, "Change the update gates", { tab: "settings", step: "gates" }, "update-gates")],
    };
  },
  feed_down: (a) => ({ how: "Check that the feed's address is still right and can be reached from core.", places: [feed(a, "Open its checks", { tab: "advanced" }), feedProvider(a, "Open its provider's settings", { tab: "settings", step: "source" })] }),
  feed_stale: (a) => ({ how: "Check whether its source is still maintained. Replace or turn off a feed that is not; raise the limit for one that rarely changes.", places: [feed(a, "Open the feed"), settings("Change when a feed counts as stale", "alerts")] }),
  feed_provider_down: (a) => ({ how: "Check the provider's address and sign-in, and that core can reach it.", places: [feedProvider(a, "Open its settings", { tab: "settings", step: "source" }), feedProvider(a, "See its checks", { tab: "activity" })] }),
  feed_provider_listing_incomplete: (a) => ({ how: "Check the provider's address and sign-in, and narrow which files it selects if it lists very many.", places: [feedProvider(a, "Open its settings", { tab: "settings", step: "source" }), feedProvider(a, "See its checks", { tab: "activity" })] }),
  sqs_queue_down: () => ({ how: "Check the queue's address, region and credentials.", places: [{ label: "Open SQS queues", to: "/sqs-queues" }, { label: "Open secrets", to: "/secrets" }] }),
  feed_added: (a) =>
    a.feed
      ? { how: "Put the feed in a bundle to use it, or turn it off.", places: [feedProvider(a, "Review new feeds", { tab: "files", show: "review" }), feed(a, "Open the feed")] }
      : { how: "Delete feeds of the provider you don't need, or select fewer files.", places: [feedProvider(a, "See the files", { tab: "files", show: "review" }), feedProvider(a, "Change which files it selects", { tab: "settings", step: "files" })] },
  feed_limit_reached: (a) => ({ how: "Delete feeds of the provider you don't need, or select fewer files.", places: [feedProvider(a, "See the files", { tab: "files", show: "review" }), feedProvider(a, "Change which files it selects", { tab: "settings", step: "files" })] }),
  feed_rules_dropped: (a) => ({ how: "Change the feed's rule handling if the dropped rules should take effect.", places: [feed(a, "Change its rule handling", { tab: "settings", step: "rules" }), feed(a, "See what was dropped", { tab: "updates" })] }),
  feed_redirect_added: (a) => ({ how: "Check the new redirects. Change the feed's rule handling to leave them out.", places: [feed(a, "See its entries", { tab: "entries" }), feed(a, "Change its rule handling", { tab: "settings", step: "rules" })] }),
  feed_rebuilt: (a) => ({ how: "Check that the feed has the entries you expect, and check core's disk: something damaged the stored files.", places: [feed(a, "See the rebuild", { tab: "updates" }), STATUS] }),

  bundle_build_failed: (a) => ({ how: "Correct what the build's error names: one of its feeds, its settings, or room on core's disk.", places: [bundle(a, "Open the bundle"), bundle(a, "Open its builds", "advanced")] }),
  bundle_over_budget: (a) => ({ how: "Make the bundle smaller, or give the edge a larger memory budget.", places: [bundle(a, "Change the bundle's size", "settings"), edge(a, "Change the edge's memory budget", "settings", "memory")] }),
  bundle_cold_share: (a) => ({ how: "Let more of the bundle be held in memory, if the edges have room.", places: [bundle(a, "Change how it is held", "settings")] }),
  broad_block: findings,
  broad_allow: findings,
  bundle_guardrail: findings,
  allow_override: (a, d) => ({ how: "Take the names out of the allow bundle if they should be blocked.", places: [bundleOf(text(d.by_bundle), "Open the allow bundle", "findings"), bundle(a, "Open the block bundle", "findings")] }),
  safety_finding: (a, d) => ({ how: "Review the names. Allow the ones that should not be blocked, or take the feed out of the bundle.", places: [{ label: "Review the findings", to: "/safety-checks", search: { bundle: text(d.by_bundle) ?? undefined } }, feed(a, "Open the feed")] }),

  category_blocked: (_, d, id) => ({ how: "The device was protected. Check the device if it should not have asked for the name; allow the name if it was blocked by mistake.", places: [device(d, id), alertRules(d)] }),
  category_answered: (_, d, id) => ({ how: "The device reached the name, so check the device. Block the name if no list your profiles use blocks it yet.", places: [device(d, id), lookupProvider(d, "Open the lookup provider")] }),
  dnssec_bogus: () => ({ how: "The zone's owner has to correct its signatures. If other names fail too, check your upstreams and core's clock.", places: [{ label: "See the audit's results", to: "/dnssec" }, { label: "Open upstreams", to: "/upstreams" }] }),
  dnssec_unavailable: (_, d) => ({ how: "Check that core can reach the upstream group the audit asks.", places: [group(text(d.group)), settings("Change the audit's settings", "dnssec")] }),
  upstream_disagrees: () => ({ how: "Check whether the upstream that answered changes answers. Use another one if it does.", places: [{ label: "Open upstreams", to: "/upstreams" }, settings("Change the cross-check", "dnssec")] }),
  upstream_invalid_spike: () => ({ how: "Check the upstreams this edge asks, and use others if they keep failing.", places: [{ label: "Open upstreams", to: "/upstreams" }] }),
  lookup_provider_down: (_, d) => ({ how: "Check the provider's address, sign-in and limits.", places: [lookupProvider(d, "Open its settings", "settings", "connection"), lookupProvider(d, "See its state")] }),
  lookup_self_test_failed: (_, d) => ({ how: "Check the provider's settings, then run its self-test again.", places: [lookupProvider(d, "Run the self-test"), lookupProvider(d, "Open its settings", "settings", "connection")] }),

  edge_offline: (a) => ({ how: "Check that the edge's device is on, that Picket runs on it, and that it can reach core.", places: [edge(a, "Open the edge")] }),
  edge_upstream_down: (a, d) => ({ how: "Check the group's upstreams, and that the edge can reach them.", places: [group(text(d.key)), edge(a, "Open the edge")] }),
  edge_activation_failed: (a) => ({ how: "Read why it failed. Correct the configuration, and core publishes a new version.", places: [edge(a, "Open its rollout"), edgeLog(a)] }),
  recovery_unavailable: (a) => ({ how: "Read why the undo failed. Restarting Picket on the edge starts it from a whole configuration.", places: [edge(a, "Open its rollout"), edgeLog(a)] }),
  edge_update_failed: (a) => ({ how: "Read why it failed, then ask for the update again.", places: [edge(a, "Open the edge"), edgeLog(a)] }),
  edge_memory_low: memory,
  edge_oom_killed: memory,
  edge_fw_set_full: firewall,
  edge_fw_drift: firewall,
  edge_fw_repairs: (a) => ({ how: "Find what else on the device changes its firewall, and stop it.", places: [edge(a, "Open what happened", "history"), edgeLog(a)] }),
  edge_fw_ack_late: (a) => ({
    how: "Check the edge's firewall helper load, settings and logs to see why temporary permissions are taking longer to confirm.",
    places: [edge(a, "Open the edge"), edge(a, "Open its firewall settings", "settings", "firewall"), edgeLog(a)],
  }),
  edge_fw_layout_unknown: trafficRefusal,
  edge_fw_catch_all: trafficRefusal,
  edge_listener_failed: listenerFix,
  edge_spool_evicting: (a) => ({ how: "Check the edge's connection to core, or let it hold more records.", places: [edge(a, "Change its log delivery", "settings", "logging"), edge(a, "See what waits", "traffic")] }),
  edge_crash_loop: (a) => ({ how: "Read the edge's log for why it stops.", places: [edgeLog(a), edge(a, "Open the edge")] }),
  edge_panic: (a) => ({ how: "This is a fault in Picket. Keep the edge's log for a report, then resolve the alert.", places: [edgeLog(a), edge(a, "Open the edge")] }),
  edge_key_mismatch: (a) => ({ how: "If you reinstalled the edge's device, replace its key. Otherwise find the machine that claims its name: its address is below, as core recorded it.", places: [edge(a, "Replace the edge's key", "settings", "key")] }),
  edge_redirect_missing: () => ({ how: "Check the networks' DNS redirection, and the port-53 rules in UniFi.", places: [NETWORKS] }),
  edge_helper_disabled: helper,
  edge_helper_unreachable: helper,
  edge_ssd_unavailable: disk,
  edge_diag_off_ssd: disk,
  edge_spool_off_ssd: disk,
  edge_cold_unchecked: disk,
  edge_page_file_refetched: disk,
  edge_secrets_unavailable: (a) => ({ how: "Check that the edge is online, and how far its secrets are.", places: [{ label: "Open secrets", to: "/secrets" }, edge(a, "Open the edge")] }),
  edge_proxy_unreachable: (a) => ({ how: "Correct the proxy's address, or which edges it can be reached from.", places: [PROXIES, edge(a, "Open the edge")] }),
  proxy_unreachable: () => ({ how: "Correct the proxy's address, or where it can be reached from.", places: [PROXIES] }),
  edge_external_health_failed: externalHealth,
  edge_external_health_repaired: externalHealth,
  edge_tls_version_refused: (_, d, id) => ({ how: "Update the device, or have it use plain DNS.", places: [device(d, id), DEVICES] }),
  edge_firmware_check_failed: (a) => ({ how: "Check what the edge reports since the firmware changed, and run its installer again if parts are missing.", places: [edge(a, "Open the edge"), edgeLog(a)] }),
  edge_firmware_unsupported: (a) => ({ how: "Update the device's UniFi OS. No update helps if this Picket release does not support the device's model.", places: [edge(a, "Open the edge")] }),
  edge_unifi_assignment: trafficRefusal,
  edge_unifi_conflict: trafficRefusal,
  edge_unifi_nat: (a) => ({ how: "Correct the rule conflicts the networks show, in UniFi.", places: [NETWORKS, edge(a, "Open its UniFi tab", "unifi")] }),
  edge_unifi_assignment_conflict: (a) => ({ how: "Open the device and choose its profile: in UniFi it is in several of Picket’s profile groups or tags.", places: [NETWORKS, { label: "Open client devices", to: "/client-devices", search: { edge: a.edge ?? undefined } }] }),
  edge_unifi_controller: controller,
  unifi_read_failed: controller,
  unifi_snapshot_stale: controller,
  unifi_snapshot_expired: controller,
  unifi_profile_object: (a) => ({ how: "If it matches no profile, its name is like one of Picket’s but not exactly Picket:Profile: or Picket:Allow: and a profile’s ID, capitals included: rename or delete it in UniFi. Otherwise Picket could not make a change, and the details say why.", places: [{ label: "Open profiles", to: "/profiles" }, edge(a, "Open its UniFi tab", "unifi")] }),
  unifi_member_without_client: () => ({ how: "Remove the device from each group if it should no longer get the group's policy. Resolving this alert changes nothing in UniFi.", places: [NETWORKS] }),
  release_invalid: () => ({ how: "Install core again from a release you trust: the edge release it came with does not pass its check.", places: [STATUS] }),
  lanca_listener_other_root: (a) => ({ how: "Check that core's clock is synchronised and that the edge asks for new certificates.", places: [{ label: "Open the LAN CA", to: "/lan-ca" }, edge(a, "Open the edge")] }),

  trust_store_certificate_expiring: certificate,
  trust_store_certificate_expired: certificate,
  ui_auth_failures: () => ({ how: "If it was not you, change the password, and limit in your firewall which addresses can reach this page. The address that tried is below, as core recorded it.", places: [settings("Change the password", "password")] }),
  core_disk_low: () => ({ how: "Free space on core's disk, or keep recorded data for a shorter time.", places: [settings("Change how long data is kept", "retention"), STATUS] }),
  alert_evidence_full: () => ({ how: "Delete alerts you no longer need: their evidence goes with them. Or let evidence take more room.", places: [{ label: "Open resolved alerts", to: "/alerts", search: { state: "resolved" } }, settings("Change the evidence limit", "alerts")] }),

  wire_mismatch: picketFault,
  attribution_mismatch: picketFault,
  attribution_unavailable: picketFault,
  transition_false_block: picketFault,
  transition_false_allow: picketFault,
};

/** What corrects an alert's cause and where. A kind core adds later gets the objects it names. */
export function fixOf(a: Alert, deviceId: string | null = null): { how: string; places: (Place | EdgePlace)[] } {
  const known = Object.hasOwn(FIX, a.kind) ? FIX[a.kind] : undefined;
  const fix = known?.(a, detailsOf(a), deviceId) ?? { how: "Check what it is about.", places: [feed(a, "Open the feed"), bundle(a, "Open the bundle"), feedProvider(a, "Open the provider"), edge(a, "Open the edge")] };
  return { how: fix.how, places: fix.places.filter((p) => p !== null) };
}

/**
 * Accept or discard of the update the alert is about, while it waits: the same buttons as on the
 * feed's page. Once a newer download takes its place they go, until the alert names that one.
 */
function HeldUpdate({ feedId, run, onActed }: Readonly<{ feedId: string; run: number | null; onActed: (text: string) => void }>) {
  const status = useFeedStatus(feedId);
  if (status.error) return <RefetchError error={status.error} onRetry={() => void status.refetch()} />;
  const pending = status.data?.pending_update;
  if (!pending || pending.run !== run) return null;
  return (
    <>
      {pending.reason && <p>Core&apos;s reason: {escapeControl(pending.reason)}.</p>}
      <PendingActions feedId={feedId} pending={pending} onActed={onActed} />
    </>
  );
}

/** The page's "What you can do": the correction, where it is made, and what then ends the alert. `onActed` gets what was done here. */
export function FixPanel({ alert: a, deviceId, kind, onActed }: Readonly<{ alert: Alert; deviceId: string | null; kind: AlertKindView | undefined; onActed: (text: string) => void }>) {
  const fix = fixOf(a, deviceId);
  const run = num(detailsOf(a).run);
  return (
    <Panel title="What you can do">
      <div className="space-y-3 text-body">
        <p>{fix.how}</p>
        {a.kind === "feed_held" && a.feed && <HeldUpdate key={run} feedId={a.feed} run={run} onActed={onActed} />}
        {a.kind === "unifi_member_without_client" && <LeftBehindMemberships key={a.id} alert={a} />}
        {fix.places.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {fix.places.map((p) => (
              <Button key={p.label} asChild size="sm" variant="outline">
                {"edge" in p ? (
                  <EdgeLink edge={p.edge} at={p.search}>
                    {p.label} <ArrowRightIcon aria-hidden />
                  </EdgeLink>
                ) : (
                  <Link to={p.to as never} params={p.params as never} search={(p.search ?? {}) as never} hash={p.hash}>
                    {p.label} <ArrowRightIcon aria-hidden />
                  </Link>
                )}
              </Button>
            ))}
          </div>
        )}
        {kind && (
          <p className="text-muted-foreground" data-slot="alert-ends">
            {kind.resolves.how === "by_hand" ? "Nothing resolves this alert by itself: resolve it once you have dealt with it." : kind.resolves.when}
          </p>
        )}
      </div>
    </Panel>
  );
}
