// An example of each kind of alert that the sample's own state doesn't bring about, in the words of Core, with the details
// that its page reads.
import minimums from "../../../../packaging/firmware.json" with { type: "json" };
import { RELEASE } from "../../core";
import { fingerprint, hash, random } from "../../ids";
import { DAY, HOUR, iso, MINUTE } from "../../time";
import { DEVICE, GROUP, NETWORK, PLUGIN, PROVIDER } from "../../world";
import { presetServer, QUAD9_FIRST } from "../dns/samples";
import type { NewAlert } from "../alerts";
import { bootOf } from "../traffic/record";
import { found } from "../../routes";
import { CORE_DISK } from "./catalogue";

type Severity = NewAlert["severity"];
interface Named {
  id: string;
  name: string;
}
/** What the examples are about: records that the sample has. */
export interface Subjects {
  home: Named;
  office: Named;
  cabin: Named;
  /** The gateway in trouble. */
  warehouse: Named;
  common: Named;
  profile: Named;
  bundle: Named;
  feed: Named;
  downloaded: Named;
  /** A feed that last changed long ago, and one whose file is gone. */
  quiet: Named & { provider: string };
  gone: Named & { provider: string };
  provider: Named;
  accessPoint: { mac: string; name: string };
  workstation: { mac: string; name: string; address: string; profile: string };
  proxy: Named;
  queue: Named;
  quad9: Named;
}

/** An alert without its kind. `key` is what its `dedupe_key` has after the kind. */
export interface AlertExample extends Omit<NewAlert, "kind" | "dedupe_key"> {
  key: string;
}

const minimum = (target: string) => found(minimums.find((m) => m.target === target), "minimum version").min;
const minNetwork = minimum("UniFi Network");
const PORT_TAKEN = "TCP [::]:853: Address already in use (os error 98)";
const PROXY_DOWN = "connecting to proxy 192.0.2.10:443: Connection refused (os error 111)";
/** A group member that UniFi has no client for, and an access point that is no longer adopted. */
const STRANGER = "02:00:00:01:ff:01";
const formerAccessPoint = { mac: "02:00:00:03:00:f1", name: "Access point 041" };

/** The examples by kind, for alerts last raised at `now`. */
export function alertExamples(subjects: Subjects, now: number): Record<string, () => AlertExample> {
  const { home, office, cabin, warehouse, common, profile, bundle, feed, downloaded, quiet, gone, provider, accessPoint, workstation, proxy, queue, quad9 } = subjects;
  const ago = (ms: number) => iso(now - ms);
  const on = (edge: typeof home, severity: Severity, title: string, details: Record<string, unknown> = {}, subject = ""): AlertExample =>
    ({ key: edge.id + (subject && ":" + subject), severity, title, edge: edge.id, details: { edge: edge.id, ...details } });
  /** What an edge reports of itself for as long as it lasts. */
  const condition = (name: string, what: string, more: { key?: string; detail?: unknown; steps?: string; severity?: Severity; edge?: typeof home } = {}): AlertExample => {
    const { key = null, detail = null, steps, severity = "warning", edge = warehouse } = more;
    return on(edge, severity, `Edge ${edge.name}: ${what}`, { condition: name, key, since: ago(5 * HOUR), detail, ...(steps ? { steps } : {}) }, key ?? "");
  };
  const ofFeed = (title: string, details: Record<string, unknown>): AlertExample => ({ key: feed.id, severity: "warning", title, feed: feed.id, details });
  const ofProvider = (title: string, details: Record<string, unknown>): AlertExample => ({ key: provider.id, severity: "warning", title, feed_provider: provider.id, details });
  const ofBundle = (title: string, details: Record<string, unknown>): AlertExample =>
    ({ key: bundle.id, severity: "warning", title, bundle: bundle.id, details: { bundle: bundle.id, ...details } });
  const plain = (key: string, severity: Severity, title: string, details: Record<string, unknown>): AlertExample => ({ key, severity, title, details });
  const broad = (what: "allow" | "block", b: typeof bundle, f: typeof feed, rule: string, key: string, extra: Record<string, unknown> = {}): AlertExample => ({
    key: [b.id, random("full:" + rule, 16)].join(":"), severity: "critical", title: `A broad ${what} in bundle ${b.name} from feed ${f.name}`, bundle: b.id, feed: f.id,
    details: { bundle: b.id, feed: f.id, rule, line: 12, identity: { feed: f.id, key }, ...extra },
  });
  const transition = (what: "block" | "allow", more: Record<string, unknown>): AlertExample => {
    const attempt = random("full:attempt:" + what, 16);
    return { count: 3, ...on(home, "warning", `Edge ${home.name}: 3 false ${what}(s) during activation transition (1840 checked)`, {
      attempt_id: attempt, boot: bootOf(home.id), window_kind: "attempt", close_reason: "completed", seq_start: 4100, seq_end: 5940,
      started_at: ago(2 * HOUR), closed_at: ago(2 * HOUR - 4000), previous_object: hash("full:previous"), target_object: hash("full:target"),
      checked: 1840, determined: 1836, indeterminate: 4, ["false_" + what + "s"]: 3, not_kept: 0, ...more,
    }, attempt) };
  };
  const head = hash("full:head");
  const manifest = hash("full:manifest");
  const firmware = "UCGF.ipq9574.v6.0.17.0000000.000000.0000";
  const oldGroup = random("full:group", 24);
  const config = hash("full:config");

  const redirect = (gap: boolean): AlertExample => {
    const rule = "PicketEdge:DNS:Home:IPv4";
    const [detected, restored] = [ago(gap ? 75_000 : 12_000), ago(0)];
    const steps = [
      gap ? `Detected missing ${rule} redirect without verified uninterrupted gateway DNS firewall coverage on ${home.name}.` : `Detected missing ${rule} redirect while gateway DNS firewall blocked direct DNS.`,
      "Recreated IPV4 DNAT redirect rule and verified controller read-back and helper TCP/UDP coverage.",
      ...(gap ? [`Review UniFi traffic logs between ${detected} and ${restored} before resolving this alert.`] : []),
    ];
    return on(home, gap ? "warning" : "info", gap ? `${home.name} · DNS protection interrupted (IPV4)` : `${home.name} · IPV4 DNS redirect restored`, {
      network: NETWORK.home, family: "ipv4", rule, detected_at: detected, verified_at: restored, uninterrupted_protection: !gap, steps,
      ...(gap ? { unprotected_from: detected, protected_at: restored } : {}),
    }, `${NETWORK.home}:ipv4:${detected}`);
  };

  return {
    // What a client or a list did.
    upstream_disagrees: () => ({ ...plain("negative:example.net:cloudflare", "warning", "Upstream group Cloudflare answered portal.example.net A NXDOMAIN where the cross-check resolver returned 203.0.113.40", {
      check: "negative", name: "portal.example.net", qtype: "A", domain: "example.net", upstream_group: "cloudflare", upstream: { rcode: "NXDOMAIN", addresses: [] },
      resolver: {
        rcode: "NOERROR", addresses: ["203.0.113.40"], ede: null,
        server: presetServer("quad9", GROUP.quad9, QUAD9_FIRST),
      },
      edges: [home.id], clients: [workstation.mac],
    }), edge: home.id }),
    blocked_name_reached: () => on(home, "warning", `${workstation.name} reached ads.example.net, which Picket blocks for it`, {
      device: workstation.mac, mac: workstation.mac, device_key: "mac:" + workstation.mac, source_addr: workstation.address, name: "ads.example.net", domain: "example.net",
      server: "203.0.113.41", port: 443, seen_in: "tls", source: "gateway", answered_at: ago(HOUR), last: ago(HOUR), profile: workstation.profile, bundle: common.id, head: hash("full:common"), key: "ads.example.net",
    }, `${workstation.mac}:ads.example.net`),

    // Core raises a broad allow only for a downloaded feed.
    broad_allow: () => broad("allow", common, downloaded, "@@||example^", "example"),
    broad_block: () => broad("block", bundle, feed, "||test^", "test", { scope: "everyone" }),
    allow_override: () => ({ ...ofBundle(`Allow bundle Common allows overrides blocks of bundle ${bundle.name}`, {}), key: `allow-common:${bundle.id}`, severity: "info",
      details: { by_bundle: "allow-common", pair: bundle.id, new: 2, sample: ["login.example.org", "static.example.org"], open_findings: 2 } }),
    possible_overblock: () => ({
      key: `answer_policy:${profile.id}:${bundle.id}:${feed.id}:${random("full:exception", 16)}`, severity: "info", count: 1, edge: home.id, bundle: bundle.id, feed: feed.id,
      title: `Feed ${feed.name} in bundle ${bundle.name} blocked the answer of a name it exempts`,
      details: {
        cause: "answer_policy", profile: profile.id, bundle: bundle.id, feed: feed.id, exception: { text: "@@||shop.example.org^", line: 88, id: random("full:exception", 16) },
        block: { text: "||cdn.example.net^", line: 41 }, unsupported: null, hop: { stage: "cname", value: "cdn.example.net" }, answers: 1, queries: 0, last_hit_at: ago(0),
        examples: [{ record: "", at: ago(0), name: "shop.example.org", qtype: "A", stage: "cname", value: "cdn.example.net", result: "pass" }],
      },
    }),

    // Feeds and their providers.
    feed_rules_dropped: () => ({ ...ofFeed(`Feed ${downloaded.name}: rules its rule_policy drops`, {
      run: 11, new_by_option: { client_rules: 4 }, samples: ["||router.example.org^$client=192.0.2.9"],
    }), key: downloaded.id, feed: downloaded.id }),
    picket_rules_off: () => ({
      ...ofFeed("New Picket rule for ipv4only.arpa is off", {
        release: RELEASE, rules: [{ id: "nat64-discovery", name: "ipv4only.arpa", why: "blocked", feed: "manual-block" }],
      }), key: "", feed: "picket--allow",
    }),
    feed_redirect_added: () => ({ ...ofFeed(`Feed ${downloaded.name} added redirects`, { run: 5, added: 2, samples: ["||www.example.org^$dnsrewrite=203.0.113.10"] }), key: downloaded.id, feed: downloaded.id }),
    feed_stale: () => ({ ...ofFeed(`Feed ${quiet.name}: quieter than its history explains`, {
      last_change: ago(21 * DAY), pattern: "daily at 04:10 UTC; about 1 changes a day", pattern_now: "daily at 04:10 UTC; no change in the last week",
      usual_gap_s: 86_400, expected_changes: 20.9, threshold: 3.4, changes_in_60d: 60,
    }), key: quiet.id, feed: quiet.id, feed_provider: quiet.provider }),

    // One file of several: a provider that can read none of its files has its own alert.
    feed_down: () => ({ key: gone.id, severity: "warning", feed: gone.id, feed_provider: gone.provider, title: `Feed ${gone.name}: every check is failing`,
      details: { since: ago(6 * HOUR), last_error: "the provider no longer has this file", file_gone: true, provider: gone.provider } }),
    feed_parser_replay: () => ofFeed(`Feed ${feed.name}: reading its file again waits for approval`, {
      run: 6, status: "held", gate: "parser_scope",
      reason: `Picket reads this feed's lines differently since it was last applied, and 1 of the changes would let more through or skip more lookups (${bundle.name})`,
      added: { dns: 1, ip: 0, browser: 0 }, removed: { dns: 0, ip: 0, browser: 0 },
      changes: {
        added: [{ rule_type: "dns", line: "@@||shop.example.org^", value: "shop.example.org", matches: "name_and_subdomains" }], removed: [], widened: 1,
        widened_samples: [{ rule_type: "dns", line: "@@||shop.example.org^", value: "shop.example.org", matches: "name_and_subdomains" }],
        scope: { allows: [], blocks: ["dns"], excludes: [], bundles: [bundle.id] },
      },
    }),
    feed_rebuilt: () => ofFeed(`Feed ${feed.name}: its stored entries were damaged and rebuilt`, {
      run: 7, why: "segment-0007.seg: damaged store file: segment trailer checksum mismatch", records_expected: 9000, records_read: 8712, entries_before: 9000, entries_read: 9014, entries_added: 14, entries_removed: 0, entries: 9014, downloads: 3, downloads_skipped: 0,
    }),
    feed_files_failing: () => ofProvider(`Feed provider ${provider.name}: 2 selected files can't be read`, {
      since: ago(9 * HOUR), last_error: "404 Not Found", files: ["adblock/example-one.txt", "adblock/example-two.txt"], count: 2,
    }),
    plugin_missing: () => plain(PLUGIN.office, "warning", `Plugin ${PLUGIN.office} can't run: 1 feed provider waits for it`, {
      module: PLUGIN.office, reason: `the plugin "${PLUGIN.office}" can't run: the plugin's file isn't there (version 0.9.2, office_lists-0.9.2)`, count: 1, providers: [{ id: PROVIDER.office, name: "Office list" }],
    }),
    built_in_module: () => plain("github", "warning", "Picket's own version of github runs instead of the plugin", {
      module: "github", version: "1.0.3", file: "github-1.0.3", runs: "built_in", reason: `Picket ${RELEASE} is newer than the plugin "github" 1.0.3`,
    }),
    feed_provider_on_backup: () => ofProvider(`Feed provider ${provider.name} reads its lists from the backup source`, {
      last_error: "GitLab project example/lists not found: it doesn't exist, was moved or is private (git ls-refs answered HTTP 401)",
      steps: [
        "There is nothing to do. Picket reads the same lists from the preset's other source.",
        "It tries the first source every six hours, and goes back to it once it works.",
      ],
    }),
    feed_provider_other_account: () => ofProvider(`Feed provider ${provider.name}: its source belongs to somebody else now`, {
      last_error: "GitHub repository example/lists belongs to account 1002 now, not to 1001: nothing is read from it",
      steps: [
        "Don't trust this source, nor set it up again by hand: whoever has its name now can publish any list there.",
        "Picket takes nothing from it. The lists in place stay, without updates.",
        "An update of Picket will bring a new source. Until then there is nothing to do.",
      ],
    }),
    feed_provider_listing_incomplete: () => ofProvider(`Feed provider ${provider.name} can't list the files its files can select`, { reason: "listing the folder takes more than 20 requests of 100 files and folders: name a folder with fewer, or set a token, which allows more" }),
    feed_limit_reached: () => ofProvider(`Feed provider ${provider.name}: 2 selected files got no feed, the configuration's feed limit (2048) is reached`, {
      provider: provider.id, limit: 2048, feeds: 2048, skipped: 2, files: ["adblock/example-four.txt", "adblock/example-three.txt"],
      guidance: "Every feed counts toward the limit, manual ones and other providers' too. Delete feeds you don't use, or narrow this provider's files or exclude; its skipped files get feeds as soon as there is room.",
    }),
    sqs_queue_down: () => plain(queue.id, "warning", `SQS queue ${queue.name}: it can't be read`, { queue: queue.id, failing: ["receive"], since: ago(3 * HOUR), last_error: "SQS answered HTTP 400 (AccessDenied)" }),

    // Bundles.
    bundle_build_failed: () => ofBundle(`Bundle ${bundle.name} failed to build; the previous build is retained`, { error: "no space left on device", previous: "version" }),
    bundle_guardrail: () => ({ ...ofBundle(`Feed ${feed.name} in bundle ${bundle.name} blocks major sites: example.com`, {
      warning: "major_site", feed: feed.id, count: 1, sites: [{ name: "example.com", rule: "||example.com^", line: 30 }],
    }), key: `${bundle.id}:major_site:${feed.id}`, feed: feed.id }),
    bundle_over_budget: () => ({ ...ofBundle(`Bundle ${bundle.name}'s new version doesn't fit edge ${home.name}'s bundle budget; the edge stays on its version`, {
      edge: home.id, kept_head: hash("full:kept"), wanted_head: hash("full:wanted"), budget_bytes: 536_870_912, named_bytes: 583_008_256, changes_waiting: false,
      overlay_budget_bytes: 16_777_216, overlay_bytes: 2_097_152, compaction_requested: true,
    }), key: `${home.id}:${bundle.id}`, edge: home.id }),
    bundle_cold_share: () => ofBundle(`Bundle ${bundle.name}: 12.5 % of its blocks in the last 24 h came from its cold part`, {
      window_h: 24, blocks: 4000, cold_blocks: 500, share: 0.125, limit: 0.01, feeds: [{ feed: feed.id, cold_blocks: 480, share: 0.12 }], more_feeds: 0, unattributed_cold_blocks: 20,
    }),

    // What happened on an edge.
    edge_update_failed: () => on(cabin, "warning", `Edge ${cabin.name}: the update to ${RELEASE} failed`, { result_id: random("full:update", 16), version: RELEASE, stage: "verify", at: ago(6 * HOUR) }),
    edge_activation_failed: () => on(office, "warning", `Edge ${office.name} can't put its new configuration into service; the settings before it stay in use`, {
      target: { config }, part: null, stage: "firewall", reason: "removing the firewall rules first: iptables-restore: Resource temporarily unavailable (os error 11)", dns_ends: null,
    }, "config:" + config),
    recovery_unavailable: () => on(office, "warning", `Edge ${office.name}: a failed activation can't be undone (manifest ${manifest.slice(0, 16)})`, {
      target: manifest, claimed_target: null, reason: "The previous files are gone.", tries: 3, boot: bootOf(office.id),
    }),
    edge_firmware_unsupported: () => on(office, "warning", `Edge ${office.name}: UniFi OS ${firmware} is not supported`, { firmware, problem: `below the minimum ${minimum("UCGF")} for UCGF` }),
    edge_crash_loop: () => on(office, "critical", `Edge ${office.name} keeps restarting`, { starts: 6, boots_in_10_min: 6 }),
    edge_panic: () => on(office, "warning", `Edge ${office.name}: a task panicked`, { event: { task: "log_spool", message: "index out of bounds" } }),
    edge_page_file_refetched: () => ({ ...on(office, "warning", `Edge ${office.name} could not read or verify a page file for ${bundle.name}`, { event: { bundle: bundle.id, missing: true }, provider: null }, bundle.id), bundle: bundle.id }),
    edge_tls_version_refused: () => on(home, "warning", `Edge ${home.name}: ${workstation.mac} offers no TLS 1.3, so listener dot refuses it`, {
      device: workstation.mac, mac: workstation.mac, source_addr: workstation.address, listener: "dot", transport: "dot", sni: "default.dns.example.org", offered: "tls12",
    }, workstation.mac),
    edge_fw_repairs: () => on(office, "warning", `Edge ${office.name}: Picket's firewall rules keep being repaired`, { repairs_last_hour: 14 }),
    upstream_invalid_spike: () => on(office, "warning", `Edge ${office.name}: invalid upstream answers above 1 % of misses`, { invalid: 62, misses: 4100 }),
    edge_key_mismatch: () => on(office, "critical", `A key that isn't edge ${office.name}'s claims its name`, { claimed_name: office.name, key: fingerprint("full:key"), addr: "198.51.100.60" }),
    edge_names_skipped: () => on(home, "warning", `Edge ${home.name}: too many new connections at once to check every name`, { skipped: 12_400, since: ago(3 * HOUR) }),
    lanca_listener_other_root: () => on(office, "warning", `Edge ${office.name} serves listener certificates from another LAN CA root`, {
      current_root: "SHA256:" + hash("full:root"), listeners: [{ listener: "dot", state: "other_root", root: "SHA256:" + hash("full:old-root") }], clock_synced: true,
      hint: "Devices that trust the current root reject this edge's DoT or DoH. An online edge asks for new certificates within moments of a rotation: check that core's clock is synchronised (core refuses every certificate request with 503 until it is) and the edge's log for a certificate it couldn't request or store. An edge whose configuration is held back may keep its old certificates until the hold ends, if the edges' DNS name changed as well.",
    }),
    attribution_unavailable: () => ({ ...on(home, "warning", `Edge ${home.name}: logs name bundle version ${head} of ${bundle.name} whose feed history is gone`, {
      bundle: bundle.id, head, reason: `feed ${feed.id} can no longer be read at run 3`,
    }, `${bundle.id}:${head}`), bundle: bundle.id }),
    attribution_mismatch: () => ({ ...on(home, "warning", `Edge ${home.name}: replay of a query decided by ${common.name} doesn't find the logged decision`, {
      boot: bootOf(home.id), seq: 0, qname: "ads.example.net", qtype: "A", logged: { step: 3, bundle: common.id, key: "ads.example.net" }, replayed: null, reason: "ladder", record: "",
    }, common.id), bundle: common.id }),
    transition_false_block: () => transition("block", { leftover_objects: [], mixed_state: false, leftover_revisions: [] }),
    transition_false_allow: () => transition("allow", {}),

    // UniFi.
    unifi_read_failed: () => on(home, "warning", `Edge ${home.name}: the UniFi controller read failed (capability_lost); the last complete snapshot stays in force`, {
      read_id: random("full:read", 16), code: "capability_lost", detail: "the read lacks client groups, device tags or adoption state that the last snapshot had; that snapshot stays in force",
    }),
    unifi_snapshot_stale: () => on(cabin, "warning", `Edge ${cabin.name}: UniFi controller reconciliation has stopped`, { observed_at: ago(6 * HOUR), max_age_s: 86_400 }),
    unifi_snapshot_expired: () => on(cabin, "critical", `Edge ${cabin.name}: no complete UniFi controller read within the maximum age; it refuses DNS`, { observed_at: ago(26 * HOUR), max_age_s: 86_400 }),
    unifi_profiles_lost: () => on(cabin, "critical", `Edge ${cabin.name}: its UniFi controller changed. Until it is confirmed again, Cabin LAN has no profile, so DNS is refused there`, {
      without_profile: { [NETWORK.cabin]: "Cabin LAN" }, without_additional: {}, without_access: {},
      steps: "In Networks, check that these are the networks you expect. If UniFi still lists them, confirm their profile and destination access there. If it lists them as new networks, set the profile and destination access of the new ones, and for the old entries remove the assignments and turn the destination access off.",
    }),
    unifi_version_unsupported: () => on(cabin, "warning", `Edge ${cabin.name}: UniFi Network 10.0.0 is older than Picket supports (${minNetwork} or later)`, {
      version: "10.0.0", min: minNetwork,
      steps: 'Update the Network application in UniFi\'s Control Plane. A factory reset of the gateway brings back the older version it came with. Behind picket-unifi-guard UniFi offers no update: see "Supported versions" in docs/unifi-controller.md.',
    }),
    unifi_profile_object: () => on(home, "warning", `Edge ${home.name}: UniFi client group "Picket:Default:old-office" matches no profile`, { kind: "client_group", id: oldGroup, name: "Picket:Default:old-office", reason: "untracked" }, oldGroup),
    unifi_member_without_client: () => on(home, "warning", "UniFi group member has no client record", {
      generation: random("generation:home", 16), mac: STRANGER, groups: [{ id: random("full:kids-group", 24), name: "Picket:Default:kids", profile: "kids" }],
    }, STRANGER),

    // Core and what it connects to.
    proxy_unreachable: () => plain(proxy.id, "warning", `Core can't reach proxy ${proxy.name}; its connections through it fail (check the proxy's reachable_from)`, { proxy: proxy.id, error: PROXY_DOWN }),
    release_invalid: () => plain("", "critical", `The edge release ${RELEASE} bundled with core fails its signature check`, { version: RELEASE, failures: ["aarch64: no trusted signature for edge release manifest"] }),
    core_disk_low: () => plain("", "warning", "Little free space for core's data or logs", { free_bytes: 1_610_612_736, total_bytes: CORE_DISK, directory: "/data", logs_paused: false, logs_pause_below_bytes: 536_870_912 }),
    ui_auth_failures: () => plain("198.51.100.77", "warning", "Repeated failed UI sign-ins from 198.51.100.77", { ip: "198.51.100.77", failures: 10, window: "10m" }),
    alert_evidence_full: () => plain("", "warning", "Alert evidence is over 80 % of alerts.evidence_total_mib", { used_bytes: 109_051_904, total_bytes: 134_217_728 }),
    lookup_provider_auth_failed: () => plain(quad9.id, "warning", `Lookup provider ${quad9.name} credentials failed`, {
      provider: quad9.id, failed_on_core: true, failed_on_edges: [home.id], retry_at: iso(Math.round((now + HOUR) / MINUTE) * MINUTE),
    }),
    lookup_self_test_failed: () => plain(quad9.id, "warning", `Lookup provider ${quad9.name} failed its self-test twice`, {
      provider: quad9.id, provider_name: quad9.name, name: "isitblocked.org", expect: "block", result: "wrong", verdict: "clean", reason: null, detail: null, why: null,
      flush: { action: `lookup-providers/${quad9.id}/flush`, label: "Flush cached verdicts" },
    }),
    dnssec_unavailable: () => plain("", "warning", "DNSSEC validation is stalled: candidates wait and none is validated", {
      waiting: 240, group: "cloudflare", members: [presetServer("cloudflare", "cloudflare", "cloudflare--dot-v4a")],
      hint: "Validation fetches chains from core through the upstream group dnssec.group, over DNS over TLS or DNS over HTTPS. Check that the group holds DoT or DoH upstreams only, that core's host can reach them (core's queries pass the gateway's forward rules like any other host's), and that each member's certificate verifies against its trust store or the public roots. If core runs behind a UniFi gateway with a Picket edge, the edge's PicketEdge:DNS-Ext:* and PicketEdge:DNS-App:* policies reject this DoT and DoH unless an administrator ALLOW rule for core's address sits above them; see docs/unifi-controller.md.",
    }),

    // Conditions an edge reports.
    edge_upstream_down: () => condition("upstream_down", "every upstream of group Home LAN is down", { key: GROUP.lan }),
    edge_redirect_missing: () => condition("redirect_missing", "Picket can't verify that every ipv4 DNS query on br20 is intercepted (the gateway's addresses can't be read); clients there may use another resolver and bypass its DNS filtering", {
      key: "ipv4", detail: { interfaces: ["br20"], reason: "the gateway's addresses can't be read" }, severity: "critical",
      steps: "Picket couldn't check ipv4 DNS interception on the redirected networks (br20) at all, so clients on these networks may use another resolver and bypass Picket's DNS filtering. It checks again every few seconds; if this persists, see picket-edge-helper's log on the edge.",
    }),
    edge_helper_unreachable: () => condition("helper_unreachable", "picket-edge-helper is unreachable"),
    edge_unifi_conflict: () => condition("unifi_conflict", "a UniFi setting conflicts with Picket (dns_shield)", { key: "dns_shield" }),
    edge_listener_failed: () => condition("listener_failed", `it doesn't answer DNS over TLS: ${PORT_TAKEN}`, {
      key: "dot", detail: PORT_TAKEN,
      steps: 'Devices that use DNS over TLS get no answers from this edge. If another process on the gateway holds port 853 (ss -ltnup shows it), stop it. The edge keeps trying to open the port. Or set another port, which then applies to all edges: change "Gateway DNS over TLS port" under Administration → Gateway DNS ports.',
    }),
    edge_ssd_unavailable: () => condition("ssd_unavailable", "the SSD is unavailable", { detail: "unmounted" }),
    edge_memory_low: () => condition("memory_low", "memory is low", { detail: 468_713_472 }),
    edge_fw_set_full: () => condition("fw_set_full", "firewall set picket4 is nearly full", { key: "picket4" }),
    edge_spool_evicting: () => condition("spool_evicting", "the log spool is evicting records", { detail: "ssd_dir" }),
    edge_helper_disabled: () => condition("helper_disabled", "Picket's firewall rules are disabled (picket-edge-helper disable)", { severity: "critical" }),
    edge_fw_layout_unknown: () => condition("fw_layout_unknown", "no place for the firewall check on br20 (ipv4: matches Picket can't read); where UniFi blocks this network by default, its clients may not be able to open new connections", {
      key: "br20", detail: { ipv4: "matches Picket can't read" },
      steps: "DNS goes on answering, but Picket may not be able to let this network's clients through a Block All policy, so they can't open new connections there. If the reason in the title is about a rule, look in the UniFi Network app, under Settings → Policy Table, at the firewall policies of the network's zone, above and below its Block All, and change, move or remove that one: usually the one changed last. Picket checks again every few seconds. If the reason is another one, such as a table that can't be read, and it stays so, see picket-edge-helper's log on the edge.",
    }),
    edge_fw_catch_all: () => condition("fw_catch_all", "br20 (IPv4)'s catch-all isn't a Block All policy with action Reject", {
      key: "br20:ipv4", detail: "allow", severity: "critical",
      steps: "Add a Block All policy with action Reject for every connection state as the catch-all of br20 (IPv4)'s zone → External chain in the UniFi Network app.",
    }),
    edge_fw_drift: () => condition("fw_drift", "kernel firewall entries differ from the edge's own", { detail: { missing: 4, unknown: 1, longer: 0 } }),
    edge_firmware_check_failed: () => condition("firmware_check_failed", "the self-check after a firmware change failed", { detail: { from: "UCGF.ipq9574.v5.1.12.0000000.000000.0000", to: firmware, failed: ["redirect"] } }),
    edge_cold_unchecked: () => ({ ...on(office, "warning", `Edge ${office.name}: it can't check names against bundle ${bundle.name}, and REFUSES those that may be blocked (the drive answers too slowly)`, {
      condition: "cold_unchecked", key: bundle.id, since: ago(5 * HOUR), detail: { reason: "slow" }, profiles: [profile.name],
      steps: "Devices get SERVFAIL for these names and ask again, so that no blocked name gets through. A lookup whose scope names the bundle isn't made for them either; with fail_mode open the name is answered all the same. Names that a list in memory blocks, that a rule allows or that the edge answers itself work as ever. The edge gets the files back from its SSD, or from core onto the gateway's own storage. If it lasts, see whether the edge reaches core and has free space. Until then, allow a name that must work.",
    }, bundle.id), bundle: bundle.id }),
    edge_secrets_unavailable: () => condition("secrets_unavailable", "it can't use the secrets core sent (they can't be opened with its key); lookups that need them fail until it can", {
      detail: { reason: "unopened" },
    }),
    edge_oom_killed: () => condition("oom_killed", "picket-edge was killed for want of memory", { detail: { at: ago(5 * HOUR), source: "systemd" } }),
    edge_start_fallback: () => condition("start_fallback", "DNS is off on purpose: it can't load its filter, because starting with its stored configuration crashed it (3 crashes in a row)", {
      detail: { crashes: 3, cause: "panic", config: config.slice(0, 16), at: ago(5 * HOUR) }, severity: "critical",
      steps: "The edge tries the current configuration as soon as it has it; its rollout status shows why that doesn't run. Change the configuration, for example remove the block list named there, and the edge tries it at once. If it crashes with every configuration, update the edge to another release.",
    }),
    edge_diag_off_ssd: () => condition("diag_off_ssd", "diagnostics can't be written to its SSD and go to the gateway's own storage (the SSD is down to its free-space floor)", { detail: { reason: "floor" } }),
    edge_spool_off_ssd: () => condition("spool_off_ssd", "its log spool writes bulk records to the gateway's own storage instead of its SSD (there is no room for them on the SSD)", { key: "bulk", detail: { reason: "no_room" } }),
    edge_bundles_off_ssd: () => condition("bundles_off_ssd", "it keeps its lists on the gateway's own storage while its SSD is down", { key: "copy", detail: { state: "in_use", reason: "" } }),
    edge_proxy_unreachable: () => condition("proxy_unreachable", `it can't reach proxy ${proxy.name}; the upstream groups and lookup providers that route through it fail there (check the proxy's reachable_from)`, {
      key: proxy.id, detail: { error: PROXY_DOWN },
    }),
    edge_unifi_assignment: () => condition("unifi_assignment", "its UniFi assignment expired; it refuses DNS", {
      key: "expired", detail: { assignment: hash("full:assignment"), expires_at: Math.floor((now - 5 * HOUR) / 1000), ahead_s: null }, severity: "critical", edge: cabin,
    }),
    edge_unifi_controller: () => condition("unifi_controller", "its UniFi controller refuses the API key, or there is none (unauthorized): set a new key; it refuses DNS until a complete read", {
      key: "unauthorized", detail: { detail: "https://cabin.example/proxy/network/integration/v1/sites: the API key was refused" }, edge: cabin,
    }),
    edge_unifi_assignment_conflict: () => condition("unifi_assignment_conflict", `client ${DEVICE.laptop}'s UniFi groups map to several profiles, none its network's; it is refused`, { key: "group:" + DEVICE.laptop, detail: { assignment: hash("full:assignment"), profiles: ["kids", "guests"], profile_count: 2 }, edge: home }),
    edge_unifi_nat: () => condition("unifi_nat", "a UniFi DNS redirect rule a network needs isn't created yet", {
      key: "missing", detail: { keys: [random("full:nat", 32)] }, edge: home,
      steps: "Check the gateway's UniFi controller write permissions and Policy Table NAT rules for port 53 (target port 5335). Remove any conflicting rule or dismiss released entries once checked.",
    }),
    edge_external_health_failed: () => condition("external_health_failed", "external health check resolver-reachable is stale", {
      key: "resolver-reachable", detail: { status: "stale", summary: "health check report is stale (max age 900s)", max_age_secs: 900 },
    }),
    edge_external_health_repaired: () => condition("external_health_repaired", "external health check boot-script repaired drift", {
      key: "boot-script", detail: { summary: "The boot script was missing", repaired_issues: ["boot script restored"], repair_count: 1, last_repair_at_unix: Math.floor((now - 5 * HOUR) / 1000) },
    }),
    edge_ap_guard_deploy_failed: () => condition("ap_guard_deploy_failed", `AP guard deployment failed for ${accessPoint.name}`, {
      key: accessPoint.mac, detail: { name: accessPoint.name, model: "UX", version: RELEASE, error: "SSH connection refused", failures: 3 }, edge: home,
      steps: "Verify that Device SSH Authentication is enabled in UniFi Network (or configure ap_guard.ssh_key_path in edge.json) and that the access point is reachable from the gateway.",
    }),
    edge_ap_guard_left_behind: () => condition("ap_guard_left_behind", `AP guard may still be on ${formerAccessPoint.name}, which is no longer a target for it`, {
      key: formerAccessPoint.mac, detail: { name: formerAccessPoint.name, error: "SSH connection timed out" }, edge: home,
      steps: "The edge checks every hour. While UniFi lists the access point as adopted, make sure it is connected and that Device SSH Authentication is enabled. If UniFi no longer lists it, the edge stops after about a week and this message goes: if the access point was reset, nothing is left to do; otherwise remove the guard by hand, over SSH as root: /data/picket-unifi-guard/picket-unifi-guard uninstall && rm -rf /data/picket-unifi-guard",
    }),
    edge_name_reader_down: () => condition("name_reader_down", "its reader of connection names isn't working, so blocked names reached by address go unnoticed (UniFi doesn't count connections: switch on Traffic Identification there)", { detail: { reason: "accounting_off" } }),
    edge_state_not_saved: () => condition("state_not_saved", "it can't store its state, so changes to UniFi clients and updates wait (no space is free in its data directory)", {
      detail: { reason: "no_room" },
      steps: "Free space in the edge's data directory (/data/picket/var on a UniFi gateway; df -h /data/picket/var shows how much is left). If it is read-only or writes to it fail, check the gateway's storage. DNS goes on. This ends by itself once the edge can write again. Until then a requested change to a UniFi client, device or group waits, and expires after 15 minutes. If you can, don't restart the gateway or the edge before that: the edge would start with the configuration and assignment it stored last, and may refuse DNS until it reaches core.",
    }),
    edge_update_result_unread: () => condition("update_result_unread", "it can't read how its last update ended, so it installs no update", {
      steps: "On the gateway, look at bin/update-result.json in Picket's install directory (/data/picket/bin/update-result.json on a UniFi gateway); picket-edge's log says why it can't be read. If its permissions are wrong, set them back so that the edge's user can read it. If reading it gives an input/output error, check the gateway's storage. The edge tries again every few seconds.",
    }),

    edge_fw_ack_late: () => on(home, "warning", `Edge ${home.name}: 17 late firewall confirmations in the last 5 min`, {
      observed: 17, reports: 4, window_s: 300,
      steps: `Check gateway CPU load and picket-edge-helper logs on ${home.name}. If sustained delays continue under normal traffic, review the gateway's firewall acknowledgement wait (ack_wait_ms) or per-network confirm_before_answer setting.`,
    }),
    dns_redirect_repaired: () => redirect(false),
    dns_redirect_exposure: () => redirect(true),
    safety_finding: () => ({ key: `warn-common:${feed.id}`, severity: "info", title: `Feed ${feed.name} lists names warn bundle Common warninglist warns about`, feed: feed.id,
      details: { by_bundle: "warn-common", pair: feed.id, new: 2, sample: ["example.com", "example.org"], open_findings: 2 } }),
    safety_check_incomplete: () => ({ key: "warn-common", severity: "warning", title: "Safety check against Common warninglist could not run", bundle: "warn-common",
      details: { reference: "warn-common", reason: "reference_too_large", over: "patterns", count: 200_001, limit: 200_000 } }),
    crosscheck_paused: () => plain("", "warning", "Independent DNS checks paused", {
      group: "cloudflare", status: "paused", reason: "Cloudflare also answers the devices' queries, so it can't check them independently.",
      conflicts: [{ code: "same_operator", detail: "cloudflare", forwarding_groups: ["cloudflare-security"], forwarding_upstream: "cloudflare-security--dot-v4a", message: "Cloudflare also answers the devices' queries, so it can't check them independently.", upstream: "cloudflare--dot-v4a" }],
    }),
    lookup_provider_down: () => plain(quad9.id, "warning", `Lookup provider ${quad9.name} is down`, {
      provider: quad9.id, breaker_open: false, breaker_open_on_core: false, breaker_open_on_edges: [], paused: true, paused_on_core: true, paused_on_edges: [], refused_on_core: true, refused_on_edges: [],
      paused_until: iso(now + 4 * MINUTE), retry_at: iso(now + 4 * MINUTE), plugin_error: null,
    }),
    feed_provider_down: () => ofProvider(`Feed provider ${provider.name}: every check is failing`, { since: ago(5 * HOUR), last_error: "the server answered 503", plugin_in_place_of: null }),
  };
}
