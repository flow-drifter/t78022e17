// The settings registry against core's OpenAPI document: every key core stores has words here,
// a save names stored keys whole, and the alert delays the page offers are the ones the document
// states.
import { describe, expect, it } from "vitest";
import { ApiError } from "@/api/errors";
import { componentSchema, fieldDescription, openapiRoot, queryEnum } from "@/lib/openapi";
import { deref } from "@/lib/schema";
import type { JSONSchema } from "@/lib/schema";
import { delayRows, statedDelays, statedMinutes } from "./alert-delays";
import { FIELD_KEYS, MANAGED_KEYS, RESET, SETTING, SETTINGS, STORED, changesOf, defaultOf, isDefault, movedKeys, patchOf, pinMoves, sameValue, settingsRefusal, undoesPins, validate, valuesOf } from "./model";

/** The keys core stores, read off `SettingsPatch`: the nodes a patch may send as `null` (settings.rs KEYS). */
function storedKeys(schema: JSONSchema | undefined, path: string[] = []): string[] {
  const s = deref(schema, openapiRoot);
  const variants = s.anyOf ?? [];
  const nullable = variants.some((v) => typeof v === "object" && v.type === "null");
  // A section `null` resets whole (#71: the cross-check), stored per field: its fields are the keys.
  const section = path.length === 1 && FIELD_KEYS.includes(path[0] ?? "") ? variants.find((v) => typeof v === "object" && v.type === "object") : undefined;
  if (section && typeof section === "object") return Object.entries(section.properties ?? {}).flatMap(([k, v]) => storedKeys(v, [...path, k]));
  if (nullable) return [path.join(".")];
  return Object.entries(s.properties ?? {}).flatMap(([k, v]) => storedKeys(v, [...path, k]));
}

describe("the settings registry", () => {
  it("has an entry for every key core stores, and no other", () => {
    const stored = storedKeys(componentSchema("SettingsPatch")).filter((k) => k !== "lanca.rotate_from");
    expect(stored.length).toBeGreaterThan(40);
    // A setting shown whole but stored per field (#71: the cross-check) stands for its fields.
    const shown = [...SETTINGS.map((s) => s.key), ...MANAGED_KEYS].flatMap((k) => (FIELD_KEYS.includes(k) ? stored.filter((x) => x.startsWith(`${k}.`)) : [k]));
    expect(stored.filter((x) => x.startsWith("crosscheck."))).toHaveLength(6);
    expect(shown.sort()).toEqual([...stored].sort());
  });

  it("knows a default for every setting, from core's document", () => {
    for (const s of SETTINGS) expect(defaultOf(s.key), s.key).not.toBeUndefined();
    const values = valuesOf({});
    for (const s of SETTINGS) expect(isDefault(s.key, values[s.key]), s.key).toBe(true);
    expect(validate(values)).toEqual({});
  });

  it("says when the session limits apply in the words core's document uses", () => {
    // Keep the service restart warnings separate from live session limits.
    for (const f of ["session_idle", "session_lifetime"]) expect(fieldDescription("WebSettings", f)).toMatch(/Applies at once/);
    expect(SETTINGS.filter((s) => s.applies === "sessions").map((s) => s.key)).toEqual(["web.session_idle", "web.session_lifetime"]);
    expect(SETTINGS.filter((s) => s.applies === "restart").map((s) => s.key)).toEqual(["web.port", "web.bind", "web.tls", "web.cert_file", "web.key_file", "downloads.port", "downloads.bind", "downloads.http_port", "metrics.enabled", "metrics.port", "metrics.bind", "edge_api.port", "edge_api.bind"]);
  });

  it("treats durations by their length, however they are written", () => {
    expect(sameValue("retention.metrics", "3d", "72h")).toBe(true);
    expect(isDefault("retention.metrics", "72h")).toBe(true);
    expect(isDefault("retention.metrics", "1d")).toBe(false);
  });
});

describe("what a save sends", () => {
  const base = valuesOf({ web: { port: 9443 }, alerts: { delays: { edge_offline: "10m", feed_down: "2h" } } });

  it("names only the changed keys, each whole, nested as core takes them", () => {
    const next = { ...base, "retention.metrics": "1d", crosscheck: { ...(base.crosscheck as object), max_per_minute: 30 } };
    const changes = changesOf(base, next);
    expect(Object.keys(changes).sort()).toEqual(["crosscheck", "retention.metrics"]);
    // #71: the cross-check's fields are stored one by one; only the one that changed is sent.
    expect(patchOf(changes)).toEqual({ retention: { metrics: "1d" }, crosscheck: { max_per_minute: 30 } });
  });

  it("sends a value typed in that equals the default as typed; only Reset sends null", () => {
    expect(changesOf(base, { ...base, "web.port": 8443 })).toEqual({ "web.port": 8443 });
    expect(changesOf(base, { ...base, "web.port": 8443, [RESET]: ["web.port"] })).toEqual({ "web.port": null });
    // Reset, then a value typed again: the typed value goes.
    expect(changesOf(base, { ...base, "web.port": 7000, [RESET]: ["web.port"] })).toEqual({ "web.port": 7000 });
  });

  it("resets one cross-check field as null, and a whole Reset as the setting's null alone (#71)", () => {
    const cc = { ...(base.crosscheck as object), max_per_minute: 120 };
    const from = { ...base, crosscheck: cc };
    const field = { ...from, crosscheck: { ...cc, max_per_minute: 60 }, [RESET]: ["crosscheck.max_per_minute"] };
    expect(patchOf(changesOf({ ...from, [STORED]: ["crosscheck.max_per_minute"] }, field))).toEqual({ crosscheck: { max_per_minute: null } });
    // Not stored when the form was read (edited and Reset in one draft): the reset still goes.
    expect(patchOf(changesOf(from, field))).toEqual({ crosscheck: { max_per_minute: null } });
    // The field, then the whole cross-check: every stored field goes back to its default.
    const whole = { ...field, crosscheck: defaultOf("crosscheck"), [RESET]: ["crosscheck.max_per_minute", "crosscheck"] };
    expect(patchOf(changesOf({ ...from, [STORED]: ["crosscheck.max_per_minute", "crosscheck.enabled"] }, whole))).toEqual({ crosscheck: null });
  });

  it("counts a pin or unpin of a setting the form holds as moved, and says when a save undoes it (#249)", () => {
    const read = (...stored: string[]) => valuesOf({}, stored);
    // Keys managed on other pages are not the form's.
    expect(movedKeys(read(), read("lanca.zones", "default_profile"))).toEqual([]);
    expect(movedKeys(read(), read("crosscheck.max_per_minute", "retention.metrics"))).toEqual(["retention.metrics", "crosscheck"]);
    expect(movedKeys(read("web.port"), read())).toEqual(["web.port"]);
    const pinned = pinMoves("crosscheck", read("crosscheck.enabled"), read("crosscheck.enabled", "crosscheck.max_per_minute"));
    expect(pinned).toEqual({ set: ["crosscheck.max_per_minute"], reset: [] });
    // Only what the save sends for the pinned field counts.
    expect(undoesPins("crosscheck", null, pinned)).toBe(true);
    expect(undoesPins("crosscheck", { max_per_minute: null }, pinned)).toBe(true);
    expect(undoesPins("crosscheck", { negative: false }, pinned)).toBe(false);
    expect(undoesPins("crosscheck", undefined, pinned)).toBe(false);
    const unpinned = pinMoves("web.port", read("web.port"), read());
    expect(unpinned).toEqual({ set: [], reset: ["web.port"] });
    expect(undoesPins("web.port", 8443, unpinned)).toBe(true);
    expect(undoesPins("web.port", null, unpinned)).toBe(false);
  });

  it("removing one alert delay sends the whole map without that kind", () => {
    const next = { ...base, "alerts.delays": { feed_down: "2h" } };
    expect(patchOf(changesOf(base, next))).toEqual({ alerts: { delays: { feed_down: "2h" } } });
  });

  it("gives core's refusals to the settings they name", () => {
    const issue = (id: string, message: string) => ({ severity: "error" as const, entity: "settings", id, field: null, code: "bad_setting", message });
    const e = settingsRefusal(new ApiError(422, "validation", "invalid", [issue("web.port", "must not be 0"), issue("crosscheck.group", "the cross-check needs a resolver"), issue("crosscheck.max_per_minute", "must be between 1 and 100000"), issue("lanca.zones", "not here")])) as ApiError;
    expect(e.fieldErrors()).toEqual({ "web.port": "must not be 0", crosscheck: "the cross-check needs a resolver; must be between 1 and 100000" });
    expect(e.issues.filter((i) => !i.field).map((i) => i.message)).toEqual(["lanca.zones: not here"]);
  });
});

describe("the page's own checks keep core's bounds (settings.rs `validate`)", () => {
  const defaults = valuesOf({});
  const problems = (patch: Record<string, unknown>) => validate({ ...defaults, ...patch });
  const cc = defaults.crosscheck as Record<string, unknown>;

  it("takes every default, so a setting left alone never blocks a save", () => {
    expect(problems({})).toEqual({});
  });

  it("takes an audit's repeat time of up to 30 days, as core does (`check_window`)", () => {
    // 14 days is valid to core: a page that capped it at 7 would refuse every save while it is stored.
    expect(problems({ "dnssec.dedupe_window": "14d", crosscheck: { ...cc, dedupe_window: "14d" } })).toEqual({});
    expect(problems({ "dnssec.dedupe_window": "30d", crosscheck: { ...cc, dedupe_window: "30d" } })).toEqual({});
    expect(problems({ "dnssec.dedupe_window": "31d" })).toEqual({ "dnssec.dedupe_window": "Enter a time between 1 minute and 30 days." });
    expect(problems({ crosscheck: { ...cc, dedupe_window: "31d" } }).crosscheck).toMatch(/between 1 minute and 30 days/);
    expect(problems({ "dnssec.dedupe_window": "30s" })).toHaveProperty(["dnssec.dedupe_window"]);
  });

  it("sets no upper bound where core sets none: how often browser lists are rebuilt", () => {
    expect(problems({ "lists.profile_recheck_interval": "400d" })).toEqual({});
    expect(problems({ "lists.profile_recheck_interval": "30s" })).toEqual({ "lists.profile_recheck_interval": "Enter a time of at least 1 minute." });
  });

  it("keeps the session limits' bounds: 5 minutes to 7 days idle, at least that and at most 30 days in all", () => {
    expect(problems({ "web.session_idle": "7d", "web.session_lifetime": "30d" })).toEqual({});
    expect(problems({ "web.session_idle": "8d" })).toHaveProperty(["web.session_idle"]);
    expect(problems({ "web.session_idle": "2h", "web.session_lifetime": "1h" })).toEqual({ "web.session_lifetime": "The longest sign-in cannot be shorter than the inactivity time." });
    expect(problems({ "web.session_lifetime": "31d" })).toHaveProperty(["web.session_lifetime"]);
  });

  it("takes a UniFi OS version with a leading v, as core does (`parse_firmware_version`)", () => {
    expect(problems({ "edges.min_firmware": [{ target: "UCGF", min: "v6.0.17" }, { target: "UDM", min: "5" }] })).toEqual({});
    for (const min of ["6.x", "", "6..1", "six"]) expect(problems({ "edges.min_firmware": [{ target: "UCGF", min }] }), min).toHaveProperty(["edges.min_firmware"]);
    expect(problems({ "edges.min_firmware": [{ target: "", min: "6.0" }] })).toHaveProperty(["edges.min_firmware"]);
  });

  it("takes only IP addresses written out as this server's extra addresses, not ranges (`normalize_web_addresses`)", () => {
    expect(problems({ "web.addresses": ["192.168.1.10", "fd00::10"] })).toEqual({});
    expect(problems({ "web.addresses": ["192.168.1.0/24"] })["web.addresses"]).toBe("Every entry must be one IP address, written out; a range is not accepted here. Not an address: 192.168.1.0/24.");
    for (const a of ["0.0.0.0", "255.255.255.255", "224.0.0.1", "::", "ff02::1"]) expect(problems({ "web.addresses": [a] })["web.addresses"], a).toMatch(/Not an address a server is reached at/);
  });

  it("requires a separate port for each active listener and one address per bind", () => {
    expect(problems({ "edge_api.bind": "0.0.0.0" })["edge_api.bind"]).toMatch(/one local IP/);
    expect(problems({ "edge_api.bind": "2001:db8::2" })).toEqual({});
    for (const address of ["fe80::1", "febf::2", "::ffff:192.0.2.1", "0:0:0:0:0:ffff:c000:201"]) {
      expect(problems({ "edge_api.bind": address })["edge_api.bind"]).toMatch(/one local IP/);
    }
    expect(problems({ "web.bind": "192.0.2.1/24" })["web.bind"]).toMatch(/one local IP/);
    expect(problems({ "downloads.bind": "2001:db8::1", "metrics.bind": null })).toEqual({});
    expect(problems({ "downloads.port": 9000, "downloads.http_port": 9000 })["downloads.http_port"]).toMatch(/already used/);
    expect(problems({ "metrics.enabled": true, "metrics.port": 9000, "downloads.port": 9000 })["metrics.port"]).toMatch(/already used/);
    expect(problems({ "metrics.enabled": false, "metrics.port": 9000, "downloads.port": 9000 })).toEqual({});
  });

  it("asks for the shared upstream group core's resolver and the cross-check name, as core does (#11)", () => {
    expect(problems({ resolver: { group: "quad9-dot" } })).toEqual({});
    expect(problems({ resolver: { group: "" } }).resolver).toBe("Choose the upstream group core asks, or use the host's resolver.");
    expect(problems({ crosscheck: { ...cc, enabled: true, group: "quad9-dot" } })).toEqual({});
    // settings.rs `validate`: on without a group, or a group named by an empty id.
    expect(problems({ crosscheck: { ...cc, enabled: true, group: null } }).crosscheck).toBe("The cross-check needs an upstream group.");
    expect(problems({ crosscheck: { ...cc, enabled: false, group: "" } }).crosscheck).toBe("Choose the cross-check's upstream group.");
    expect(problems({ crosscheck: { ...cc, enabled: false, group: null } })).toEqual({});
  });

  it("names a delay that has no time by the words its row shows, and keeps core's 7 days", () => {
    expect(problems({ "alerts.delays": { edge_offline: "7d", feed_down: "0s" } })).toEqual({});
    expect(problems({ "alerts.delays": { edge_offline: "" } })["alerts.delays"]).toBe('"An edge is offline" has no time: enter one, or Reset it to its default.');
    expect(problems({ "alerts.delays": { feed_down: "8d" } })["alerts.delays"]).toBe('The delay for "A feed cannot be downloaded" must be at most 7 days.');
  });

  it("keeps the other bounds core states", () => {
    const bounds: [string, number, number][] = [
      ["feeds.max_download_mib", 1, 4096],
      ["feeds.max_per_provider", 1, 1000],
      ["lookups.verdict_delta_s", 10, 86_400],
      ["dnssec.max_per_minute", 1, 100_000],
      ["alerts.evidence_per_alert", 10, 100_000],
      ["alerts.evidence_total_mib", 1, 65_536],
      ["alerts.feed_stale_days", 1, 3650],
      ["retention.raw_downloads_previous", 0, 64],
    ];
    for (const [key, min, max] of bounds) {
      expect(problems({ [key]: min }), key).toEqual({});
      expect(problems({ [key]: max }), key).toEqual({});
      expect(problems({ [key]: min - 1 }), key).toHaveProperty([key]);
      expect(problems({ [key]: max + 1 }), key).toHaveProperty([key]);
    }
    for (const key of Object.keys(SETTING).filter((k) => k.startsWith("retention.") && SETTING[k]!.control.kind === "duration")) {
      expect(problems({ [key]: "1h" }), key).toEqual({});
      expect(problems({ [key]: "366d" }), key).toEqual({});
      expect(problems({ [key]: "59m" }), key).toHaveProperty([key]);
      expect(problems({ [key]: "367d" }), key).toHaveProperty([key]);
    }
  });
});

describe("delays before alerting", () => {
  // Core's own test parses the same sentence for its table of defaults (web/openapi.rs).
  const STATED: Record<string, number> = {
    edge_offline: 5,
    edge_cold_unchecked: 5,
    edge_upstream_down: 2,
    edge_redirect_missing: 2,
    edge_fw_layout_unknown: 2,
    edge_fw_catch_all: 2,
    edge_helper_unreachable: 1,
    edge_unifi_controller: 1,
    edge_unifi_nat: 1,
    edge_proxy_unreachable: 1,
    edge_ssd_unavailable: 10,
    edge_diag_off_ssd: 10,
    edge_spool_off_ssd: 10,
    upstream_invalid_spike: 5,
    feed_down: 60,
    feed_provider_down: 60,
    sqs_queue_down: 60,
    dnssec_unavailable: 60,
    lookup_provider_down: 15,
    lanca_listener_other_root: 10,
  };

  it("reads all stated defaults from the committed OpenAPI document", () => {
    expect(Object.fromEntries([...statedDelays()].map(([k, s]) => [k, s / 60]))).toEqual(STATED);
    const kinds = queryEnum("/api/ui/v1/alerts", "kind");
    for (const k of Object.keys(STATED)) expect(kinds, k).toContain(k);
  });

  it("reads a clause's minutes as the first number before the word min, in one pass", () => {
    expect(statedMinutes(" `edge_upstream_down`, `edge_redirect_missing` 2 min")).toBe(2);
    expect(statedMinutes("`a` 10min")).toBe(10);
    expect(statedMinutes("`a` 3 minutes; `b` 4 min")).toBe(4);
    expect(statedMinutes("v2 of `a`, 12 3 min")).toBe(3);
    expect(statedMinutes("`a` 5 m")).toBeNull();
    expect(statedMinutes("no number")).toBeNull();
    // A long run of digits is scanned once (a backtracking regex retried it from every digit).
    const many = "1".repeat(200_000);
    expect(statedMinutes(`${many}x`)).toBeNull();
    expect(statedMinutes(`${many} min`)).toBe(Number(many));
  });

  it("offers a delay for the stated kinds only, and lists stored delays of other kinds apart", () => {
    const { rows, others } = delayRows({ edge_offline: "10m", core_disk_low: "5m" });
    expect(rows).toHaveLength(Object.keys(STATED).length);
    expect(rows.find((r) => r.kind === "edge_offline")).toMatchObject({ stored: "10m", defaultS: 300 });
    expect(rows.every((r) => r.label !== r.kind)).toBe(true);
    expect(others).toEqual([{ kind: "core_disk_low", stored: "5m" }]);
    // A temporary allow is history, not a condition: no delay is offered for one (issue 79).
    expect(rows.some((r) => r.kind.includes("allow"))).toBe(false);
  });

  it("has words for every setting", () => {
    expect(SETTINGS.length).toBeGreaterThan(30);
    for (const s of Object.values(SETTING)) {
      expect(s.label.length, s.key).toBeGreaterThan(3);
      expect(s.help.length, s.key).toBeGreaterThan(20);
    }
  });
});
