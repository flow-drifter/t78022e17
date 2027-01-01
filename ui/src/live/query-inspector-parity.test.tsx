import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { bundleStep, checkRoute, checksAsked, nameCheck, undecided } from "@/test/name-check";
import { openSocket, socket } from "@/test/sockets";
import { baseQueryRoutes, makeLog, makeTotals, renderLive } from "./queries-test-helpers";

function makeDnssecBogusAlert(params: {
  id: number;
  name: string;
  title: string;
  at: string;
  group: string;
}) {
  return {
    id: params.id,
    kind: "dnssec_bogus",
    dedupe_key: `dnssec_bogus:${params.name}`,
    title: params.title,
    type: "security",
    area: "traffic",
    severity: "critical",
    edge: "e-home",
    state: "open",
    count: 1,
    first_seen: params.at,
    last_seen: params.at,
    resolved_by_hand: false,
    details: {
      zone: params.name,
      names: [
        {
          name: params.name,
          qtype: "A",
          edges: ["e-home"],
          clients: ["192.0.2.15"],
          resolved_by: [{ edge: "e-home", client: "192.0.2.15", group: params.group }],
        },
      ],
    },
  };
}

function makeDetail(
  overrides: Partial<Record<string, unknown>> & { id: string; qname: string; decision: string },
) {
  const base = makeLog(overrides);
  return {
    ...base,
    ctag: "family",
    device_id: null,
    device_context: null,
    upstream: null,
    fw: null,
    us: { total: 950, filter: 45 },
    context: {
      profile_selection: { listener: "lan", reason: "network_profile" },
      policy: {
        edge_config: "cfg-1122334455667788",
        edge_config_recorded: "cfg-1122334455667788",
        bundles: {},
      },
      since: { profile_changed: false, bundle_changed: [], complete: true },
    },
    response: {
      incomplete: false,
      approximate: false,
      records: [],
      decoded: null,
    },
    answer: null,
    attribution: null,
    would_blocks: [],
    lookups: [],
    trace: {
      spans: [
        {
          id: 0,
          parent: null,
          operation: "admission",
          source: "listener",
          outcome: "ok",
          start_us: 0,
          duration_us: 80,
        },
      ],
      delivery: null,
      truncated: false,
    },
    async_waterfall: null,
    ...overrides,
  };
}

function inspectorRoutes(detail: Record<string, unknown>, extra: Route[] = []): Route[] {
  const id = String(detail.id);
  return baseQueryRoutes(
    [
      ...extra,
      { method: "GET", path: `/logs/${id}`, body: () => detail },
      { method: "GET", path: "/logs", body: { items: [detail], next_cursor: null } },
      {
        method: "GET",
        path: "/logs/totals",
        body: (c: Call) => makeTotals(c.query.get("from") ?? "", c.query.get("to") ?? ""),
      },
      { method: "GET", path: "/forward-zones", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/upstream-groups", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/feeds",
        body: {
          items: [
            { id: "allow-manual", name: "Manual allow", provider: null, format: "adblock" },
            { id: "block-manual", name: "Manual block", provider: null, format: "adblock" },
          ],
          next_cursor: null,
        },
      },
      { method: "GET", path: "/dnssec/results", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/unifi/clients", body: [] },
    ],
    {
      prependExtra: true,
      edges: [
        {
          id: "e-home",
          name: "Home gateway",
          status: { edge: "e-home", online: true, last_seen: "2026-11-24T02:00:00Z", conditions: [] },
        },
        {
          id: "e-office",
          name: "Office gateway",
          status: { edge: "e-office", online: true, last_seen: "2026-11-24T02:00:00Z", conditions: [] },
        },
      ],
      profiles: [
        {
          id: "family",
          name: "Family",
          dns_name: "family",
          allow: ["allow-vip"],
          block: ["block-common"],
          trial_bundles: [],
          forward_zones: [],
          lookup_providers: [],
          response_checks: "all",
        },
      ],
      bundles: [
        { id: "allow-vip", name: "VIP allow", purpose: "allow", feeds: [{ feed: "allow-manual" }] },
        { id: "block-common", name: "Block common", purpose: "block", feeds: [{ feed: "block-manual" }] },
      ],
    },
  );
}

function sendWsFrame(frame: { type: string; data: unknown }) {
  act(() => {
    socket().emit(frame);
  });
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("Query inspector profile-wide current-feed check (#1249)", () => {
  it("checks allowed queries without a deciding bundle across allow-overriding-block, marks stale on feed_run, and warns on incomplete context", async () => {
    const recId = "2026112401_e-home_boot1_101";
    const detail = makeDetail({
      id: recId,
      qname: "allowed.example",
      decision: "allow",
      reason: null,
      cname: ["tracker.cname.example"],
      incomplete: true,
      answer_missing: true,
    });

    const api = mockApi(
      inspectorRoutes(detail, [
        checkRoute("family", (asked) =>
          nameCheck(asked, {
            decision: { kind: "allow", bundle: "allow-vip" },
            checks_answer: true,
            steps: [
              bundleStep("allow", "allow-vip", "decides", { outcome: "allow", rule: ["allow-manual", "@@||allowed.example^"] }),
              bundleStep("block", "block-common", "skipped", { outcome: "block", rule: ["block-manual", "||allowed.example^"] }),
            ],
          }),
        ),
      ]),
    );

    renderLive(`/queries/${recId}`);

    // No deciding bundle exists, so BundleHeadExplain is absent while profile-wide check is available.
    expect(await screen.findByRole("button", { name: "Check again" })).toBeInTheDocument();
    openSocket();
    expect(screen.queryByRole("button", { name: /Explain at recorded head/i })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Check again" }));

    // Allow bundle overrides block bundle on the query name, while response_checks="all" also checks the retained CNAME target.
    expect(await screen.findByText(/Matched Manual allow in VIP allow/i)).toBeInTheDocument();
    expect(screen.getByText("@@||allowed.example^")).toBeInTheDocument();
    expect(screen.getByText(/Response check · CNAME target tracker\.cname\.example/i)).toBeInTheDocument();
    expect(screen.getByText("Recorded context incomplete")).toBeInTheDocument();

    // One request holds the record's context and every value of its answer.
    expect(checksAsked(api.calls)).toEqual([
      {
        name: "allowed.example",
        qtype: "A",
        client: "aa:bb:cc:dd:ee:01",
        source_addr: "192.0.2.15",
        answers: [{ value: "tracker.cname.example", value_type: "name", qtype: "CNAME" }],
      },
    ]);

    // An unrelated feed_run event must NOT spuriously mark this check stale.
    sendWsFrame({
      type: "feed_run",
      data: {
        runs: [{ feed: "unrelated-feed", run: 9, kind: "manual", status: "accepted", gate: null, version: "v9", saved_at: null, source_run: null }],
        runs_truncated: false,
        stored: 1,
      },
    });
    expect(screen.queryByText("Profile or list contents changed since this check")).not.toBeInTheDocument();

    // A scoped feed_run event for a feed inside this profile's bundles marks the open check stale.
    sendWsFrame({
      type: "feed_run",
      data: {
        runs: [{ feed: "allow-manual", run: 2, kind: "manual", status: "accepted", gate: null, version: "v2", saved_at: null, source_run: null }],
        runs_truncated: false,
        stored: 1,
      },
    });
    expect(await screen.findByText("Profile or list contents changed since this check")).toBeInTheDocument();
  });

  it("checks a deciding HTTPS hint once, with the question's type", async () => {
    const recId = "2026112401_e-home_boot1_104";
    const detail = makeDetail({
      id: recId,
      qname: "svc.example",
      qtype: "HTTPS",
      decision: "block",
      reason: { step: 5, bundle: "block-common", key: "192.0.2.7", kind: "ip", stage: "svcb_hint", value: "192.0.2.7" },
      answers: ["192.0.2.7"],
      cname: [],
      targets: [],
    });
    const api = mockApi(inspectorRoutes(detail, [checkRoute("family", (asked) => nameCheck(asked))]));

    renderLive(`/queries/${recId}`);
    fireEvent.click(await screen.findByRole("button", { name: "Check again" }));

    const checks = await screen.findAllByRole("heading", { name: /Response check ·/i });
    expect(checks).toHaveLength(1);
    expect(checks[0]).toHaveTextContent(/SVCB\/HTTPS address hint .+ \(HTTPS\)$/);
    expect(checksAsked(api.calls)[0]?.answers).toEqual([{ value: "192.0.2.7", value_type: "address", qtype: "HTTPS" }]);
  });

  it("ends the check of an answer value at a rewrite, and still checks the next value (#1719)", async () => {
    const recId = "2026112401_e-home_boot1_105";
    const detail = makeDetail({
      id: recId,
      qname: "www.example",
      decision: "allow",
      reason: null,
      cname: ["alias.example", "tracker.example"],
    });
    const profile = {
      id: "family", name: "Family", allow: [], block: ["a", "b", "c"], trial_bundles: [], forward_zones: [], lookup_providers: [],
    };
    mockApi(
      inspectorRoutes(detail, [
        { method: "GET", path: "/profiles", body: { items: [profile], next_cursor: null } },
        {
          method: "GET",
          path: "/bundles",
          body: {
            items: ["a", "b", "c"].map((id) => ({ id, name: `Lists ${id}`, purpose: "block", feeds: [{ feed: "block-manual" }] })),
            next_cursor: null,
          },
        },
        checkRoute("family", (asked) =>
          nameCheck(asked, {
            answers: [
              {
                decision: { ...undecided, rewrite: "a" },
                steps: [
                  bundleStep("block", "a", "passes", { outcome: { rewrite: { records: [[1, { ip: "192.0.2.1" }]] } } }),
                  bundleStep("block", "b", "skipped", { outcome: "block" }),
                  bundleStep("block", "c", "skipped", { reason: "unreadable" }),
                ],
              },
              {
                decision: { kind: "block", bundle: "b" },
                steps: [
                  bundleStep("block", "a", "passes"),
                  bundleStep("block", "b", "decides", { outcome: "block", rule: ["block-manual", "||tracker.example^"] }),
                  // Read after the bundle that decides: a failure changes no result.
                  bundleStep("block", "c", "skipped", { reason: "unreadable" }),
                ],
              },
            ],
          }),
        ),
      ]),
    );

    renderLive(`/queries/${recId}`);
    fireEvent.click(await screen.findByRole("button", { name: "Check again" }));

    const value = async (name: RegExp) => (await screen.findByRole("heading", { name })).parentElement!;
    const rewritten = await value(/^Response check · CNAME target alias\.example/);
    expect(within(rewritten).getByText("Allowed")).toBeInTheDocument();
    expect(within(rewritten).getByText(/A rewrite in Lists a ended the check of this answer value/)).toBeInTheDocument();
    expect(within(rewritten).getAllByText("Skipped")).toHaveLength(2);
    expect(within(rewritten).getAllByText(/An earlier block bundle's rewrite ended the check/)).toHaveLength(2);
    expect(within(rewritten).queryByText("Blocked")).not.toBeInTheDocument();

    const next = await value(/^Response check · CNAME target tracker\.example/);
    expect(within(next).getByText(/Matched Manual block in Lists b/)).toBeInTheDocument();
    expect(screen.queryByText("Incomplete current-profile check")).not.toBeInTheDocument();
  });

  it.each([
    { qtype: "AAAA", type: "AAAA" },
    { qtype: "A", type: "A" },
    { qtype: "ANY", type: "AAAA" },
    { qtype: "ANY", type: "A" },
  ])("checks a numeric query name as a name and a dotted address of an $type answer to $qtype as $type (#1701)", async ({ qtype, type }) => {
    // The edge gives an ANY query a minimal reply, so Core checks no answer of one.
    const checked = qtype !== "ANY";
    const blocked = checked && type === "AAAA";
    const recId = "2026112401_e-home_boot1_106";
    const ip = "192.0.2.7";
    const rule = "192.0.2.0/24$dnstype=AAAA";
    const detail = makeDetail({ id: recId, qname: ip, qtype, decision: "allow", reason: null, answers: [ip], cname: [], targets: [] });
    const record = { name: ip, type, class: "IN", ttl: 60, data: type === "AAAA" ? `::ffff:${ip}` : ip };
    detail.response = {
      ...detail.response,
      decoded: { id: 1, rcode: "NOERROR", flags: ["qr"], question: [], answer: [record], authority: [], additional: [], complete: true },
    } as unknown as typeof detail.response;
    const api = mockApi(
      inspectorRoutes(detail, [
        checkRoute("family", (asked) =>
          nameCheck(asked, {
            checks_answer: checked,
            answers: [
              blocked
                ? {
                    decision: { kind: "block", bundle: "block-common" },
                    steps: [bundleStep("block", "block-common", "decides", { outcome: "block", rule: ["block-manual", rule] })],
                  }
                : {},
            ],
          }),
        ),
      ]),
    );

    renderLive(`/queries/${recId}`);
    fireEvent.click(await screen.findByRole("button", { name: "Check again" }));

    if (checked) {
      const heading = await screen.findByRole("heading", { name: /^Response check · answer IP/ });
      expect(heading).toHaveTextContent(new RegExp(`\\(${type}\\)$`));
      expect(within(heading.parentElement!).queryAllByText(rule)).toHaveLength(blocked ? 1 : 0);
    } else {
      expect(await screen.findByText(/the edge gives an ANY query a minimal reply of its own/)).toBeInTheDocument();
      expect(screen.queryByRole("heading", { name: /^Response check/ })).not.toBeInTheDocument();
    }
    expect(screen.queryAllByText(rule)).toHaveLength(blocked ? 1 : 0);
    expect(checksAsked(api.calls)).toMatchObject([{ name: ip, qtype, answers: [{ value: ip, value_type: "address", qtype: type }] }]);
  });

  it("reports removed profiles, unavailable inputs with retry, and failed bundle checks without claiming a clean result", async () => {
    const removedId = "2026112401_e-home_boot1_102";
    mockApi(
      inspectorRoutes(
        makeDetail({ id: removedId, qname: "gone.example", decision: "allow", profile: "deleted-profile" }),
      ),
    );
    const view1 = renderLive(`/queries/${removedId}`);
    expect(
      await screen.findByText(/Profile deleted-profile no longer exists on Core/i),
    ).toBeInTheDocument();
    view1.unmount();

    // A bundle that can't be checked must show Unknown and incomplete warning — never Allowed.
    const failedId = "2026112401_e-home_boot1_103";
    mockApi(
      inspectorRoutes(
        makeDetail({ id: failedId, qname: "err.example", decision: "allow", profile: "family" }),
        [
          checkRoute("family", (asked) =>
            nameCheck(asked, {
              decision: { kind: "unknown", bundle: "block-common" },
              unread: ["block-common"],
              steps: [bundleStep("allow", "allow-vip", "passes"), bundleStep("block", "block-common", "unknown", { reason: "unreadable" })],
            }),
          ),
        ],
      ),
    );
    const view2 = renderLive(`/queries/${failedId}`);
    fireEvent.click(await screen.findByRole("button", { name: "Check again" }));
    expect(await screen.findByText("Incomplete current-profile check")).toBeInTheDocument();
    expect(screen.getByText(/Result cannot be treated as clean/i)).toBeInTheDocument();
    expect(screen.getByText("Unknown")).toBeInTheDocument();
    view2.unmount();

    // Unavailable profile list shows Retry and recovers when retried.
    let failProfiles = true;
    const retryId = "2026112401_e-home_boot1_104";
    mockApi(
      inspectorRoutes(makeDetail({ id: retryId, qname: "retry.example", decision: "allow" }), [
        {
          method: "GET",
          path: "/profiles",
          refuses: true,
          body: () =>
            failProfiles
              ? reply(503, { error: { code: "busy", message: "profiles unavailable" } })
              : {
                  items: [{ id: "family", name: "Family", dns_name: "family", allow: [], block: [] }],
                  next_cursor: null,
                },
        },
      ]),
    );
    renderLive(`/queries/${retryId}`);
    const checkSection = (await screen.findByRole("heading", { name: "Check with current lists" })).closest("section")!;
    expect(await within(checkSection).findByText(/Could not load current profiles/i)).toBeInTheDocument();
    failProfiles = false;
    fireEvent.click(within(checkSection).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Check again" })).not.toHaveAttribute("aria-disabled"));
    expect(screen.queryByRole("heading", { name: "Check with current lists" })).not.toBeInTheDocument();
  });
});

describe("Firewall & upstream outcomes, verified related links, and DNSSEC separation (#1250, #1331)", () => {
  it("shows firewall SERVFAIL and stale upstream status, verifies links with duplicate gateway client IDs, excludes unrelated alerts, and supports Back", async () => {
    const recId = "2026112401_e-home_boot1_201";
    const detail = makeDetail({
      id: recId,
      qname: "service.example",
      decision: "servfail",
      rcode: "SERVFAIL",
      device_id: "shared-client-id",
      mac: "aa:bb:cc:dd:ee:02",
      device: "aa:bb:cc:dd:ee:02",
      answer_id: "ans-exact-1",
      received_at: "2026-11-24T01:30:00Z",
      reason: { kind: "bundle", bundle: "block-common", stage: "query" },
      fw: { added: 1, servfail: "helper_error", helper: "nftables table locked" },
      upstream: {
        group: "quad9",
        upstream: "198.51.100.9:853",
        ms: 27,
        cached: true,
        stale: true,
        cause: "timeout",
        operator: "quad9",
      },
      attribution: {
        state: "complete",
        self_check: "ok",
        self_check_reason: null,
        unavailable: [],
        comparisons: [],
        decisive: [1, "block-common"],
        matches: [
          { feed: "block-manual", text: "||service.example^", line: 4, format: "adblock", role: "decisive" },
          { feed: "allow-manual", text: "@@||service.example^", line: 2, format: "adblock", role: "overridden" },
        ],
      },
    });

    mockApi(
      inspectorRoutes(detail, [
        {
          method: "GET",
          path: "/unifi/clients",
          body: (c: Call) => {
            const all = [
              { id: "shared-client-id", edge: "e-home", name: "Home Apple TV", mac: "aa:bb:cc:dd:ee:02", ips: ["192.0.2.20"], effective: [] },
              { id: "shared-client-id", edge: "e-office", name: "Office Screen", mac: "aa:bb:cc:dd:ee:99", ips: ["198.51.100.9"], effective: [] },
            ];
            const edge = c.query.get("edge");
            return edge ? all.filter((x) => x.edge === edge) : all;
          },
        },
        {
          method: "GET",
          path: "/alerts",
          body: {
            items: [
              {
                id: 701,
                kind: "category_blocked",
                dedupe_key: "cb:verified",
                title: "Verified query alert",
                type: "security",
                area: "traffic",
                severity: "warning",
                edge: "e-home",
                state: "open",
                count: 1,
                first_seen: "2026-11-24T01:30:00Z",
                last_seen: "2026-11-24T01:30:00Z",
                resolved_by_hand: false,
                details: { record: recId, name: "service.example" },
              },
              {
                id: 702,
                kind: "category_blocked",
                dedupe_key: "cb:unrelated",
                title: "Unrelated same-name alert",
                type: "security",
                area: "traffic",
                severity: "warning",
                edge: "e-home",
                state: "open",
                count: 1,
                first_seen: "2026-11-24T01:20:00Z",
                last_seen: "2026-11-24T01:20:00Z",
                resolved_by_hand: false,
                details: { record: "2026112401_e-home_boot1_999", name: "service.example" },
              },
              makeDnssecBogusAlert({
                id: 703,
                name: "service.example",
                title: "DNSSEC validation failed for service.example",
                at: "2026-11-24T01:30:05Z",
                group: "quad9",
              }),
            ],
            next_cursor: null,
          },
        },
        {
          method: "GET",
          path: "/dnssec/results",
          body: (c: Call) => {
            if (c.query.get("answer_id") === "ans-exact-1") {
              return {
                items: [
                  {
                    id: 13,
                    answer_id: "ans-exact-1",
                    at: "2026-11-24T01:58:00Z",
                    received_at: "2026-11-24T01:57:00Z",
                    name: "service.example",
                    qtype: "A",
                    outcome: "secure",
                    kind: "answer",
                    zone: "service.example",
                    group: "quad9",
                    edges: ["e-home"],
                    clients: ["192.0.2.15"],
                    groups: ["quad9"],
                  },
                  {
                    id: 11,
                    answer_id: "ans-exact-1",
                    at: "2026-11-24T01:30:05Z",
                    received_at: "2026-11-24T01:30:00Z",
                    name: "service.example",
                    qtype: "A",
                    outcome: "bogus",
                    kind: "answer",
                    ede: 7,
                    ede_text: "Signature Expired",
                    zone: "service.example",
                    proof: "RRSIG expired at 2026-11-24",
                    group: "quad9",
                    edges: ["e-home"],
                    clients: ["192.0.2.15"],
                    groups: ["quad9"],
                  },
                ],
                next_cursor: null,
              };
            }
            return {
              items: [
                {
                  id: 12,
                  answer_id: "ans-newer-2",
                  at: "2026-11-24T01:55:00Z",
                  name: "service.example",
                  qtype: "A",
                  outcome: "secure",
                  kind: "fallback",
                  zone: "service.example",
                  group: "quad9",
                  edges: ["e-home"],
                  clients: [],
                  groups: ["quad9"],
                },
                {
                  id: 11,
                  answer_id: "ans-exact-1",
                  received_at: "2026-11-24T01:30:00Z",
                  at: "2026-11-24T01:30:05Z",
                  name: "service.example",
                  qtype: "A",
                  outcome: "bogus",
                  kind: "answer",
                  zone: "service.example",
                  group: "quad9",
                  edges: ["e-home"],
                  clients: ["192.0.2.15"],
                  groups: ["quad9"],
                },
              ],
              next_cursor: null,
            };
          },
        },
      ]),
    );

    renderLive(`/queries/${recId}`);

    // Firewall & upstream outcomes.
    expect(await screen.findByText("Firewall replaced this answer with SERVFAIL")).toBeInTheDocument();
    expect(screen.getAllByText(/nftables table locked/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("Cached (stale · timeout)")).toBeInTheDocument();

    // Related resources links: gateway, profile, disambiguated gateway client, bundle, deciding feed, verified alerts only.
    const related = screen.getByRole("heading", { name: "Related" }).closest("section")!;
    expect(within(related).getByRole("link", { name: /^Home gateway/i })).toHaveAttribute("href", "/unifi-devices/e-home");
    expect(within(related).getByRole("link", { name: /Family/i })).toHaveAttribute("href", "/profiles/family");
    const clientLink = within(related).getByRole("link", { name: /Home Apple TV/i });
    expect(clientLink).toHaveAttribute("href", "/client-devices/shared-client-id");
    expect(within(related).queryByText(/Office Screen/i)).not.toBeInTheDocument();
    expect(within(related).getByRole("link", { name: /Manual block/i })).toHaveAttribute("href", "/feeds/block-manual");
    expect(within(related).queryByRole("link", { name: /Manual allow/i })).not.toBeInTheDocument();
    expect(within(related).getByRole("link", { name: /Verified query alert/i })).toHaveAttribute("href", "/alerts/701");
    expect(within(related).queryByText(/DNSSEC validation failed for/i)).not.toBeInTheDocument();
    expect(within(related).queryByText("Unrelated same-name alert")).not.toBeInTheDocument();

    // Exact DNSSEC validation (#11 bogus) is shown separately from newer check (#12 secure), without redundant button.
    const dnssec = screen.getByRole("heading", { name: "DNSSEC validation" }).closest("section")!;
    expect(within(dnssec).getByText("Exact validation for this answer")).toBeInTheDocument();
    expect(within(dnssec).getByText("RRSIG expired at 2026-11-24")).toBeInTheDocument();
    expect(within(dnssec).getByText(/Separate validation context/i)).toBeInTheDocument();
    expect(within(dnssec).getByText("secure")).toBeInTheDocument();
    expect(within(dnssec).getByRole("link", { name: /DNSSEC validation failed for/i })).toHaveAttribute(
      "href",
      "/alerts/703",
    );
    expect(within(dnssec).queryByRole("button", { name: /Load full validation record/i })).not.toBeInTheDocument();

    // Navigate to related Profile and press browser Back -> returns to the selected query record.
    const profileLink = within(related).getByRole("link", { name: /Family/i });
    fireEvent.click(profileLink);
    await waitFor(() => expect(window.location.pathname).toBe("/profiles/family"));
    window.history.replaceState({ picketIndex: 0 }, "", `/queries/${recId}`);
    act(() => {
      window.dispatchEvent(new PopStateEvent("popstate", { state: { picketIndex: 0 } }));
    });
    expect(await screen.findByText("Firewall replaced this answer with SERVFAIL")).toBeInTheDocument();
  });

  it("distinguishes absent upstream/firewall evidence, handles SERVFAIL without answer_id and expired DNSSEC evidence, and never links wrong-gateway duplicate client IDs", async () => {
    const servfailId = "2026112401_e-home_boot1_202";
    mockApi(
      inspectorRoutes(
        makeDetail({
          id: servfailId,
          qname: "broken-zone.example",
          decision: "servfail",
          rcode: "SERVFAIL",
          answer_id: null,
          device_id: "only-on-office",
          fw: null,
          upstream: null,
        }),
        [
          {
            method: "GET",
            path: "/unifi/clients",
            body: [
              { id: "only-on-office", edge: "e-office", name: "Wrong Gateway TV", mac: "aa:bb:cc:dd:ee:88", ips: [], effective: [] },
            ],
          },
          {
            method: "GET",
            path: "/dnssec/results",
            body: {
              items: [
                {
                  id: 32,
                  answer_id: "ans-newer-secure",
                  at: "2026-11-24T01:40:00Z",
                  name: "broken-zone.example",
                  qtype: "A",
                  outcome: "secure",
                  kind: "answer",
                  zone: "broken-zone.example",
                  group: "cloudflare",
                  edges: ["e-home"],
                  clients: [],
                  groups: ["cloudflare"],
                },
                {
                  id: 31,
                  answer_id: null,
                  at: "2026-11-24T01:31:00Z",
                  name: "broken-zone.example",
                  qtype: "A",
                  outcome: "bogus",
                  kind: "fallback",
                  zone: "broken-zone.example",
                  group: "cloudflare",
                  edges: ["e-home"],
                  clients: ["192.0.2.15"],
                  groups: ["cloudflare"],
                },
              ],
              next_cursor: null,
            },
          },
          {
            method: "GET",
            path: "/alerts",
            body: {
              items: [
                makeDnssecBogusAlert({
                  id: 801,
                  name: "broken-zone.example",
                  title: "Fallback DNSSEC failure for broken-zone.example",
                  at: "2026-11-24T01:31:00Z",
                  group: "cloudflare",
                }),
              ],
              next_cursor: null,
            },
          },
        ],
      ),
    );

    const view1 = renderLive(`/queries/${servfailId}`);
    const outcomes = (await screen.findByRole("heading", { name: "Upstream and firewall" })).closest("section")!;
    expect(within(outcomes).getByText("Not recorded")).toBeInTheDocument();
    expect(within(outcomes).getByText(/no firewall refusal recorded/i)).toBeInTheDocument();
    expect(within(outcomes).queryByText(/Not cached/i)).not.toBeInTheDocument();

    const related = screen.getByRole("heading", { name: "Related" }).closest("section")!;
    expect(within(related).getByText(/not listed by UniFi on Home gateway/i)).toBeInTheDocument();
    expect(within(related).queryByRole("link", { name: /Wrong Gateway TV/i })).not.toBeInTheDocument();

    const dnssec = screen.getByRole("heading", { name: "DNSSEC validation" }).closest("section")!;
    expect(within(dnssec).getByText(/No answer ID was recorded for this query/i)).toBeInTheDocument();
    expect(within(dnssec).getByText("secure")).toBeInTheDocument();
    expect(within(dnssec).queryByRole("link", { name: /Fallback DNSSEC failure/i })).not.toBeInTheDocument();
    view1.unmount();

    // Unrelated bogus result hours later on a query without answer_id must NOT link the alert.
    const unrelatedSfId = "2026112401_e-home_boot1_204";
    mockApi(
      inspectorRoutes(
        makeDetail({
          id: unrelatedSfId,
          ts: "2026-11-24T01:30:00Z",
          qname: "later-bogus.example",
          decision: "allow",
          rcode: "NOERROR",
          answer_id: null,
        }),
        [
          {
            method: "GET",
            path: "/dnssec/results",
            body: {
              items: [
                {
                  id: 41,
                  answer_id: null,
                  at: "2026-11-24T04:30:00Z",
                  name: "later-bogus.example",
                  qtype: "A",
                  outcome: "bogus",
                  kind: "fallback",
                  zone: "later-bogus.example",
                  group: "cloudflare",
                  edges: ["e-home"],
                  clients: ["192.0.2.15"],
                  groups: ["cloudflare"],
                },
              ],
              next_cursor: null,
            },
          },
          {
            method: "GET",
            path: "/alerts",
            body: {
              items: [
                makeDnssecBogusAlert({
                  id: 802,
                  name: "later-bogus.example",
                  title: "Unrelated hours-later DNSSEC failure",
                  at: "2026-11-24T04:30:00Z",
                  group: "cloudflare",
                }),
              ],
              next_cursor: null,
            },
          },
        ],
      ),
    );
    const viewUnrelated = renderLive(`/queries/${unrelatedSfId}`);
    const unrelatedDnssec = (await screen.findByRole("heading", { name: "DNSSEC validation" })).closest("section")!;
    expect(within(unrelatedDnssec).getByText("Fallback validator query")).toBeInTheDocument();
    expect(within(unrelatedDnssec).queryByText("Unrelated hours-later DNSSEC failure")).not.toBeInTheDocument();
    viewUnrelated.unmount();

    // When the exact answer validation is already the newest check, "Latest check" says so instead of showing an older one.
    const newestId = "2026112401_e-home_boot1_205";
    mockApi(
      inspectorRoutes(
        makeDetail({
          id: newestId,
          qname: "newest.example",
          decision: "allow",
          answer_id: "ans-newest-50",
        }),
        [
          {
            method: "GET",
            path: "/dnssec/results",
            body: (c: Call) =>
              c.query.get("answer_id") === "ans-newest-50"
                ? {
                    items: [
                      {
                        id: 50,
                        answer_id: "ans-newest-50",
                        at: "2026-11-24T01:45:00Z",
                        name: "newest.example",
                        qtype: "A",
                        outcome: "secure",
                        kind: "answer",
                        zone: "newest.example",
                        edges: ["e-home"],
                        clients: [],
                        groups: [],
                      },
                    ],
                    next_cursor: null,
                  }
                : {
                    items: [
                      {
                        id: 50,
                        answer_id: "ans-newest-50",
                        at: "2026-11-24T01:45:00Z",
                        name: "newest.example",
                        qtype: "A",
                        outcome: "secure",
                        kind: "answer",
                        zone: "newest.example",
                        edges: ["e-home"],
                        clients: [],
                        groups: [],
                      },
                      {
                        id: 49,
                        answer_id: "ans-older-49",
                        at: "2026-11-24T01:10:00Z",
                        name: "newest.example",
                        qtype: "A",
                        outcome: "bogus",
                        kind: "answer",
                        zone: "newest.example",
                        edges: ["e-home"],
                        clients: [],
                        groups: [],
                      },
                    ],
                    next_cursor: null,
                  },
          },
        ],
      ),
    );
    const viewNewest = renderLive(`/queries/${newestId}`);
    expect(
      await screen.findByText(/The exact validation above \(#50\) is also the most recent retained check/i),
    ).toBeInTheDocument();
    expect(screen.queryByText("#49")).not.toBeInTheDocument();
    viewNewest.unmount();

    // Expired exact DNSSEC evidence before coverage.dnssec_results.retained_from.
    const expiredId = "2026112001_e-home_boot1_203";
    mockApi(
      inspectorRoutes(
        makeDetail({
          id: expiredId,
          ts: "2026-11-20T01:30:00Z",
          qname: "old.example",
          decision: "allow",
          answer_id: "ans-expired-9",
        }),
      ),
    );
    renderLive(`/queries/${expiredId}`);
    expect(
      await screen.findByText(/Exact DNSSEC validation evidence for answer ans-expired-9 has expired/i),
    ).toBeInTheDocument();
  });
});

describe("an upstream's SERVFAIL", () => {
  const answer = (errors: unknown[]) => ({
    id: "ans-1", received_at: "2026-11-24T01:30:00Z", age_s: 0, wire: "", records: [], decoded: null, errors,
  });
  it.each([
    [
      answer([{ code: 9, name: "DNSKEY Missing", text: "no SEP matching the DS found\u202e" }]),
      String.raw`The upstream answered SERVFAIL and gave as its reason: DNSKEY Missing (EDE 9), “no SEP matching the DS found\u{202e}”. Picket has not checked this.`,
    ],
    [answer([]), "The upstream answered SERVFAIL and gave no reason."],
    [null, "The upstream answered SERVFAIL. Its reply is not kept, so any reason it gave is not known."],
  ])("gives the upstream's reason (%#)", async (given, sentence) => {
    const id = "2026112401_e-home_boot1_207";
    mockApi(
      inspectorRoutes(
        makeDetail({ id, qname: "broken.example", decision: "allow", rcode: "SERVFAIL", answer_id: given ? "ans-1" : null, answer: given }),
        [{ path: "/dnssec/results", body: { items: [], next_cursor: null } }],
      ),
    );
    renderLive("/queries/" + id);
    const decision = (await screen.findByRole("heading", { name: "Recorded decision" })).closest("section")!;
    expect(within(decision).getByText(sentence)).toBeInTheDocument();
    expect(screen.getAllByText("Allowed, failed upstream").length).toBeGreaterThan(0);
    const dnssec = screen.getByRole("heading", { name: "DNSSEC validation" }).closest("section")!;
    expect(within(dnssec).getByText(/the device got no answer that Core could validate/)).toBeInTheDocument();
  });
});

it("says why an upstream's REFUSED has no DNSSEC check", async () => {
  const id = "2026112401_e-home_boot1_209";
  mockApi(
    inspectorRoutes(makeDetail({ id, qname: "phishing.example", qtype: "MX", decision: "allow", rcode: "REFUSED", answer_id: "ans-3" }), [
      { path: "/dnssec/results", body: { items: [], next_cursor: null } },
    ]),
  );
  renderLive("/queries/" + id);
  const dnssec = (await screen.findByRole("heading", { name: "DNSSEC validation" })).closest("section")!;
  expect(await within(dnssec).findByText(/The upstream refused the query/)).toBeInTheDocument();
});

describe("an upstream's block", () => {
  it.each([
    [[{ code: 16, name: "Censored", text: "" }], "The upstream blocked this name. It said with its answer: Censored (EDE 16). Picket has not checked this."],
    [[], "The upstream gave only an address that stands for a blocked name: 0.0.0.0, :: or a block page. It gave no reason."],
  ])("gives the upstream's reason (%#)", async (errors, sentence) => {
    const id = "2026112401_e-home_boot1_208";
    const answer = { id: "ans-2", received_at: "2026-11-24T01:30:00Z", age_s: 0, wire: "", records: [], decoded: null, errors, blocked: true };
    mockApi(
      inspectorRoutes(
        makeDetail({ id, qname: "phishing.example", decision: "allow", rcode: "NOERROR", answer_id: "ans-2", answer }),
        [{ path: "/dnssec/results", body: { items: [], next_cursor: null } }],
      ),
    );
    renderLive("/queries/" + id);
    const decision = (await screen.findByRole("heading", { name: "Recorded decision" })).closest("section")!;
    expect(within(decision).getByText(sentence)).toBeInTheDocument();
    expect(within(decision).getByText("Allowed, blocked upstream")).toBeInTheDocument();
    const dnssec = screen.getByRole("heading", { name: "DNSSEC validation" }).closest("section")!;
    expect(within(dnssec).getByText(/Core does not check such an answer/)).toBeInTheDocument();
  });
});

describe("bounded related-alert verification", () => {
  const detail = makeDetail({
    id: "2026112401_e-home_boot1_206", qname: "broken.example", decision: "allow", rcode: "NOERROR", answer_id: null,
  });
  const match = {
    id: 1, answer_id: null, at: "2026-11-24T01:31:00Z", name: detail.qname, qtype: "A",
    outcome: "bogus", kind: "fallback", zone: detail.qname, group: "cloudflare",
    edges: ["e-home"], clients: ["192.0.2.15"], groups: ["cloudflare"],
  };
  const alert = makeDnssecBogusAlert({
    id: 803, name: detail.qname, title: "Verified fallback alert", at: match.at, group: match.group,
  });
  const search = (newer: number, readAlerts: (c: Call) => unknown) => {
    const rows = Array.from({ length: newer }, (_, i) => ({
      ...match, id: newer + 1 - i, at: "2026-11-24T01:32:00Z", clients: ["192.0.2.99"],
    }));
    rows.push(match);
    const api = mockApi(inspectorRoutes(detail, [
      {
        path: "/dnssec/results",
        body: (c: Call) => {
          const limit = Number(c.query.get("limit"));
          return { items: rows.slice(0, limit), next_cursor: rows.length > limit ? "more" : null };
        },
      },
      {
        path: "/alerts",
        body: (c: Call) => c.query.has("state") ? { items: [], next_cursor: null } : readAlerts(c),
      },
    ]));
    renderLive("/queries/" + detail.id);
    return api;
  };

  it.each([10, 11])("verifies a match at position %i while showing the newest validation separately", async (position) => {
    const unrelated = { ...alert, id: 804, title: "Other zone", details: { ...alert.details, zone: "elsewhere.example" } };
    const { calls } = search(position - 1, () => ({ items: [unrelated, alert], next_cursor: null }));
    const link = await screen.findByRole("link", { name: /Verified fallback alert/ });
    expect(link).toHaveAttribute("href", "/alerts/803");
    const read = calls.find((c) => c.path === "/dnssec/results");
    expect(read?.query.get("name")).toBe(detail.qname);
    expect(read?.query.get("qtype")).toBe("A");
    const dnssec = within(screen.getByText("DNSSEC validation").closest("section")!);
    expect(dnssec.getByText(`#${position}`)).toBeInTheDocument();
    expect(dnssec.getByText(/No answer ID was recorded/)).toBeInTheDocument();
    expect(screen.queryByText("Other zone")).not.toBeInTheDocument();
    expect(screen.queryByText(/search incomplete/i)).not.toBeInTheDocument();
  });

  it("reports the validation limit without linking a different client's result", async () => {
    search(100, () => ({ items: [alert], next_cursor: null }));
    expect(await screen.findByText(/only the newest 100 validations/i)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Verified fallback alert/ })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Browse traffic alerts" })).toHaveAttribute("href", "/alerts?state=all&area=traffic");
  });

  it("does not substitute a newer answer for an exact match beyond the search limit", async () => {
    const query = { ...detail, answer_id: "reused", received_at: "2026-11-24T01:30:00Z" };
    const newer = Array.from({ length: 10 }, (_, i) => ({
      ...match, id: 12 - i, kind: "answer", answer_id: query.answer_id, received_at: "2026-11-24T01:31:00Z",
    }));
    mockApi(inspectorRoutes(query, [
      { path: "/alerts", body: { items: [alert], next_cursor: null } },
      {
        path: "/dnssec/results",
        body: (c: Call) => ({ items: newer.slice(0, Number(c.query.get("limit"))), next_cursor: "more" }),
      },
    ]));
    renderLive("/queries/" + query.id);
    await screen.findByText(/No exact match in the newest 10 validations/);
    expect(screen.getByText("Related alert search incomplete")).toBeInTheDocument();
    expect(screen.getByText("#12")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Verified fallback alert/ })).not.toBeInTheDocument();
  });

  it("retries a failed all-alerts read independently of the validation lookup", async () => {
    let failed = true;
    const api = search(0, () => failed
      ? reply(503, { error: { code: "unavailable", message: "alert read failed" } })
      : { items: [alert], next_cursor: null });
    const note = (await screen.findByText("Could not load related alerts")).closest(".note")!;
    expect(note).toHaveTextContent("alert read failed");
    failed = false;
    fireEvent.click(within(note as HTMLElement).getByRole("button", { name: "Retry" }));
    await screen.findByRole("link", { name: /Verified fallback alert/ });
    expect(screen.queryByText("Could not load related alerts")).not.toBeInTheDocument();
    expect(api.calls.filter((c) => c.path === "/dnssec/results")).toHaveLength(1);
  });

  it.each([true, false])("distinguishes a remaining alert cursor from an exhausted search (more=%s)", async (more) => {
    const { calls } = search(0, (c) => {
      const id = Number(c.query.get("cursor") ?? "1");
      const other = { ...alert, id, title: "Other zone", details: { ...alert.details, zone: "elsewhere.example" } };
      return { items: [other], next_cursor: more || id < 40 ? String(id + 1) : null };
    });
    if (more) {
      expect(await screen.findByText("Related alert search incomplete")).toBeInTheDocument();
      expect(screen.getByText("Only 40 alerts were checked, the open and most severe ones first.")).toBeInTheDocument();
      expect(screen.getByRole("link", { name: "Browse traffic alerts" })).toHaveAttribute("href", "/alerts?state=all&area=traffic");
    } else {
      await screen.findByText("No related alerts verified.");
      expect(screen.queryByText("Related alert search incomplete")).not.toBeInTheDocument();
    }
    const reads = calls.filter((c) => c.path === "/alerts" && !c.query.has("state"));
    expect(reads).toHaveLength(40);
    expect(reads.at(-1)?.query.get("cursor")).toBe("40");
    expect(screen.queryByText("Other zone")).not.toBeInTheDocument();
  });
});

describe("Late delivery refresh and partial background lookup timings (#1251)", () => {
  it("refreshes an already-mounted record without polling when log_delivery arrives, ignores unrelated records, and displays partial cached timings without inventing start_us", async () => {
    const recA = "2026112401_e-home_boot1_301";
    const recB = "2026112401_e-home_boot1_302";
    let hasDelivery = false;
    let detailReadCount = 0;

    mockApi(
      inspectorRoutes(
        makeDetail({ id: recA, qname: "late.example", decision: "allow" }),
        [
          {
            method: "GET",
            path: `/logs/${recA}`,
            body: () => {
              detailReadCount += 1;
              return makeDetail({
                id: recA,
                qname: "late.example",
                decision: "allow",
                trace: {
                  spans: [
                    {
                      id: 0,
                      parent: null,
                      operation: "admission",
                      source: "listener",
                      outcome: "ok",
                      start_us: 0,
                      duration_us: 100,
                    },
                  ],
                  delivery: hasDelivery ? { start_us: 960, end_us: 1120, outcome: "sent" } : null,
                  truncated: false,
                },
                async_waterfall: {
                  spans: [
                    {
                      provider: "q9",
                      outcome: "cached_clean",
                      queued_us: 0,
                      start_us: null,
                      end_us: 5,
                      shared: false,
                      prior_failures: 0,
                    },
                    {
                      provider: "joined-p",
                      outcome: "clean",
                      queued_us: 200,
                      start_us: 50,
                      end_us: 450,
                      shared: true,
                      prior_failures: 0,
                    },
                  ],
                  truncated: false,
                },
              });
            },
          },
          {
            method: "GET",
            path: `/logs/${recB}`,
            body: makeDetail({ id: recB, qname: "other.example", decision: "allow" }),
          },
        ],
      ),
    );

    renderLive(`/queries/${recA}`);

    fireEvent.click(await screen.findByRole("tab", { name: "Timeline" }));
    openSocket();
    expect(await screen.findByText(/Queued \+0 µs · Finished \+5 µs/i)).toBeInTheDocument();
    // No invented provider runtime for cached_clean (only joined-p has an async timing-row).
    expect(screen.getByText(/Joined in-flight/i)).toBeInTheDocument();
    expect(screen.queryByText("Answer sent")).not.toBeInTheDocument();

    const readsBeforeEvents = detailReadCount;

    // Unrelated record's log_delivery must NOT refresh recA.
    sendWsFrame({ type: "log_delivery", data: { records: [recB], truncated: false } });
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30));
    });
    expect(detailReadCount).toBe(readsBeforeEvents);

    // Delayed delivery for recA refreshes recA cleanly via log_delivery event.
    hasDelivery = true;
    sendWsFrame({ type: "log_delivery", data: { records: [recA], truncated: false } });
    expect(await screen.findByText("Answer sent")).toBeInTheDocument();
    expect(detailReadCount).toBe(readsBeforeEvents + 1);

    // Existing lookup_trace refresh continues to work for recA.
    sendWsFrame({ type: "lookup_trace", data: { records: [recA], truncated: false } });
    await waitFor(() => expect(detailReadCount).toBe(readsBeforeEvents + 2));

    // Switching open record to recB while a log_delivery arrives for recA leaves recB untouched without leaking recA's delivery.
    window.history.pushState({ picketIndex: 1 }, "", `/queries/${recB}`);
    act(() => {
      window.dispatchEvent(new PopStateEvent("popstate", { state: { picketIndex: 1 } }));
    });
    expect(await screen.findByRole("heading", { name: "other.example" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Timeline" }));
    expect(screen.queryByText("Answer sent")).not.toBeInTheDocument();
    sendWsFrame({ type: "log_delivery", data: { records: [recA], truncated: false } });
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30));
    });
    expect(screen.queryByText("Answer sent")).not.toBeInTheDocument();
  });
});

describe("Query inspector saved device thumbnail (#1388)", () => {
  it("shows the thumbnail saved with the query's device context, not the device's current one", async () => {
    const detailWith = (icon: string | null) =>
      makeDetail({
        id: "2026112401_e-home_boot1_301",
        qname: "thumb.example",
        decision: "allow",
        reason: null,
        device_context: {
          at: "2026-11-24T01:30:00Z",
          confidence: "high",
          edge: "e-home",
          flags: [],
          icon,
          identity: "mac",
          location: "wireless",
          mac: "aa:bb:cc:dd:ee:01",
          membership: [],
          name: "Family tablet",
          neighbours: [],
          network: "Home LAN",
          parents: [],
          record: "2026112401_e-home_boot1_301",
          resolved_at: "2026-11-24T01:30:01Z",
        },
      });
    const show = async (icon: string | null) => {
      const detail = detailWith(icon);
      const api = mockApi(
        inspectorRoutes(detail, [
          {
            method: "GET",
            path: "/unifi/clients",
            body: [{ edge: "e-home", id: "c1", mac: "aa:bb:cc:dd:ee:01", name: "Family tablet" }],
          },
        ]),
      );
      const view = renderLive(`/queries/${detail.id}`);
      const row = (await screen.findByText("Device context at query time")).parentElement!;
      await waitFor(() => expect(api.calls.some((c) => c.path === "/unifi/clients")).toBe(true));
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });
      expect(within(row).getByText(/Family tablet/)).toBeInTheDocument();
      return { row, view };
    };

    const saved = await show("3".repeat(64));
    expect(saved.row.querySelector("img.device-art")).toHaveAttribute("src", "/api/ui/v1/unifi/icons/" + "3".repeat(64));
    saved.view.unmount();

    const missing = await show(null);
    expect(missing.row.querySelector("img")).toBeNull();
    expect(missing.row.querySelector("svg.device-art")).toBeInTheDocument();
  });
});

describe("Query inspector deciding-bundle explain question type (#1508)", () => {
  const head = "abcdef0123456789abcdef01";

  function decidedDetail(recId: string, qname: string, qtype: string, reason: Record<string, unknown>) {
    return makeDetail({
      id: recId,
      qname,
      qtype,
      decision: "block",
      reason: { kind: "bundle", bundle: "block-common", ...reason },
      context: {
        profile_selection: { listener: "lan", reason: "network_profile" },
        policy: {
          edge_config: "cfg-1122334455667788",
          edge_config_recorded: "cfg-1122334455667788",
          bundles: { "block-common": { head, recorded: head, partial: false } },
        },
        since: { profile_changed: false, bundle_changed: [], complete: true },
      },
    });
  }

  // Core enforces `$dnstype` with the `qtype` it is given: this rule only matches a CNAME lookup.
  const cnameOnlyRule = "||tracker.cname.example^$dnstype=CNAME";
  const explainRoute: Route = {
    method: "GET",
    path: "/bundles/block-common/explain",
    body: (c: Call) => {
      const matched = c.query.get("name") === "tracker.cname.example" && c.query.get("qtype") === "CNAME";
      const at = c.query.get("head");
      return {
        bundle: "block-common",
        name: c.query.get("name") ?? "",
        outcome: matched ? "block" : "none",
        step: matched ? "network" : null,
        built: "same",
        feed_runs: { "block-manual": 4 },
        represents: at ? { kind: "head", head: at, built_at: null } : { kind: "current_feeds", head: null, built_at: null },
        matches: matched ? [{ feed: "block-manual", line: 3, role: "decisive", rule: cnameOnlyRule }] : [],
      };
    },
  };

  /** Opens the record, explains it at the recorded head and with current feeds, and returns both requests. */
  async function explainBoth(detail: ReturnType<typeof makeDetail>) {
    const api = mockApi(inspectorRoutes(detail, [explainRoute]));
    const explainCalls = () => api.calls.filter((c) => c.path === "/bundles/block-common/explain");
    renderLive(`/queries/${detail.id}`);

    fireEvent.click(await screen.findByRole("button", { name: /Explain at recorded head/i }));
    expect(await screen.findByText(`Recorded head ${head.slice(0, 16)}`)).toBeInTheDocument();
    const recorded = explainCalls().find((c) => c.query.get("head") === head);

    fireEvent.click(screen.getByRole("button", { name: "Check this bundle again" }));
    expect(await screen.findByText("Current feeds")).toBeInTheDocument();
    const current = explainCalls().find((c) => !c.query.has("head"));

    expect(recorded).toBeDefined();
    expect(current).toBeDefined();
    return { recorded: recorded!.query, current: current!.query };
  }

  it.each(["A", "AAAA"])(
    "explains a %s query blocked at a CNAME hop as a CNAME lookup of the target, at the recorded head and with current feeds",
    async (qtype) => {
      const detail = decidedDetail("2026112401_e-home_boot1_401", "www.site.example", qtype, {
        step: 5,
        stage: "cname",
        value: "tracker.cname.example",
      });
      const { recorded, current } = await explainBoth(detail);

      for (const q of [recorded, current]) {
        expect(q.get("name")).toBe("tracker.cname.example");
        expect(q.get("qtype")).toBe("CNAME");
        expect(q.get("value_type")).toBe("name");
      }
      // The `$dnstype=CNAME` rule that decided is shown, not a false "no match".
      expect(screen.getByText(cnameOnlyRule)).toBeInTheDocument();
      expect(screen.queryByText("No rules in this bundle matched.")).not.toBeInTheDocument();
    },
  );

  it.each([
    {
      label: "an ordinary AAAA query",
      qname: "plain.example",
      qtype: "AAAA",
      reason: { step: 3, stage: "query" },
      name: "plain.example",
    },
    {
      label: "a CNAME decision without a recorded target",
      qname: "hop.example",
      qtype: "A",
      reason: { step: 5, stage: "cname" },
      name: "hop.example",
    },
    {
      label: "an A answer address",
      qname: "v4.example",
      qtype: "A",
      reason: { step: 5, stage: "answer_ip", value: "192.0.2.7" },
      name: "192.0.2.7",
    },
    {
      label: "an IPv4-mapped AAAA answer logged in dotted form",
      qname: "mapped.example",
      qtype: "AAAA",
      reason: { step: 5, stage: "answer_ip", value: "192.0.2.7" },
      name: "192.0.2.7",
    },
    {
      label: "an HTTPS target",
      qname: "svc.example",
      qtype: "HTTPS",
      reason: { step: 5, stage: "svcb", value: "alt.svc.example" },
      name: "alt.svc.example",
    },
  ])("keeps the question type for $label", async ({ qname, qtype, reason, name }) => {
    const detail = decidedDetail("2026112401_e-home_boot1_402", qname, qtype, reason);
    const { recorded, current } = await explainBoth(detail);

    for (const q of [recorded, current]) {
      expect(q.get("name")).toBe(name);
      expect(q.get("qtype")).toBe(qtype);
      expect(q.get("value_type")).toBe(reason.stage === "answer_ip" ? "address" : "name");
    }
  });

  it("explains a target and a hint with the same text apart, and caches each on its own (#1688)", async () => {
    const value = "198.51.100.7";
    const target = decidedDetail("2026112401_e-home_boot1_403", "svc.example", "HTTPS", { step: 5, stage: "svcb", value });
    const hint = decidedDetail("2026112401_e-home_boot1_404", "svc.example", "HTTPS", { step: 5, stage: "svcb_hint", value });
    const range = "198.51.100.0/24";
    const api = mockApi(
      inspectorRoutes(target, [
        { method: "GET", path: `/logs/${hint.id}`, body: () => hint },
        {
          method: "GET",
          path: "/bundles/block-common/explain",
          // An address range, as Core applies it: to addresses only.
          body: (c: Call) => {
            const matched = c.query.get("value_type") !== "name";
            return {
              bundle: "block-common",
              name: c.query.get("name") ?? "",
              outcome: matched ? "block" : "none",
              step: matched ? "network" : null,
              built: "same",
              feed_runs: { "block-manual": 4 },
              represents: { kind: "current_feeds", head: null, built_at: null }, block_cancelled_in: [], allow_cancelled_by: [], allow_leaves_answer: false,
              matches: matched ? [{ feed: "block-manual", line: 3, role: "decisive", rule: range }] : [],
            };
          },
        },
      ]),
    );
    const { qc } = renderLive(`/queries/${target.id}`);
    fireEvent.click(await screen.findByRole("button", { name: "Check this bundle again" }));
    expect(await screen.findByText("No rules in this bundle matched.")).toBeInTheDocument();

    window.history.pushState(null, "", `/queries/${hint.id}`);
    act(() => {
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    await waitFor(() => expect(api.calls.some((c) => c.path === `/logs/${hint.id}`)).toBe(true));
    fireEvent.click(await screen.findByRole("button", { name: "Check this bundle again" }));
    expect(await screen.findByText(range)).toBeInTheDocument();

    const calls = api.calls.filter((c) => c.path === "/bundles/block-common/explain");
    expect(calls.map((c) => [c.query.get("name"), c.query.get("qtype"), c.query.get("value_type")])).toEqual([
      [value, "HTTPS", "name"],
      [value, "HTTPS", "address"],
    ]);
    expect(qc.getQueryCache().findAll({ queryKey: ["bundle-explain"] })).toHaveLength(2);
  });
});
