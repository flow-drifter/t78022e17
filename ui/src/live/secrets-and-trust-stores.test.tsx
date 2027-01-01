import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { applyEvent } from "@/api/events";
import type { SecretView } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { HOME_CA_PEM } from "../../demo/home-ca";
import { LiveApp } from "./app";
import { buildSecretOptions } from "./references";

const [CERT_PEM] = [...HOME_CA_PEM.matchAll(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g)].map(
  (m) => m[0],
);

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function baseIdentity() {
  return {
    instance_id: "inst-sec-1",
    version: "0.2.0",
    dataset: "ds-sec-1",
    started_at: "2026-12-20T00:00:00Z",
    fingerprint: "SHA256:corefp1",
    lanca_fingerprint: "SHA256:rootfp1",
    lanca_zones: ["home.arpa"],
    plain_http: false,
    services: { downloads: "", root: "", downloads_http: null, metrics: null, edge_api: null },
  };
}

describe("Missing secrets, unavailable external sources, and direct creation (#1315)", () => {
  it("excludes unlisted missing placeholders from secret pickers while preserving referenced missing labels", () => {
    const list: SecretView[] = [
      { name: "stored_key", display_name: "Stored Key", reference: "${secret:stored_key}", source: "local", writable: true, has_value: true, source_unavailable: false, edges: [] },
      { name: "missing_ref", reference: "${secret:missing_ref}", source: "", writable: false, has_value: false, source_unavailable: false, edges: [] },
      { name: "ext_down", reference: "${secret:ext_down}", source: "", writable: false, has_value: false, source_unavailable: true, edges: [] },
    ];
    const opts = buildSecretOptions(list, ["missing_ref"], "None", true);
    expect(opts).toEqual([
      { value: "", label: "None" },
      { value: "stored_key", label: "Stored Key" },
      { value: "missing_ref", label: "missing_ref (missing)" },
    ]);
  });

  it("surfaces Core-only missing secrets for direct create_only creation, blocks concurrent overwrite, and separates unavailable external sources", async () => {
    let secrets: SecretView[] = [
      {
        name: "core_only_missing",
        reference: "${secret:core_only_missing}",
        source: "",
        writable: false,
        has_value: false,
        source_unavailable: false,
        edges: [],
      },
      {
        name: "external_unverified",
        reference: "${secret:external_unverified}",
        source: "",
        writable: false,
        has_value: false,
        source_unavailable: true,
        edges: [],
      },
    ];
    let conflictNext = true;
    const puts: { path: string; createOnly: string | null; body: unknown }[] = [];

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/secrets", pure: true, body: () => ({ items: secrets, next_cursor: null }) },
      { method: "GET", path: "/unifi/controllers", pure: true, body: () => [] },
      { method: "GET", path: "/edges", pure: true, body: () => ({ items: [], next_cursor: null }) },
      {
        method: "GET",
        path: "/references",
        pure: true,
        body: (c: Call) => ({
          kind: c.query.get("kind"),
          id: c.query.get("id"),
          used_by: [{ kind: "lookup_provider", id: "lp-1", name: "Threat API", field: "config.headers", role: "secret", exists: true }],
          uses: [],
        }),
      },
      {
        method: "PUT",
        path: /^\/secrets\/.+/,
        refuses: true,
        body: (c: Call) => {
          puts.push({ path: c.path, createOnly: c.query.get("create_only"), body: c.body });
          if (conflictNext) {
            conflictNext = false;
            return reply(409, { error: { code: "already_exists", message: "secret already exists" } });
          }
          secrets = secrets.map((s) =>
            s.name === "core_only_missing"
              ? { ...s, source: "local", writable: true, has_value: true, revision: "rev-created-0123456789abcdef" }
              : s,
          );
          return {
            name: "core_only_missing",
            reference: "${secret:core_only_missing}",
            source: "local",
            writable: true,
            has_value: true,
            revision: "rev-created-0123456789abcdef",
          };
        },
      },
    ]);

    renderLive("/secrets/core_only_missing");
    expect(await screen.findByText("Secret not stored in Core")).toBeInTheDocument();
    expect(await screen.findByText("Threat API")).toBeInTheDocument();

    // Clicking "Create local secret" switches to Settings with create_only=true form.
    fireEvent.click(screen.getByRole("button", { name: "Create local secret" }));
    const valueInput = await screen.findByLabelText<HTMLInputElement>("Secret value");
    expect(valueInput.type).toBe("password");
    fireEvent.change(valueInput, { target: { value: "super-secret-value" } });

    // Concurrent creation 409 surfaces error without offering silent overwrite.
    fireEvent.click(screen.getByRole("button", { name: "Create secret" }));
    expect(await screen.findByText(/secret already exists/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save mine over it" })).not.toBeInTheDocument();
    expect(puts.at(-1)?.createOnly).toBe("true");

    // Retrying once free creates the local secret and switches the view to the stored secret.
    fireEvent.click(screen.getByRole("button", { name: "Create secret" }));
    expect(await screen.findByText("Secret created")).toBeInTheDocument();

    // Unavailable external source blocks shadow creation and offers Retry instead.
    fireEvent.click(screen.getByRole("link", { name: /external_unverified/i }));
    expect((await screen.findAllByText("External secret source unavailable")).length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByRole("button", { name: "Create local secret" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await screen.findByText(/Creating a local replacement is disabled/i)).toBeInTheDocument();
    expect(screen.queryByLabelText("Secret value")).not.toBeInTheDocument();
  });

  it("creates no secret under a key that is taken, unknown or malformed", async () => {
    const secret = (name: string, over: Partial<SecretView>): SecretView => ({
      name,
      reference: `\${secret:${name}}`,
      source: "",
      writable: false,
      has_value: false,
      source_unavailable: false,
      edges: [],
      ...over,
    });
    const taken = secret("taken", { source: "local", writable: true, has_value: true });
    // While an outside source can't be asked, Core says so of every key it has no value for.
    let secrets = [taken, secret("missing", { source_unavailable: true })];
    const puts: string[] = [];
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/secrets", pure: true, body: () => ({ items: secrets, next_cursor: null }) },
      { method: "GET", path: "/unifi/controllers", pure: true, body: () => [] },
      { method: "GET", path: "/edges", pure: true, body: () => ({ items: [], next_cursor: null }) },
      {
        method: "PUT",
        path: /^\/secrets\/[^/]+$/,
        body: (c: Call) => {
          puts.push(c.path);
          secrets = [taken, secret("missing", { source: "local", writable: true, has_value: true })];
          return { name: "missing", display_name: null, has_value: true };
        },
      },
    ]);
    const open = async () => {
      const { unmount } = renderLive("/secrets");
      await screen.findByText("taken");
      fireEvent.click(screen.getByText("New secret"));
      await screen.findByLabelText("Secret key");
      return unmount;
    };
    const create = (name: string, value: string) => {
      fireEvent.change(screen.getByLabelText("Secret key"), { target: { value: name } });
      fireEvent.change(screen.getByLabelText("Secret value"), { target: { value } });
      fireEvent.click(screen.getByRole("button", { name: "Create secret" }));
    };
    const unmount = await open();
    for (const [name, value, why] of [
      ["Not A Key", "v", /must be 1–64 lowercase letters/],
      ["taken", "v", /"taken" already exists/],
      ["missing", "v", /cannot confirm whether "missing" already exists/],
    ] as const) {
      create(name, value);
      expect(await screen.findByText(why)).toBeInTheDocument();
    }
    expect(puts).toEqual([]);
    unmount();
    // Once the source answers, a key that is only referred to can be made.
    secrets = [taken, secret("missing", {})];
    await open();
    create("missing", "v");
    await waitFor(() => expect(puts).toEqual(["/secrets/missing"]));
  });

  it("offers direct local creation on a direct link to an unreferenced missing secret when references return 404, while blocking on transient errors", async () => {
    let failRefs = true;
    const puts: string[] = [];

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/secrets", pure: true, body: () => ({ items: [], next_cursor: null }) },
      { method: "GET", path: "/unifi/controllers", pure: true, body: () => [] },
      { method: "GET", path: "/edges", pure: true, body: () => ({ items: [], next_cursor: null }) },
      {
        method: "GET",
        path: "/references",
        refuses: true,
        body: () =>
          failRefs
            ? reply(503, { error: { code: "unavailable", message: "references offline" } })
            : reply(404, { error: { code: "not_found", message: "secret not found" } }),
      },
      {
        method: "PUT",
        path: "/secrets/direct_missing",
        body: (c: Call) => {
          puts.push(c.query.get("create_only") ?? "");
          return {
            name: "direct_missing",
            reference: "${secret:direct_missing}",
            source: "local",
            source_unavailable: false,
            writable: true,
            has_value: true,
            edges: [],
          };
        },
      },
    ]);

    renderLive("/secrets/direct_missing");
    expect(await screen.findByText("Could not check secret references")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Create local secret" })).not.toBeInTheDocument();

    failRefs = false;
    fireEvent.click(screen.getAllByRole("button", { name: "Retry" })[0]!);
    expect(await screen.findByText("Not referenced by any configured resource yet.")).toBeInTheDocument();
    expect(screen.queryByText("Could not load references")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Create local secret" }));
    fireEvent.change(await screen.findByLabelText("Secret value"), { target: { value: "fresh-val" } });
    fireEvent.click(screen.getByRole("button", { name: "Create secret" }));
    expect(await screen.findByText("Secret created")).toBeInTheDocument();
    expect(puts).toEqual(["true"]);
  });
});

describe("Controller impact warnings, gateway delivery details, and trust store coordination (#1316, #1326 checklist #1)", () => {
  it("warns on pending/failed controller usage reads, recovers on Retry, omits warnings for label-only edits, and shows full revisions & edge delivery details across all 5 states", async () => {
    let failControllers = true;
    let failRefs = true;
    const fullRev = "0123456789abcdef0123456789abcdef";
    let edgesState: SecretView["edges"] = [
      { edge: "e-1", name: "Home gateway", online: true, state: "applied", sent_revision: fullRev, applied_revision: fullRev },
      { edge: "e-2", name: "Cabin gateway", online: false, state: "pending", sent_revision: fullRev, applied_revision: "aaaa1111bbbb2222" },
      { edge: "e-3", name: "Lab gateway", online: true, state: "waiting_for_key", sent_revision: null, applied_revision: null },
      { edge: "e-4", name: "Vault gateway", online: true, state: "source_unavailable", sent_revision: "oldrev1", applied_revision: "oldrev1" },
      { edge: "e-5", name: "Empty gateway", online: false, state: "no_value", sent_revision: null, applied_revision: null },
    ];

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      {
        method: "GET",
        path: "/secrets",
        pure: true,
        body: () => ({
          items: [
            {
              name: "unifi_key",
              display_name: "UniFi Key",
              reference: "${secret:unifi_key}",
              source: "local",
              writable: true,
              has_value: true,
              source_unavailable: false,
              revision: fullRev,
              updated_at: "2026-12-20T00:00:00Z",
              edges: edgesState,
            },
          ],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/edges",
        pure: true,
        body: () => ({
          items: [
            { id: "e-1", name: "Home gateway" },
            { id: "e-2", name: "Cabin gateway" },
          ],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/unifi/controllers",
        refuses: true,
        body: () =>
          failControllers
            ? reply(503, { error: { code: "unavailable", message: "controllers offline" } })
            : [
                { edge: "e-1", url: "https://unifi1.lan", api_key_secret: "unifi_key", api_key_set: true, generation: 2, updated_at: "2026-12-20T00:00:00Z" },
                { edge: "e-2", url: "https://unifi2.lan", api_key_secret: "unifi_key", api_key_set: true, generation: 1, updated_at: "2026-12-20T00:00:00Z" },
              ],
      },
      {
        method: "GET",
        path: "/references",
        refuses: true,
        body: () =>
          failRefs
            ? reply(503, { error: { code: "unavailable", message: "refs offline" } })
            : {
                kind: "secret",
                id: "unifi_key",
                used_by: [
                  { kind: "edge", id: "e-1", name: "Home gateway", field: "unifi.api_key_secret", role: "secret", exists: true },
                  { kind: "edge", id: "e-2", name: "Cabin gateway", field: "unifi.api_key_secret", role: "secret", exists: true },
                ],
                uses: [],
              },
      },
    ]);

    const { qc } = renderLive("/secrets/unifi_key");

    // Full revision (not 16-char truncated) and gateway connectivity + on-demand sent/applied revisions for all 5 states.
    expect((await screen.findAllByText(fullRev)).length).toBeGreaterThanOrEqual(4);
    expect(screen.getAllByText("Online").length).toBeGreaterThanOrEqual(3);
    expect(screen.getAllByText("Offline").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("Delivery details for Cabin gateway")).toBeInTheDocument();
    expect(screen.getByText("aaaa1111bbbb2222")).toBeInTheDocument();
    expect(screen.getByText("Waiting for key")).toBeInTheDocument();
    expect(screen.getByText("Source unavailable")).toBeInTheDocument();
    expect(screen.getByText("Missing value")).toBeInTheDocument();

    // Live edge_status event invalidates qk.secrets and updates Cabin gateway to Online + Applied.
    edgesState = edgesState.map((e) =>
      e.edge === "e-2" ? { ...e, online: true, state: "applied", applied_revision: fullRev } : e,
    );
    act(() => {
      applyEvent(qc, { type: "edge_status", data: { edge: "e-2", event: "heartbeat" } });
    });
    await waitFor(() => expect(screen.queryByText("aaaa1111bbbb2222")).not.toBeInTheDocument());

    // Switch to Settings tab: label-only rename shows NO controller impact warning even when usage reads failed.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const labelInput = await screen.findByLabelText<HTMLInputElement>("Display name (optional)");
    fireEvent.change(labelInput, { target: { value: "UniFi Renamed" } });
    expect(screen.queryByText(/controller/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/the key of another service/i)).not.toBeInTheDocument();

    // Entering a new value surfaces incomplete controller usage warning + Retry while keeping the draft.
    const rotateInput = screen.getByLabelText<HTMLInputElement>("Rotate secret value");
    fireEvent.change(rotateInput, { target: { value: "rotated-secret" } });
    expect(await screen.findByText("Could not check UniFi controller usage")).toBeInTheDocument();
    expect(rotateInput.value).toBe("rotated-secret");
    expect(screen.getByText(/the key of another service/i)).toBeInTheDocument();

    // Retry recovers both controllers and shows shared-dependency generation renewal warning.
    failControllers = false;
    failRefs = false;
    fireEvent.click(screen.getAllByRole("button", { name: "Retry" })[0]!);
    expect(await screen.findByText("UniFi controller generation will renew")).toBeInTheDocument();
    expect(screen.getByText(/2 gateways \(Home gateway, Cabin gateway\)/)).toBeInTheDocument();
    expect(rotateInput.value).toBe("rotated-secret");
  });

  it("warns on delayed/failed UniFi references when editing a trust store, skips warning for name-only edits, and preserves conflict draft until Reload succeeds", async () => {
    let failRefs = true;
    let failGetStores = false;
    let storeName = "Internal CA";
    const storeBase = {
      id: "internal-ca",
      name: storeName,
      mozilla_roots: true,
      pem: CERT_PEM ?? "",
      certificates: [],
    };

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity() },
      { method: "GET", path: "/alerts", pure: true, body: () => ({ items: [], next_cursor: null }) },
      {
        method: "GET",
        path: "/trust-stores",
        refuses: true,
        body: () =>
          failGetStores
            ? reply(503, { error: { code: "unavailable", message: "trust stores busy" } })
            : { items: [{ ...storeBase, name: storeName }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/trust-stores/internal-ca",
        refuses: true,
        body: () =>
          failGetStores
            ? reply(503, { error: { code: "unavailable", message: "trust stores busy" } })
            : { ...storeBase, name: storeName },
      },
      {
        method: "GET",
        path: "/references",
        refuses: true,
        body: () =>
          failRefs
            ? reply(503, { error: { code: "unavailable", message: "refs down" } })
            : {
                kind: "trust_store",
                id: "internal-ca",
                used_by: [{ kind: "edge", id: "e-1", name: "Home gateway", field: "unifi.trust_store", role: "trust_store", exists: true }],
                uses: [],
              },
      },
      {
        method: "PUT",
        path: "/trust-stores/internal-ca",
        refuses: true,
        body: () => reply(409, { error: { code: "conflict", message: "trust store changed elsewhere" } }),
      },
    ]);

    renderLive("/trust-stores/internal-ca");
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    const nameInput = await screen.findByLabelText<HTMLInputElement>("Name");

    // Name-only rename shows no UniFi controller warning.
    fireEvent.change(nameInput, { target: { value: "Internal CA v2" } });
    expect(screen.queryByText(/UniFi controller/i)).not.toBeInTheDocument();

    // Toggling Mozilla roots with failed /references shows incomplete warning + Retry without dropping edits.
    fireEvent.click(screen.getByRole("switch", { name: "Include Mozilla roots" }));
    expect(await screen.findByText("Could not check UniFi controller usage")).toBeInTheDocument();
    expect(nameInput.value).toBe("Internal CA v2");

    failRefs = false;
    fireEvent.click(screen.getAllByRole("button", { name: "Retry" })[0]!);
    expect(await screen.findByText("UniFi controller generation will renew")).toBeInTheDocument();
    expect(screen.getByText(/gateway Home gateway/)).toBeInTheDocument();

    // Conflict detected by base comparison -> failed Reload preserves draft & conflict until Reload succeeds.
    storeName = "Server Updated CA";
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Trust store changed elsewhere")).toBeInTheDocument();

    failGetStores = true;
    fireEvent.click(screen.getByRole("button", { name: "Reload" }));
    expect(await screen.findByText(/Could not reload:.*trust stores busy/i)).toBeInTheDocument();
    expect(nameInput.value).toBe("Internal CA v2");

    failGetStores = false;
    fireEvent.click(screen.getByRole("button", { name: "Reload" }));
    await waitFor(() => expect(screen.queryByText("Trust store changed elsewhere")).not.toBeInTheDocument());
    expect(nameInput.value).toBe("Server Updated CA");
  });
});
