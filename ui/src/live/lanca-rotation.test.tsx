import { createHash } from "node:crypto";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { rootCertificate } from "@/lib/pem";
import { makeQueryClient } from "@/lib/query-client";
import fixtures from "@/test/fixtures/core.json";
import { expirableSession } from "@/test/helpers";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { HOME_CA_PEM } from "../../demo/home-ca";
import { LiveApp } from "./app";

const [ROOT_PEM_1, ROOT_PEM_2] = [
  ...HOME_CA_PEM.matchAll(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g),
].map((m) => m[0]);

function certInfo(pem: string) {
  const parsed = rootCertificate(pem);
  if ("why" in parsed) throw new Error(parsed.why);
  return {
    der: parsed.der,
    pem: parsed.pem,
    fp: `SHA256:${createHash("sha256").update(parsed.der).digest("hex")}`,
  };
}

const ROOT_1 = certInfo(ROOT_PEM_1!);
const ROOT_2 = certInfo(ROOT_PEM_2!);
const ROOT_3_FP = `SHA256:${"3".repeat(64)}`;

interface MockWs {
  onopen: (() => void) | null;
  onmessage: ((ev: { data: string }) => void) | null;
  onclose: ((ev?: CloseEvent) => void) | null;
  onerror: (() => void) | null;
  close: () => void;
}

function installMockWebSocket() {
  const sockets: MockWs[] = [];
  class FakeWebSocket {
    onopen: (() => void) | null = null;
    onmessage: ((ev: { data: string }) => void) | null = null;
    onclose: ((ev?: CloseEvent) => void) | null = null;
    onerror: (() => void) | null = null;
    constructor() {
      sockets.push(this);
      queueMicrotask(() => this.onopen?.());
    }
    close() {
      this.onclose?.();
    }
  }
  const orig = globalThis.WebSocket;
  vi.stubGlobal("WebSocket", FakeWebSocket);
  return {
    sockets,
    send(type: string, data: unknown) {
      const payload = JSON.stringify({ type, data });
      for (const s of sockets) s.onmessage?.({ data: payload });
    },
    restore() {
      vi.stubGlobal("WebSocket", orig);
    },
  };
}

type RootFixture = { fp: string; pem: string };

function baseIdentity(overrides: Record<string, unknown> = {}) {
  return {
    ...structuredClone(fixtures["/identity"]),
    instance_id: "inst-lanca-test",
    dataset: "ds-lanca",
    lanca_fingerprint: ROOT_1.fp,
    lanca_zones: ["home.arpa"],
    plain_http: false,
    services: {
      downloads: "https://picket.home.arpa:8444",
      root: "https://192.0.2.10:8444",
      downloads_http: null,
      metrics: null,
      edge_api: "https://192.0.2.10:7443",
    },
    ...overrides,
  };
}

function baseSettingsView(overrides: Record<string, unknown> = {}) {
  const base = structuredClone(fixtures["/settings"]) as unknown as {
    version: string;
    stored: string[];
    read_only: string[];
    release_keys: string[];
    lanca: {
      fingerprint: string;
      zones: string[];
      created_at: string;
      download: string;
      pem: string;
      clock_synced: boolean;
      web_tls: "managed" | "file" | "off";
      listeners: { edge_id: string; edge_name: string; listener: string; state: string; root: string | null }[];
    };
    settings: {
      web: {
        port: number;
        tls: string;
        names: string[];
        addresses: string[];
        bind: string | null;
        cert_file: string | null;
        key_file: string | null;
        session_idle: string;
        session_lifetime: string;
      };
      edge_dns: { name: string; port: number; dot_port: number; doh_port: number };
      lanca: { zones: string[] };
      [key: string]: unknown;
    };
  };
  base.version = "v1";
  base.stored = [];
  base.lanca.fingerprint = ROOT_1.fp;
  base.lanca.pem = ROOT_1.pem;
  base.lanca.zones = ["home.arpa"];
  base.lanca.web_tls = "managed";
  base.lanca.listeners = [
    { edge_id: "e-1", edge_name: "Home gateway", listener: "doh", state: "current", root: ROOT_1.fp },
  ];
  base.settings.web.port = 8443;
  base.settings.web.tls = "managed";
  base.settings.web.names = [];
  base.settings.edge_dns.name = "dns.home.arpa";
  base.settings.lanca.zones = ["home.arpa"];
  return { ...base, ...overrides };
}

function captureDownloadedBlobs(prefix: string): Blob[] {
  const savedBlobs: Blob[] = [];
  vi.spyOn(URL, "createObjectURL").mockImplementation((obj) => {
    if (obj instanceof Blob) savedBlobs.push(obj);
    return `blob:${prefix}-${savedBlobs.length}`;
  });
  vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  return savedBlobs;
}

function mockRotationCycle(
  opts: {
    tls?: "managed" | "file" | "off";
    onRotate?: (setRoot: (next: RootFixture) => void) => unknown;
    routes?: Route[];
  } = {},
) {
  const tls = opts.tls ?? "managed";
  let activeRoot: RootFixture = ROOT_1;
  const buildView = (version = "v1") => {
    const v = baseSettingsView({ version });
    v.lanca.web_tls = tls;
    v.settings.web.tls = tls;
    v.lanca.fingerprint = activeRoot.fp;
    v.lanca.pem = activeRoot.pem;
    return v;
  };
  mockApi([
    ...(opts.routes ?? []),
    {
      method: "GET",
      path: "/identity",
      pure: true,
      body: () => baseIdentity({ lanca_fingerprint: activeRoot.fp, plain_http: tls === "off" }),
    },
    { method: "GET", path: "/settings", pure: true, body: () => buildView("v1") },
    {
      method: "POST",
      path: "/lanca/rotate",
      body: () => {
        if (opts.onRotate) {
          return opts.onRotate((next) => {
            activeRoot = next;
          });
        }
        activeRoot = ROOT_2;
        return buildView("v2");
      },
    },
  ]);
}

function renderLive(path = "/lan-ca") {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("live LAN CA root rotation guards, zone order consistency, and conflict refresh", () => {
  it("guards in-app navigation, browser Back, unload, and logout until explicit confirmation and preserves verified downloads on cancel", async () => {
    const savedBlobs = captureDownloadedBlobs("guard");
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(false);
    const goSpy = vi.spyOn(window.history, "go").mockImplementation(() => {});

    mockRotationCycle();

    renderLive("/settings");
    await screen.findByRole("heading", { name: "Settings" });
    fireEvent.click(screen.getByRole("link", { name: "LAN CA" }));
    await screen.findByText(ROOT_1.fp);

    // Rotate root (same-zone path).
    fireEvent.click(screen.getByRole("button", { name: "Rotate root" }));
    fireEvent.click(await screen.findByRole("button", { name: "Replace root" }));
    expect(await screen.findByText("Download the replacement root")).toBeInTheDocument();
    expect(await screen.findByText(ROOT_2.fp)).toBeInTheDocument();

    // Clicking Download PEM alone does NOT clear the warning or guard.
    const pemBtn = screen.getByRole("button", { name: "Download PEM" });
    await waitFor(() => expect(pemBtn).toBeEnabled());
    fireEvent.click(pemBtn);
    expect(screen.getByText("Download the replacement root")).toBeInTheDocument();

    // In-app navigation warns; cancelling stays on LAN CA with verified download intact.
    fireEvent.click(screen.getByRole("link", { name: "Settings" }));
    expect(await screen.findByText("Leave without confirming the replacement root?")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Stay on LAN CA" }));
    expect(screen.getByRole("heading", { name: "LAN CA" })).toBeInTheDocument();
    expect(screen.getByText("Download the replacement root")).toBeInTheDocument();

    // Verified CRT download still works after cancelled navigation and carries ROOT_2 DER bytes.
    fireEvent.click(screen.getByRole("button", { name: "Download CRT" }));
    expect(savedBlobs).toHaveLength(2);
    const crtBytes = new Uint8Array(await savedBlobs[1]!.arrayBuffer());
    expect(Array.from(crtBytes)).toEqual(Array.from(ROOT_2.der));

    // Browser Back (popstate to index 0 /settings) prompts via window.confirm; cancelling restores history and stays on /ca.
    window.history.replaceState({ picketIndex: 0 }, "", "/settings");
    fireEvent(window, new PopStateEvent("popstate", { state: { picketIndex: 0 } }));
    expect(confirmSpy).toHaveBeenCalled();
    expect(goSpy).toHaveBeenCalledWith(1);
    expect(screen.getByRole("heading", { name: "LAN CA" })).toBeInTheDocument();
    expect(screen.getByText("Download the replacement root")).toBeInTheDocument();

    // beforeunload cancels unload while unconfirmed.
    const unload = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(unload);
    expect(unload.defaultPrevented).toBe(true);

    // Log out also warns while replacement root is unconfirmed.
    fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: /Log out/i }));
    expect(await screen.findByText("Leave without confirming the replacement root?")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Stay on LAN CA" }));
    expect(screen.getByRole("heading", { name: "LAN CA" })).toBeInTheDocument();

    // Explicit confirmation clears the warning and allows unload/navigation cleanly.
    fireEvent.click(screen.getByRole("button", { name: "I have the root file" }));
    expect(screen.queryByText("Download the replacement root")).not.toBeInTheDocument();
    const unloadAfter = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(unloadAfter);
    expect(unloadAfter.defaultPrevented).toBe(false);

    fireEvent.click(screen.getByRole("link", { name: "Settings" }));
    expect(await screen.findByRole("heading", { name: "Settings" })).toBeInTheDocument();
  });

  it("closes the leave prompt while the session is expired, never runs it after sign-in, and keeps guarding the unconfirmed root (#1504)", async () => {
    const auth = expirableSession();
    mockRotationCycle({ routes: auth.routes });

    renderLive("/lan-ca");
    await screen.findByText(ROOT_1.fp);
    fireEvent.click(screen.getByRole("button", { name: "Rotate root" }));
    fireEvent.click(await screen.findByRole("button", { name: "Replace root" }));
    expect(await screen.findByText("Download the replacement root")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: "Settings" }));
    expect(await screen.findByText("Leave without confirming the replacement root?")).toBeInTheDocument();

    // Expiry closes the prompt and leaves no backdrop or focus trap over sign-in.
    await auth.expire();
    expect(screen.queryByText("Leave without confirming the replacement root?")).not.toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    // Signing back in neither reopens the prompt nor leaves LAN CA on its behalf.
    await auth.signIn();
    expect(screen.queryByText("Leave without confirming the replacement root?")).not.toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "LAN CA" })).toBeInTheDocument();
    expect(screen.getByText("Download the replacement root")).toBeInTheDocument();

    // The root is still unconfirmed, so leaving still asks first.
    fireEvent.click(screen.getByRole("link", { name: "Settings" }));
    expect(await screen.findByText("Leave without confirming the replacement root?")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Stay on LAN CA" }));
    expect(screen.getByRole("heading", { name: "LAN CA" })).toBeInTheDocument();
  });

  it("preserves the verified download after a lost rotation response when follow-up read finds the new root", async () => {
    const savedBlobs = captureDownloadedBlobs("lost");

    mockRotationCycle({
      onRotate: (setRoot) => {
        setRoot(ROOT_2);
        return reply(502, { error: { code: "bad_gateway", message: "proxy lost reply" } });
      },
    });

    renderLive("/lan-ca");
    await screen.findByText(ROOT_1.fp);
    fireEvent.click(screen.getByRole("button", { name: "Rotate root" }));
    fireEvent.click(await screen.findByRole("button", { name: "Replace root" }));

    expect(await screen.findByText("Download the replacement root")).toBeInTheDocument();
    expect(await screen.findByText(ROOT_2.fp)).toBeInTheDocument();

    // Navigating away warns and cancelling preserves the verified download from the recovered root.
    fireEvent.click(screen.getByRole("link", { name: "Settings" }));
    expect(await screen.findByText("Leave without confirming the replacement root?")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Stay on LAN CA" }));

    const pemBtn = screen.getByRole("button", { name: "Download PEM" });
    await waitFor(() => expect(pemBtn).toBeEnabled());
    fireEvent.click(pemBtn);
    expect(savedBlobs).toHaveLength(1);
    const parsed = rootCertificate(await savedBlobs[0]!.text());
    expect("der" in parsed && Array.from(parsed.der)).toEqual(Array.from(ROOT_2.der));
  });

  it("explains listener impact accurately for managed, external file, and plain HTTP web listeners", async () => {
    for (const [tls, expectedReview, expectedPost] of [
      [
        "managed",
        /immediately reissue its managed HTTPS certificate/i,
        /already switched its managed HTTPS certificate/i,
      ],
      [
        "file",
        /configured external certificate file and will not be reissued/i,
        /externally supplied certificate file/i,
      ],
      [
        "off",
        /plain HTTP and do not use a LAN CA certificate/i,
        /runs over plain HTTP/i,
      ],
    ] as const) {
      mockRotationCycle({ tls });

      const { unmount } = renderLive("/lan-ca");
      await screen.findByText(ROOT_1.fp);
      fireEvent.click(screen.getByRole("button", { name: "Rotate root" }));
      expect(await screen.findByText(expectedReview)).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Replace root" }));
      expect(await screen.findByText(expectedPost)).toBeInTheDocument();
      unmount();
    }
  });

  it("explains concurrent root replacement from another tab, hides stale downloads while refreshing, and flags a superseded local rotation", async () => {
    const ws = installMockWebSocket();
    mockRotationCycle();

    renderLive("/lan-ca");
    await screen.findByText(ROOT_1.fp);

    // Local rotation sends its own lanca WS event -> should NOT warn "replaced in another session".
    fireEvent.click(screen.getByRole("button", { name: "Rotate root" }));
    fireEvent.click(await screen.findByRole("button", { name: "Replace root" }));
    expect(await screen.findByText(ROOT_2.fp)).toBeInTheDocument();
    act(() => {
      ws.send("lanca", { event: "rotated", root: ROOT_2.fp, previous: ROOT_1.fp, current: ROOT_2.fp });
    });
    expect(screen.queryByText("LAN CA root replaced in another session")).not.toBeInTheDocument();

    // Before confirming ROOT_2, another tab rotates ROOT_2 -> ROOT_3 (with refresh initially pending/stale).
    act(() => {
      ws.send("lanca", { event: "rotated", root: ROOT_3_FP, previous: ROOT_2.fp, current: ROOT_3_FP });
    });
    expect(await screen.findByText("LAN CA root replaced in another session")).toBeInTheDocument();
    expect(screen.getByText(/has already been superseded/i)).toBeInTheDocument();
    // Stale ROOT_2 downloads must be hidden while cached fingerprint != ROOT_3_FP.
    expect(screen.queryByRole("button", { name: "Download PEM" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Download CRT" })).not.toBeInTheDocument();
    expect(screen.getByText("LAN CA details may be out of date")).toBeInTheDocument();
    ws.restore();
  });

  it("warns on stored empty web.names and inherited edge_dns.name, submits reordered zones, and keeps replacement addresses after rotation", async () => {
    let zones = ["home.arpa", "corp.lan"];
    let activeRoot = ROOT_1;
    let version = "v1";
    const rotateCalls: { rotate_from: string; zones?: string[] }[] = [];

    mockApi([
      {
        method: "GET",
        path: "/identity",
        pure: true,
        body: () => baseIdentity({ lanca_fingerprint: activeRoot.fp, lanca_zones: zones }),
      },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => {
          const v = baseSettingsView({ version, stored: ["web.names", "lanca.zones"] });
          v.lanca.fingerprint = activeRoot.fp;
          v.lanca.pem = activeRoot.pem;
          v.lanca.zones = [...zones];
          v.settings.lanca.zones = [...zones];
          v.settings.web.names = []; // stored empty list -> Core still derives picket.<first-zone>
          v.settings.edge_dns.name = `dns.${zones[0]}`; // NOT in stored -> inherited!
          return v;
        },
      },
      {
        method: "POST",
        path: "/lanca/rotate",
        body: (c: Call) => {
          const b = c.body as { rotate_from: string; zones?: string[] };
          rotateCalls.push(b);
          if (b.zones) zones = [...b.zones];
          activeRoot = ROOT_2;
          version = "v2";
          const v = baseSettingsView({ version, stored: ["web.names", "lanca.zones"] });
          v.lanca.fingerprint = activeRoot.fp;
          v.lanca.pem = activeRoot.pem;
          v.lanca.zones = [...zones];
          v.settings.lanca.zones = [...zones];
          v.settings.web.names = [];
          v.settings.edge_dns.name = `dns.${zones[0]}`;
          return v;
        },
      },
    ]);

    renderLive("/lan-ca");
    const zonesInput = await screen.findByLabelText("Permitted zones");
    expect((zonesInput as HTMLInputElement).value).toBe("home.arpa, corp.lan");

    // Reorder two zones so primary zone switches home.arpa -> corp.lan.
    fireEvent.change(zonesInput, { target: { value: "corp.lan, home.arpa" } });
    fireEvent.click(screen.getByRole("button", { name: "Review zone order rotation" }));

    // Review shows BOTH immediate console hostname change (even though web.names is stored as [])
    // AND immediate inherited encrypted DNS hostname change.
    expect(await screen.findByText("Console hostname will change immediately")).toBeInTheDocument();
    expect(screen.getByText(/https:\/\/picket\.corp\.lan:8443/)).toBeInTheDocument();
    expect(screen.getByText("Encrypted DNS hostname will change immediately")).toBeInTheDocument();
    expect(screen.getByText(/dns\.corp\.lan/)).toBeInTheDocument();

    // Confirm rotation -> sends reordered zones explicitly to Core!
    fireEvent.click(screen.getByRole("button", { name: "Replace root" }));
    expect(await screen.findByText("Updated addresses after rotation")).toBeInTheDocument();
    expect(rotateCalls).toEqual([{ rotate_from: ROOT_1.fp, zones: ["corp.lan", "home.arpa"] }]);

    // Replacement console URL and encrypted DNS hostname STAY visible after rotation succeeds.
    expect(screen.getByText("https://picket.corp.lan:8443")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy replacement console URL" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy encrypted DNS hostname" })).toBeInTheDocument();
    expect(screen.getAllByText("dns.corp.lan").length).toBeGreaterThanOrEqual(1);
  });

  it("omits derived console/DNS warnings when web.names is explicit and edge_dns.name is disabled or custom, and accepts zone apex hostnames", async () => {
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity({ lanca_zones: ["home.arpa", "lan"] }) },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => {
          const v = baseSettingsView({ stored: ["web.names", "edge_dns.name", "lanca.zones"] });
          v.lanca.zones = ["home.arpa", "lan"];
          v.settings.lanca.zones = ["home.arpa", "lan"];
          v.settings.web.names = ["lan"]; // zone apex hostname!
          v.settings.edge_dns.name = ""; // explicitly disabled
          return v;
        },
      },
    ]);

    renderLive("/lan-ca");
    const zonesInput = await screen.findByLabelText("Permitted zones");
    // Narrow to single-label zone "lan" (zone apex web.names="lan" is valid under "lan"!).
    fireEvent.change(zonesInput, { target: { value: "lan" } });
    expect(screen.queryByText(/Keep a permitted zone for/i)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Review zone rotation" }));
    expect(await screen.findByText("Confirm root certificate replacement")).toBeInTheDocument();
    expect(screen.queryByText("Console hostname will change immediately")).not.toBeInTheDocument();
    expect(screen.queryByText("Encrypted DNS hostname will change immediately")).not.toBeInTheDocument();
  });

  it("refuses zones that a hostname in use or the inherited encrypted DNS name doesn't fit", async () => {
    let view = baseSettingsView();
    let zones: string[] = [];
    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity({ lanca_zones: zones }) },
      { method: "GET", path: "/settings", pure: true, body: () => view },
    ]);
    const open = async (webNames: string[], edgeDns: string | null) => {
      zones = ["home.arpa", "lan"];
      view = baseSettingsView({ stored: ["web.names", ...(edgeDns === null ? [] : ["edge_dns.name"])] });
      view.lanca.zones = zones;
      view.settings.lanca.zones = zones;
      view.settings.web.names = webNames;
      if (edgeDns !== null) view.settings.edge_dns.name = edgeDns;
      const { unmount } = renderLive("/lan-ca");
      const input = await screen.findByLabelText("Permitted zones");
      const problem = (zones: string) => {
        fireEvent.change(input, { target: { value: zones } });
        const alert = screen.queryByText("Check permitted zones")?.closest('[role="alert"]');
        const why = alert?.textContent.replace("Check permitted zones", "") ?? null;
        // Zones with a problem can't be used.
        expect(screen.getByRole<HTMLButtonElement>("button", { name: /^(Rotate root|Review)/ }).disabled, zones).toBe(why !== null);
        return why;
      };
      return { problem, unmount };
    };

    let page = await open(["picket.home.arpa"], "dns.home.arpa");
    for (const good of ["home.arpa", "HOME.arpa.", "lan, home.arpa"]) expect(page.problem(good), good).toBeNull();
    expect(page.problem(" , ")).toContain("Enter at least one permitted zone");
    for (const bad of ["home.arpa -x.lan", "home.arpa a..b", `home.arpa ${"a23456789.".repeat(26)}lan`]) {
      expect(page.problem(bad), bad).toContain("is not a valid DNS zone");
    }
    for (const lost of ["lan", "me.arpa", "sub.home.arpa"]) {
      expect(page.problem(lost), lost).toContain("Keep a permitted zone for picket.home.arpa");
    }
    expect(page.problem("home.arpa dns.home.arpa")).toContain("cannot be a permitted zone itself");
    page.unmount();

    page = await open(["picket.home.arpa"], "dns.lan");
    expect(page.problem("home.arpa")).toContain("Keep a permitted zone for dns.lan");
    page.unmount();

    // Without a name of its own the encrypted DNS name follows the first zone.
    page = await open(["dns.lan"], null);
    expect(page.problem("lan")).toContain("would collide with console hostname dns.lan");
    expect(page.problem("home.arpa lan")).toBeNull();
    page.unmount();
    page = await open(["picket.dns.lan"], null);
    expect(page.problem("lan")).toContain("would collide with console hostname picket.dns.lan");
    expect(page.problem("home.arpa lan")).toBeNull();
    page.unmount();
  });

  it("keeps edits and conflict banner across a failed refresh after 409 lanca_root_changed and 409 settings_changed until fresh data arrives", async () => {
    let settingsFail = false;
    let version = "v1";
    let activeRoot = ROOT_1;
    let conflictMode: "root" | "settings" | "ok" = "root";

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity({ lanca_fingerprint: activeRoot.fp }) },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => {
          if (settingsFail) {
            return reply(503, { error: { code: "unavailable", message: "Core unreachable" } });
          }
          const v = baseSettingsView({ version });
          v.lanca.fingerprint = activeRoot.fp;
          v.lanca.pem = activeRoot.pem;
          return v;
        },
      },
      {
        method: "POST",
        path: "/lanca/rotate",
        refuses: true,
        body: () => {
          if (conflictMode === "root") {
            activeRoot = ROOT_2;
            version = "v2";
            settingsFail = true; // follow-up GET /settings after 409 fails!
            return reply(409, { error: { code: "lanca_root_changed", message: "root replaced elsewhere" } });
          }
          if (conflictMode === "settings") {
            version = "v3";
            settingsFail = true; // follow-up GET /settings after 409 fails!
            return reply(409, { error: { code: "settings_changed", message: "settings changed elsewhere" } });
          }
          version = "v4";
          const v = baseSettingsView({ version });
          v.lanca.fingerprint = ROOT_1.fp;
          v.lanca.pem = ROOT_1.pem;
          v.lanca.zones = ["corp.lan"];
          v.settings.lanca.zones = ["corp.lan"];
          return v;
        },
      },
    ]);

    renderLive("/lan-ca");
    const zonesInput = await screen.findByLabelText("Permitted zones");
    fireEvent.change(zonesInput, { target: { value: "corp.lan" } });
    fireEvent.click(screen.getByRole("button", { name: "Review zone rotation" }));
    fireEvent.click(await screen.findByRole("button", { name: "Replace root" }));

    // 409 lanca_root_changed + failed refresh: edits and conflict remain, cached details flagged stale, downloads hidden.
    expect(await screen.findByText("LAN CA root changed elsewhere")).toBeInTheDocument();
    expect(screen.getByText("LAN CA details may be out of date")).toBeInTheDocument();
    expect(screen.getByText("Cached SHA-256 fingerprint (unconfirmed)")).toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Permitted zones").value).toBe("corp.lan");
    expect(screen.queryByRole("button", { name: "Download PEM" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Reload root state" })).not.toBeInTheDocument();

    // First Retry refresh fails -> edits and conflict STILL kept.
    const conflictCard = screen.getByText("LAN CA root changed elsewhere").closest("[role=alert]") as HTMLElement;
    fireEvent.click(within(conflictCard).getByRole("button", { name: "Retry refresh" }));
    await waitFor(() => expect(within(conflictCard).getByText(/Could not refresh current settings/i)).toBeInTheDocument());
    expect(screen.getByLabelText<HTMLInputElement>("Permitted zones").value).toBe("corp.lan");

    // Second Retry refresh succeeds -> fresh ROOT_2 loads, edits kept, Reload root state now available.
    settingsFail = false;
    fireEvent.click(within(conflictCard).getByRole("button", { name: "Retry refresh" }));
    expect(await screen.findByText(ROOT_2.fp)).toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Permitted zones").value).toBe("corp.lan");
    expect(within(conflictCard).getByRole("button", { name: "Reload root state" })).toBeInTheDocument();

    // Now test 409 settings_changed followed by failed refresh!
    conflictMode = "settings";
    fireEvent.click(screen.getByRole("button", { name: "Review zone rotation" }));
    fireEvent.click(await screen.findByRole("button", { name: "Replace root" }));

    const settingsConflict = (await screen.findByText("Settings changed elsewhere")).closest("[role=alert]") as HTMLElement;
    expect(within(settingsConflict).getByText(/Current settings could not be refreshed/i)).toBeInTheDocument();
    expect(within(settingsConflict).getByRole("button", { name: "Save mine over it" })).toBeDisabled();
    expect(screen.getByLabelText<HTMLInputElement>("Permitted zones").value).toBe("corp.lan");

    // Retry succeeds -> warnings appear and Save mine over it becomes enabled.
    settingsFail = false;
    conflictMode = "ok";
    fireEvent.click(within(settingsConflict).getByRole("button", { name: "Retry refresh" }));
    await waitFor(() => expect(within(settingsConflict).getByRole("button", { name: "Save mine over it" })).toBeEnabled());
    expect(within(settingsConflict).getByText("Console hostname will change immediately")).toBeInTheDocument();
    expect(within(settingsConflict).getByText("Encrypted DNS hostname will change immediately")).toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Permitted zones").value).toBe("corp.lan");
  });

  it("handles a dropped rotation when follow-up read also fails, avoids false external-rotation alert on late own WS event, guards navigation, and auto-recovers on background refresh", async () => {
    const ws = installMockWebSocket();
    let activeRoot = ROOT_1;
    let settingsFail = false;

    mockApi([
      { method: "GET", path: "/identity", pure: true, body: () => baseIdentity({ lanca_fingerprint: activeRoot.fp }) },
      {
        method: "GET",
        path: "/settings",
        pure: true,
        body: () => {
          if (settingsFail) {
            return reply(503, { error: { code: "unavailable", message: "TLS trust pending" } });
          }
          const v = baseSettingsView();
          v.lanca.fingerprint = activeRoot.fp;
          v.lanca.pem = activeRoot.pem;
          return v;
        },
      },
      {
        method: "POST",
        path: "/lanca/rotate",
        body: () => {
          activeRoot = ROOT_2;
          settingsFail = true;
          return reply(502, { error: { code: "bad_gateway", message: "connection dropped" } });
        },
      },
    ]);

    const { qc } = renderLive("/lan-ca");
    await screen.findByText(ROOT_1.fp);

    fireEvent.click(screen.getByRole("button", { name: "Rotate root" }));
    fireEvent.click(await screen.findByRole("button", { name: "Replace root" }));

    // Dropped reply + failed follow-up read: warns cached CA details are unconfirmed, hides downloads, and guards leaving.
    expect(await screen.findByText("LAN CA details may be out of date")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Download PEM" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("link", { name: "Settings" }));
    expect(await screen.findByText("Leave without confirming the replacement root?")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Stay on LAN CA" }));

    // Late lanca WS event for our own rotation does NOT trigger "replaced in another session",
    // and once Core becomes reachable again, background refetch resolves into the verified replacement download.
    // That read may end the draft, so the zones take no edit until then.
    expect(screen.getByRole("textbox", { name: "Permitted zones" })).toBeDisabled();
    settingsFail = false;
    act(() => {
      ws.send("lanca", { event: "rotated", root: ROOT_2.fp, previous: ROOT_1.fp, current: ROOT_2.fp });
    });
    expect(screen.queryByText("LAN CA root replaced in another session")).not.toBeInTheDocument();
    await act(async () => {
      await qc.invalidateQueries({ queryKey: ["settings"] });
    });
    expect(await screen.findByText("Download the replacement root")).toBeInTheDocument();
    expect(await screen.findByText(ROOT_2.fp)).toBeInTheDocument();
    expect(screen.queryByText("LAN CA details may be out of date")).not.toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: "Permitted zones" })).toBeEnabled();
    ws.restore();
  });

  it("follows Core's running listener TLS mode rather than restart-pending saved web.tls", async () => {
    for (const [runningTls, savedTls, plainHttp, expectedReview, expectedPending] of [
      [
        "managed",
        "file",
        false,
        /immediately reissue its managed HTTPS certificate/i,
        /an external certificate file was saved but does not take effect until Core restarts/i,
      ],
      [
        "managed",
        "off",
        false,
        /immediately reissue its managed HTTPS certificate/i,
        /plain HTTP was saved but does not take effect until Core restarts/i,
      ],
      [
        "file",
        "managed",
        false,
        /continue using your configured external certificate file/i,
        /a saved managed HTTPS change takes effect after restart/i,
      ],
      [
        "off",
        "managed",
        true,
        /currently use plain HTTP/i,
        /a saved HTTPS change takes effect after restart/i,
      ],
    ] as const) {
      mockApi([
        {
          method: "GET",
          path: "/identity",
          pure: true,
          body: () => baseIdentity({ plain_http: plainHttp }),
        },
        {
          method: "GET",
          path: "/settings",
          pure: true,
          body: () => {
            const v = baseSettingsView({ stored: ["web.tls"] });
            v.lanca.web_tls = runningTls;
            v.settings.web.tls = savedTls;
            return v;
          },
        },
      ]);

      const { unmount } = renderLive("/lan-ca");
      await screen.findByText(ROOT_1.fp);
      fireEvent.click(screen.getByRole("button", { name: "Rotate root" }));
      expect(await screen.findByText(expectedReview)).toBeInTheDocument();
      expect(screen.getAllByText(expectedPending).length).toBeGreaterThanOrEqual(1);
      unmount();
    }
  });
});
