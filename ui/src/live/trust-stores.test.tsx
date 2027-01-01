import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { Alert, CertificateSummary, TrustStoreDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { GENERATED_ID } from "@/test/generated-id";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import { buildFinderResults } from "./finder-index";
import { certExpiryState, storeSummaryBadge } from "./trust-stores";

const SAMPLE_CERT_PEM = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n";
const SAMPLE_CERT_PEM_2 = "-----BEGIN CERTIFICATE-----\nMIIBCgKCAQEA0Z3VS5JJcds3xfn/ygWy\n-----END CERTIFICATE-----\n";

function isoOffsetDays(baseMs: number, days: number): string {
  return new Date(baseMs + days * 86_400 * 1000).toISOString();
}

function makeCert(baseMs: number, overrides: Partial<CertificateSummary> = {}): CertificateSummary {
  return {
    subject: "CN=Example Root CA",
    issuer: "CN=Example Root CA",
    not_before: isoOffsetDays(baseMs, -180),
    not_after: isoOffsetDays(baseMs, 365),
    ca: true,
    ...overrides,
  };
}

function makeAlert(overrides: Partial<Alert> & Pick<Alert, "id" | "kind" | "dedupe_key" | "title">): Alert {
  return {
    area: "health",
    count: 1,
    details: {},
    first_seen: "2026-12-10T00:00:00Z",
    last_seen: "2026-12-19T00:00:00Z",
    resolved_by_hand: false,
    severity: overrides.kind === "trust_store_certificate_expired" ? "critical" : "warning",
    state: "open",
    type: "operational",
    ...overrides,
  };
}

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

describe("trust store certificate health consistency", () => {
  const nowMs = Date.parse("2026-12-20T00:00:00Z");

  it("keeps list and inspector health consistent across healthy, expired, expiring, future, unknown, and mixed bundles with and without alerts", () => {
    const healthyCert = makeCert(nowMs, { subject: "CN=Healthy Root CA" });
    const expiringCert = makeCert(nowMs, {
      subject: "CN=Expiring Root CA",
      not_after: isoOffsetDays(nowMs, 12),
    });
    const expiredCert = makeCert(nowMs, {
      subject: "CN=Expired Root CA",
      not_after: isoOffsetDays(nowMs, -3),
    });
    const futureCert = makeCert(nowMs, {
      subject: "CN=Future Root CA",
      not_before: isoOffsetDays(nowMs, 14),
      not_after: isoOffsetDays(nowMs, 400),
    });
    const unknownCert = makeCert(nowMs, {
      subject: "CN=Unreadable Expiry CA",
      not_after: "not-a-date",
    });

    const expiringAlert = makeAlert({
      id: 101,
      kind: "trust_store_certificate_expiring",
      dedupe_key: "trust_store_certificate_expiring:expiring-ca:SHA256:aaa",
      title: "Trust store Expiring CA: certificate CN=Expiring Root CA expires soon",
      details: {
        trust_store: "expiring-ca",
        subject: expiringCert.subject,
        not_after: expiringCert.not_after,
      },
    });
    const expiredAlert = makeAlert({
      id: 102,
      kind: "trust_store_certificate_expired",
      dedupe_key: "trust_store_certificate_expired:expired-ca:SHA256:bbb",
      title: "Trust store Expired CA: certificate CN=Expired Root CA expired",
      details: {
        trust_store: "expired-ca",
        subject: expiredCert.subject,
        not_after: expiredCert.not_after,
      },
    });

    // Empty / Mozilla-only stores.
    expect(storeSummaryBadge({ id: "moz", name: "Moz", mozilla_roots: true, pem: "", certificates: [] }, [], nowMs)).toEqual({
      label: "Mozilla only",
      tone: "gray",
    });
    expect(storeSummaryBadge({ id: "empty", name: "Empty", mozilla_roots: false, pem: "", certificates: [] }, [], nowMs)).toEqual({
      label: "Empty",
      tone: "gray",
    });

    // Healthy store without alerts.
    expect(certExpiryState(healthyCert, nowMs)).toMatchObject({ label: "Valid", tone: "green" });
    expect(
      storeSummaryBadge({ id: "ok", name: "OK", mozilla_roots: true, pem: SAMPLE_CERT_PEM, certificates: [healthyCert] }, [], nowMs),
    ).toEqual({ label: "1 cert", tone: "green" });

    // Future-dated certificate with distant expiry must not appear green in the list.
    expect(certExpiryState(futureCert, nowMs)).toMatchObject({ label: "Not yet valid", tone: "amber" });
    expect(
      storeSummaryBadge({ id: "future", name: "Future", mozilla_roots: false, pem: SAMPLE_CERT_PEM, certificates: [futureCert] }, [], nowMs),
    ).toEqual({ label: "Not yet valid", tone: "amber" });

    // Mixed valid + future-dated bundle stays amber, never green.
    expect(
      storeSummaryBadge(
        { id: "mix-future", name: "Mix Future", mozilla_roots: false, pem: SAMPLE_CERT_PEM, certificates: [healthyCert, futureCert] },
        [],
        nowMs,
      ),
    ).toEqual({ label: "Not yet valid", tone: "amber" });

    // Expiring without alert (unused store) and with open alert.
    expect(certExpiryState(expiringCert, nowMs)).toMatchObject({ label: "Expiring soon", tone: "amber" });
    expect(
      storeSummaryBadge(
        { id: "expiring-ca", name: "Expiring CA", mozilla_roots: false, pem: SAMPLE_CERT_PEM, certificates: [healthyCert, expiringCert] },
        [],
        nowMs,
      ),
    ).toEqual({ label: "Expiring soon", tone: "amber" });
    expect(
      storeSummaryBadge(
        { id: "expiring-ca", name: "Expiring CA", mozilla_roots: false, pem: SAMPLE_CERT_PEM, certificates: [healthyCert, expiringCert] },
        [expiringAlert],
        nowMs,
      ),
    ).toEqual({ label: "Expiring soon", tone: "amber" });

    // Mixed expiring + future prefers expiring soon (amber).
    expect(
      storeSummaryBadge(
        { id: "mix-amber", name: "Mix Amber", mozilla_roots: false, pem: SAMPLE_CERT_PEM, certificates: [futureCert, expiringCert] },
        [],
        nowMs,
      ),
    ).toEqual({ label: "Expiring soon", tone: "amber" });

    // Expired without alert (unused store) and with open alert always takes highest severity (red).
    expect(certExpiryState(expiredCert, nowMs)).toMatchObject({ label: "Expired", tone: "red" });
    expect(
      storeSummaryBadge(
        { id: "expired-ca", name: "Expired CA", mozilla_roots: false, pem: SAMPLE_CERT_PEM, certificates: [healthyCert, futureCert, expiredCert] },
        [],
        nowMs,
      ),
    ).toEqual({ label: "Expired cert", tone: "red" });
    expect(
      storeSummaryBadge(
        { id: "expired-ca", name: "Expired CA", mozilla_roots: false, pem: SAMPLE_CERT_PEM, certificates: [healthyCert, futureCert, expiredCert] },
        [expiredAlert],
        nowMs,
      ),
    ).toEqual({ label: "Expired cert", tone: "red" });

    // Unknown validity does not appear green in a mixed bundle.
    expect(certExpiryState(unknownCert, nowMs)).toMatchObject({ label: "Unknown", tone: "gray" });
    expect(
      storeSummaryBadge(
        { id: "mix-unknown", name: "Mix Unknown", mozilla_roots: false, pem: SAMPLE_CERT_PEM, certificates: [healthyCert, unknownCert] },
        [],
        nowMs,
      ),
    ).toEqual({ label: "Unknown", tone: "gray" });

    // Open alerts ahead of the browser clock still elevate both list and inspector consistently.
    const clockSkewExpiredAlert = makeAlert({
      id: 103,
      kind: "trust_store_certificate_expired",
      dedupe_key: "trust_store_certificate_expired:skew-ca:SHA256:ccc",
      title: "Trust store Skew CA: certificate CN=Healthy Root CA expired",
      details: {
        trust_store: "skew-ca",
        subject: healthyCert.subject,
        not_after: healthyCert.not_after,
      },
    });
    expect(certExpiryState(healthyCert, nowMs, [clockSkewExpiredAlert])).toMatchObject({ label: "Expired", tone: "red" });
    expect(
      storeSummaryBadge(
        { id: "skew-ca", name: "Skew CA", mozilla_roots: false, pem: SAMPLE_CERT_PEM, certificates: [healthyCert] },
        [clockSkewExpiredAlert],
        nowMs,
      ),
    ).toEqual({ label: "Expired cert", tone: "red" });

    const clockSkewExpiringAlert = makeAlert({
      id: 104,
      kind: "trust_store_certificate_expiring",
      dedupe_key: "trust_store_certificate_expiring:skew-warn:SHA256:ddd",
      title: "Trust store Skew Warn: certificate CN=Healthy Root CA expires soon",
      details: {
        trust_store: "skew-warn",
        subject: healthyCert.subject,
        not_after: healthyCert.not_after,
      },
    });
    expect(certExpiryState(healthyCert, nowMs, [clockSkewExpiringAlert])).toMatchObject({
      label: "Expiring soon",
      tone: "amber",
    });
    expect(
      storeSummaryBadge(
        { id: "skew-warn", name: "Skew Warn", mozilla_roots: false, pem: SAMPLE_CERT_PEM, certificates: [healthyCert] },
        [clockSkewExpiringAlert],
        nowMs,
      ),
    ).toEqual({ label: "Expiring soon", tone: "amber" });
  });

  it("renders consistent badges across list rows and inspector for future, expired, expiring, mixed, and healthy stores", async () => {
    const nowMs = Date.now();
    const healthyCert = makeCert(nowMs, { subject: "CN=Healthy Corp CA" });
    const futureCert = makeCert(nowMs, {
      subject: "CN=Staged Future Root CA",
      not_before: isoOffsetDays(nowMs, 20),
      not_after: isoOffsetDays(nowMs, 500),
    });
    const expiringCert = makeCert(nowMs, {
      subject: "CN=Soon Expiring Edge CA",
      not_after: isoOffsetDays(nowMs, 9),
    });
    const expiredCert = makeCert(nowMs, {
      subject: "CN=Old Expired Root CA",
      not_after: isoOffsetDays(nowMs, -5),
    });

    const stores: TrustStoreDef[] = [
      { id: "future-ca", name: "Future CA", mozilla_roots: false, pem: SAMPLE_CERT_PEM, certificates: [healthyCert, futureCert] },
      { id: "expiring-ca", name: "Expiring CA", mozilla_roots: false, pem: SAMPLE_CERT_PEM, certificates: [expiringCert] },
      { id: "expired-ca", name: "Expired CA", mozilla_roots: false, pem: SAMPLE_CERT_PEM, certificates: [expiredCert, futureCert] },
      { id: "healthy-ca", name: "Healthy CA", mozilla_roots: true, pem: SAMPLE_CERT_PEM, certificates: [healthyCert] },
    ];
    const alerts: Alert[] = [
      makeAlert({
        id: 201,
        kind: "trust_store_certificate_expiring",
        dedupe_key: "trust_store_certificate_expiring:expiring-ca:SHA256:111",
        title: "Trust store Expiring CA: certificate CN=Soon Expiring Edge CA expires soon",
        details: {
          trust_store: "expiring-ca",
          subject: expiringCert.subject,
          not_after: expiringCert.not_after,
        },
      }),
      // Resolved alert must not degrade the healthy store.
      makeAlert({
        id: 202,
        kind: "trust_store_certificate_expired",
        dedupe_key: "trust_store_certificate_expired:healthy-ca:SHA256:222",
        title: "Trust store Healthy CA: old cert expired",
        state: "resolved",
        details: {
          trust_store: "healthy-ca",
          subject: healthyCert.subject,
          not_after: healthyCert.not_after,
        },
      }),
    ];

    mockApi([
      { method: "GET", path: "/trust-stores", pure: true, body: { items: stores, next_cursor: null } },
      {
        method: "GET",
        path: "/alerts",
        pure: true,
        body: (c: Call) => {
          const state = c.query.get("state");
          const items = state ? alerts.filter((a) => a.state === state) : alerts;
          return { items, next_cursor: null };
        },
      },
      {
        method: "GET",
        path: "/references",
        pure: true,
        body: (c: Call) => ({
          kind: c.query.get("kind") ?? "trust_store",
          id: c.query.get("id") ?? "future-ca",
          complete: true,
          used_by: [],
          uses: [],
        }),
      },
    ]);

    renderLive("/trust-stores");
    const table = await screen.findByRole("table", { name: "Trust stores" });
    await within(table).findByRole("link", { name: "Future CA" });

    const rowFor = (label: string) => within(table).getByRole("link", { name: label }).closest("tr")!;
    const futureBadge = within(rowFor("Future CA")).getByText("Not yet valid");
    expect(futureBadge).toHaveClass("state", "amber");
    expect(within(rowFor("Expiring CA")).getByText("Expiring soon")).toHaveClass("state", "amber");
    expect(within(rowFor("Expired CA")).getByText("Expired cert")).toHaveClass("state", "red");
    expect(within(rowFor("Healthy CA")).getByText("1 cert")).toHaveClass("state", "green");

    // Open the mixed healthy + future-dated store and confirm inspector matches the list.
    fireEvent.click(within(table).getByRole("link", { name: "Future CA" }));
    const inspector = await screen.findByRole("heading", { name: "Future CA", level: 2 });
    const inspectorBody = inspector.closest<HTMLElement>(".tab-body")!;
    expect(within(inspectorBody).getByText("CN=Healthy Corp CA")).toBeInTheDocument();
    expect(within(inspectorBody).getByText("CN=Staged Future Root CA")).toBeInTheDocument();
    expect(within(inspectorBody).getAllByText("Not yet valid").every((el) => el.classList.contains("amber"))).toBe(true);
    expect(within(inspectorBody).getByText("Valid")).toHaveClass("state", "green");

    // Open the expiring store with an open alert and verify alert link and badge align.
    fireEvent.click(within(table).getByRole("link", { name: "Expiring CA" }));
    const expHeading = await screen.findByRole("heading", { name: "Expiring CA", level: 2 });
    const expBody = expHeading.closest<HTMLElement>(".tab-body")!;
    expect(within(expBody).getByText("Certificate alerts")).toBeInTheDocument();
    expect(within(expBody).getAllByText("Expiring soon").every((el) => el.classList.contains("amber"))).toBe(true);
  });
});

describe("trust store save warnings and validation separation", () => {
  it("refuses to save once after a key was discarded, and then saves without certificates", async () => {
    const saved: unknown[] = [];
    mockApi([
      { method: "GET", path: "/trust-stores", body: { items: [], next_cursor: null } },
      { method: "POST", path: "/trust-stores", body: (c: Call) => { saved.push(c.body); return reply(201, { id: (c.body as TrustStoreDef).id, entity: c.body, warnings: [] }); } },
    ]);
    renderLive("/trust-stores/new");
    fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Branch CA" } });
    fireEvent.change(screen.getByLabelText("Additional CA certificates (PEM) (optional)"), { target: { value: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----" } });
    fireEvent.click(screen.getByRole("button", { name: "Create trust store" }));
    await screen.findByText("Could not create trust store");
    expect(saved).toEqual([]);
    fireEvent.click(screen.getByRole("button", { name: "Create trust store" }));
    await waitFor(() => expect(saved).toEqual([{ id: GENERATED_ID, name: "Branch CA", mozilla_roots: true, pem: "" }]));
  });

  it("surfaces relevant Core warnings on creation and replacement while keeping validation errors distinct", async () => {
    const nowMs = Date.now();
    const expiringCert = makeCert(nowMs, {
      subject: "CN=Expiring Branch CA",
      not_after: isoOffsetDays(nowMs, 10),
    });
    const expiredCert = makeCert(nowMs, {
      subject: "CN=Expired Legacy CA",
      not_after: isoOffsetDays(nowMs, -4),
    });
    const healthyCert = makeCert(nowMs, {
      subject: "CN=Replacement Root CA",
      not_after: isoOffsetDays(nowMs, 730),
    });

    const stores: TrustStoreDef[] = [];
    let putStage = 0;

    mockApi([
      { method: "GET", path: "/trust-stores", pure: true, body: () => ({ items: stores, next_cursor: null }) },
      {
        method: "GET",
        path: /^\/trust-stores\/[^/]+$/,
        pure: true,
        body: (c: Call) => {
          const id = decodeURIComponent(c.path.slice("/trust-stores/".length));
          const found = stores.find((s) => s.id === id);
          return found ?? reply(404, { error: { code: "not_found", message: "missing" } });
        },
      },
      { method: "GET", path: "/alerts", pure: true, body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/references",
        pure: true,
        body: (c: Call) => ({
          kind: c.query.get("kind") ?? "trust_store",
          id: c.query.get("id"),
          complete: true,
          used_by: [],
          uses: [],
        }),
      },
      {
        method: "POST",
        path: "/trust-stores",
        body: (c: Call) => {
          const body = c.body as TrustStoreDef;
          const saved: TrustStoreDef = {
            ...body,
            certificates: [expiringCert],
          };
          stores.push(saved);
          return reply(201, {
            id: saved.id,
            entity: saved,
            warnings: [
              {
                severity: "warning",
                entity: "trust_store",
                id: saved.id,
                field: "pem",
                code: "certificate_expiring",
                message: `certificate 1 (${expiringCert.subject}) expires on ${expiringCert.not_after}: add its replacement before then`,
              },
            ],
          });
        },
      },
      {
        method: "PUT",
        path: /^\/trust-stores\/[^/]+$/,
        refuses: true,
        body: (c: Call) => {
          putStage += 1;
          const body = c.body as TrustStoreDef;
          if (putStage === 1) {
            const updated: TrustStoreDef = { ...body, certificates: [expiredCert] };
            stores[0] = updated;
            return {
              id: updated.id,
              entity: updated,
              warnings: [
                {
                  severity: "warning",
                  entity: "trust_store",
                  id: updated.id,
                  field: "pem",
                  code: "certificate_expired",
                  message: `certificate 1 (${expiredCert.subject}) expired on ${expiredCert.not_after}: replace it`,
                },
              ],
            };
          }
          if (putStage === 2) {
            return reply(422, {
              error: {
                code: "invalid",
                message: "validation failed",
                issues: [
                  {
                    severity: "error",
                    entity: "trust_store",
                    id: body.id,
                    field: "pem",
                    code: "bad_trust_store",
                    message: "certificate 1 (line 1) isn't an X.509 certificate",
                  },
                ],
              },
            });
          }
          const updated: TrustStoreDef = { ...body, certificates: [healthyCert] };
          stores[0] = updated;
          return { id: updated.id, entity: updated, warnings: [] };
        },
      },
    ]);

    renderLive("/trust-stores");
    fireEvent.click(await screen.findByRole("link", { name: /New trust store/i }));

    // 1. A private key pasted with a certificate is discarded at once, and nothing of it is kept.
    fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Branch CA" } });
    const pem = screen.getByLabelText("Additional CA certificates (PEM) (optional)");
    fireEvent.change(pem, { target: { value: `${SAMPLE_CERT_PEM}-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n` } });
    expect(pem).toHaveValue("");
    expect(screen.getByText(/That text holds a private key, so it was discarded/)).toBeInTheDocument();
    expect(document.body.innerHTML).not.toContain("bm90IGEga2V5");

    fireEvent.click(screen.getByRole("button", { name: "Create trust store" }));
    expect(await screen.findByText("Could not create trust store")).toBeInTheDocument();
    expect(stores).toHaveLength(0);

    // Client-side invalid PEM on creation shows a validation error and never creates the store.
    fireEvent.change(pem, { target: { value: "not a certificate" } });
    expect(screen.queryByText(/so it was discarded/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Create trust store" }));
    expect(await screen.findByText("Could not create trust store")).toBeInTheDocument();
    expect(screen.getAllByText(/Only certificates can be pasted here/).length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText(/saved with a warning/)).not.toBeInTheDocument();
    expect(stores).toHaveLength(0);

    // 2. Create a trust store with an expiring certificate warning.
    fireEvent.change(screen.getByLabelText("Additional CA certificates (PEM) (optional)"), { target: { value: SAMPLE_CERT_PEM } });
    fireEvent.click(screen.getByRole("button", { name: "Create trust store" }));

    const createTitle = await screen.findByText('Trust store "Branch CA" saved with a warning');
    const createWarning = createTitle.closest("[aria-live]") as HTMLElement;
    expect(createWarning).toBeTruthy();
    expect(within(createWarning).getByText(/CN=Expiring Branch CA/)).toBeInTheDocument();
    expect(screen.queryByText("Changes not saved")).not.toBeInTheDocument();

    // Switching to Settings keeps the one warning; Dismiss removes it.
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(screen.getAllByText(/saved with a warning/)).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByText(/saved with a warning/)).not.toBeInTheDocument();

    // 2. Replace PEM with an expired certificate -> Core warning shown on replacement.
    fireEvent.change(screen.getByLabelText("Additional CA certificates (PEM) (optional)"), { target: { value: SAMPLE_CERT_PEM_2 } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    const saveTitle = await screen.findByText('Trust store "Branch CA" saved with a warning');
    const saveWarning = saveTitle.closest("[aria-live]") as HTMLElement;
    expect(saveWarning).toBeTruthy();
    expect(within(saveWarning).getByText(/CN=Expired Legacy CA/)).toBeInTheDocument();
    expect(screen.queryByText("Changes not saved")).not.toBeInTheDocument();

    // 3. A save Core refuses changes nothing: its error shows, and the stored store's warning stays.
    fireEvent.change(screen.getByLabelText("Additional CA certificates (PEM) (optional)"), { target: { value: SAMPLE_CERT_PEM } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(await screen.findByText("Changes not saved")).toBeInTheDocument();
    expect(screen.getAllByText(/isn't an X\.509 certificate/i).length).toBeGreaterThanOrEqual(1);
    expect(within(saveWarning).getByText(/CN=Expired Legacy CA/)).toBeInTheDocument();

    // 4. Subsequent clean replacement succeeds with no warnings.
    const file = new File([SAMPLE_CERT_PEM_2], "replacement.pem", { type: "application/x-pem-file" });
    fireEvent.change(screen.getByLabelText(/Import PEM/i), { target: { files: [file] } });
    await waitFor(() =>
      expect(screen.getByLabelText<HTMLTextAreaElement>("Additional CA certificates (PEM) (optional)").value).toContain(
        SAMPLE_CERT_PEM_2.trim(),
      ),
    );
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(await screen.findByText("Trust store saved")).toBeInTheDocument();
    expect(screen.queryByText(/saved with a warning/)).not.toBeInTheDocument();
    expect(screen.queryByText("Changes not saved")).not.toBeInTheDocument();
  });
});

describe("trust store lookup by certificate subject", () => {
  const nowMs = Date.parse("2026-12-20T00:00:00Z");

  it("matches trust stores by certificate subject, name, and ID in Finder", () => {
    const stores: TrustStoreDef[] = [
      {
        id: "corp-roots",
        name: "Corporate Roots",
        mozilla_roots: false,
        pem: SAMPLE_CERT_PEM,
        certificates: [
          makeCert(nowMs, { subject: "CN=Primary Internal CA, O=Acme" }),
          makeCert(nowMs, { subject: "CN=Partner Bridge Authority, O=Globex" }),
        ],
      },
      {
        id: "lab-ca",
        name: "Lab Roots",
        mozilla_roots: true,
        pem: SAMPLE_CERT_PEM,
        certificates: [makeCert(nowMs, { subject: "CN=Lab Sandbox CA" })],
      },
    ];

    const storeMatches = (term: string, list: TrustStoreDef[]) =>
      buildFinderResults(term, { stores: list }).filter((r) => r.page === "stores");

    const bySubject = storeMatches("Partner Bridge", stores);
    expect(bySubject).toEqual([
      {
        page: "stores",
        id: "corp-roots",
        name: "Corporate Roots",
        detail: "Trust store · CN=Partner Bridge Authority, O=Globex",
      },
    ]);

    const byName = storeMatches("Lab Roots", stores);
    expect(byName).toEqual([
      {
        page: "stores",
        id: "lab-ca",
        name: "Lab Roots",
        detail: "Trust store",
      },
    ]);

    const byId = storeMatches("corp-roots", stores);
    expect(byId).toEqual([
      {
        page: "stores",
        id: "corp-roots",
        name: "Corporate Roots",
        detail: "Trust store",
      },
    ]);

    const manyStores: TrustStoreDef[] = Array.from({ length: 6 }, (_, i) => ({
      id: `branch-${i + 1}`,
      name: `Branch ${i + 1}`,
      mozilla_roots: false,
      pem: SAMPLE_CERT_PEM,
      certificates: [makeCert(nowMs, { subject: `CN=Shared Mesh Authority ${i + 1}` })],
    }));
    const capped = storeMatches("Shared Mesh Authority", manyStores);
    expect(capped).toHaveLength(6);
    expect(capped[5]).toEqual({
      page: "stores",
      name: "Show all 6 matches in Trust stores",
      all: true,
      detail: "More",
    });
    expect(buildFinderResults("Shared Mesh Authority", { stores: manyStores }, "stores").map((r) => r.id)).toEqual(manyStores.map((s) => s.id));
  });

  it("opens matches from Finder by certificate subject", async () => {
    const stores: TrustStoreDef[] = [
      {
        id: "corp-roots",
        name: "Corporate Roots",
        mozilla_roots: false,
        pem: SAMPLE_CERT_PEM,
        certificates: [
          makeCert(Date.now(), { subject: "CN=Primary Internal CA, O=Acme" }),
          makeCert(Date.now(), { subject: "CN=Partner Bridge Authority, O=Globex" }),
        ],
      },
      {
        id: "lab-ca",
        name: "Lab Roots",
        mozilla_roots: true,
        pem: SAMPLE_CERT_PEM,
        certificates: [makeCert(Date.now(), { subject: "CN=Lab Sandbox CA" })],
      },
    ];

    mockApi([
      { method: "GET", path: "/trust-stores", pure: true, body: { items: stores, next_cursor: null } },
      { method: "GET", path: "/alerts", pure: true, body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/references",
        pure: true,
        body: (c: Call) => ({
          kind: c.query.get("kind") ?? "trust_store",
          id: c.query.get("id") ?? "corp-roots",
          complete: true,
          used_by: [],
          uses: [],
        }),
      },
    ]);

    renderLive("/trust-stores");
    const table = await screen.findByRole("table", { name: "Trust stores" });

    expect(await within(table).findByRole("link", { name: "Corporate Roots" })).toBeInTheDocument();
    expect(within(table).getByRole("link", { name: "Lab Roots" })).toBeInTheDocument();

    // Finder lookup by certificate subject navigates directly to the store inspector.
    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    const finderInput = await screen.findByLabelText("Search everywhere");
    fireEvent.change(finderInput, { target: { value: "Globex" } });
    const finderDialog = screen.getByRole("dialog");
    const resultLink = await within(finderDialog).findByRole("link", { name: /Corporate Roots/i });
    expect(resultLink).toHaveAttribute("href", "/trust-stores/corp-roots");
    fireEvent.click(resultLink);
    expect(await screen.findByRole("heading", { name: "Corporate Roots", level: 2 })).toBeInTheDocument();
  });
});
