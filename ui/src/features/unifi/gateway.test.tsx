import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mutations } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { EDGE, EDGE_ID, edgeStatus, networkCore } from "@/features/network/testing";

const gateway = {
  generation: "current", id: "665f1c2ab7e4d90012ab3408", connected: true, name: "Campus gateway", edge: EDGE_ID, adoption: "adopted", is_gateway: true, tags: [], mac: "02:00:00:00:00:08",
  effective: [{ edge: EDGE_ID, assignment: "rev", ctags: [], ordinary: { profile: "infra", selected: "device_tag" },
    named: { profiles: ["infra"], selected: "named_tag" } }],
};
const ready = {
  mode: "monitor", state: "monitoring", uplinks: ["wan1"],
  families: ["ipv4", "ipv6"].map((family) => ({ family, state: "verified", block: "External block", misses: 2 })),
  watchdog: { endpoints: ["192.0.2.1:443"], failures: 0 },
};

function setup(report?: typeof ready, online = true, unavailable?: string) {
  return networkCore({
    edges: [{ ...EDGE, unifi: { gateway: { mode: report?.mode ?? "off" } }, limits: { client_qps: 85 } }],
    statuses: { [EDGE_ID]: edgeStatus({ online, gateway: report ?? null }) },
  }, [
    { path: "/unifi/devices", body: [gateway] },
    { path: "/unifi/networks", body: [] },
    { path: "/unifi/groups", body: [] },
    // The edge has its own controller: it is integrated.
    { path: "/unifi/status", body: { edges: [{
      edge: EDGE_ID, name: "Campus", gateway_unavailable: unavailable, writes_enabled: false, state: "active",
      controller: { generation: "current", edge: EDGE_ID, url: "https://console.example", api_key_secret: "key", api_key_set: true,
        writes: false, refresh_s: 300, max_age_s: 86400, updated_at: "2026-03-10T12:00:00Z" },
      site: { id: "campus-a", freshness: "fresh" },
    }] } },
  ]);
}

async function open() {
  const user = userEvent.setup();
  renderApp("/unifi-devices");
  await user.click(await screen.findByRole("button", { name: gateway.name }));
  const sheet = within(await screen.findByRole("region", { name: gateway.name }));
  const mode = await sheet.findByRole("combobox", { name: "Gateway mode" });
  return { sheet, user, mode };
}

describe("gateway destination access", () => {
  it("defaults to Off and withholds Enforce until Monitor verifies placement", async () => {
    const { calls } = setup();
    const { mode, user } = await open();
    expect(mode).toHaveTextContent("Off");
    await user.click(mode);
    expect(await screen.findByRole("option", { name: "Enforce" })).toHaveAttribute("aria-disabled", "true");
    expect(mutations(calls)).toEqual([]);
  });

  it("keeps Off available on unsupported versions despite an older positive preflight", async () => {
    setup(ready, true, "Gateway Monitor and Enforce are unsupported.");
    const { sheet, mode, user } = await open();
    expect(await sheet.findByText(/Monitor and Enforce are unsupported/)).toBeVisible();
    expect(sheet.queryByText(/Run Monitor/)).not.toBeInTheDocument();
    await user.click(mode);
    for (const name of ["Monitor", "Enforce"]) {
      expect(await screen.findByRole("option", { name })).toHaveAttribute("aria-disabled", "true");
    }
    await user.click(screen.getByRole("option", { name: "Off" }));
    expect(sheet.getByRole("button", { name: "Review gateway changes" })).toBeEnabled();
  });

  it("reports rollback, keeps Off available and refuses to rearm directly", async () => {
    setup({ ...ready, state: "rolled_back", mode: "enforce" });
    const { mode, user, sheet } = await open();
    expect(sheet.getByText(/watchdog removed/)).toBeVisible();
    await user.click(mode);
    expect(await screen.findByRole("option", { name: "Enforce" })).toHaveAttribute("aria-disabled", "true");
    await user.click(screen.getByRole("option", { name: "Off" }));
    expect(sheet.getByRole("button", { name: "Review gateway changes" })).toBeEnabled();
  });

  it("shows pending cleanup even when this release cannot apply a gateway policy", async () => {
    setup({ ...ready, mode: "off", state: "unavailable" }, true, "Gateway Monitor and Enforce are unsupported.");
    const { sheet } = await open();
    expect(await sheet.findByText(/Monitor and Enforce are unsupported/)).toBeVisible();
    expect(await sheet.findByText(/Gateway preflight/)).toHaveTextContent("Gateway preflight · unavailable");
  });

  it("reserves the management check for Core when enabling a mode", async () => {
    setup(ready);
    const { sheet, user } = await open();
    const addresses = Array.from({ length: 16 }, (_, i) => `192.0.2.${i + 1}:443`);
    await user.click(sheet.getByLabelText("Additional management endpoints"));
    await user.paste(addresses.join("\n"));
    expect(sheet.getByText("Enter at most 15 additional endpoints.")).toBeVisible();
    expect(sheet.getByRole("button", { name: "Review gateway changes" })).toBeDisabled();
  });

  it("ignores the last preflight on an offline edge", async () => {
    setup(ready, false);
    const { sheet, mode, user } = await open();
    expect(sheet.getByText(/No current gateway preflight/)).toBeVisible();
    await user.click(mode);
    expect(await screen.findByRole("option", { name: "Enforce" })).toHaveAttribute("aria-disabled", "true");
  });

  it("preserves the edge intent when adding management checks and protected destinations", async () => {
    const { calls } = setup(ready);
    const { mode, user, sheet } = await open();
    expect(sheet.getAllByText("External block")).toHaveLength(2);
    await user.click(mode);
    await user.click(await screen.findByRole("option", { name: "Enforce" }));
    await user.type(sheet.getByLabelText("Additional management endpoints"), "192.0.2.2:443");
    await user.click(sheet.getByRole("button", { name: "Add protected destination" }));
    await user.type(sheet.getByLabelText("IP address or prefix"), "192.0.2.4");
    await user.type(sheet.getByLabelText("Purpose"), "Updates");
    await user.click(sheet.getByRole("button", { name: "Review gateway changes" }));
    const review = within(await screen.findByRole("alertdialog"));
    expect(review.getByText(/Keep local management access/)).toBeVisible();
    expect(mutations(calls)).toEqual([]);
    await user.click(review.getByRole("button", { name: "Apply gateway changes" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1));
    expect(mutations(calls)[0]).toMatchObject({ method: "PUT", path: "/edges/" + EDGE_ID, body: {
      limits: { client_qps: 85 }, unifi: { gateway: { mode: "enforce", management: ["192.0.2.2:443"], protect: [{ net: "192.0.2.4", why: "Updates" }] } },
    } });
  });
});
