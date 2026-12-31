import { EDGE_HOME, EDGE_OFFICE } from "../demo/ids";
// Regression tests for issue #1014:
// - Pending controller changes and inventory warnings staying visible in EdgeSettings Overrides only.
// - Explicit client additional profiles counted and shown in Overrides only, including pending removals.
// - Networks DNS column sorting by displayed state (Paused, Pending, Redirected, UniFi) while keeping
//   separate Default profile ordering.
import { useState } from "react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { Collection } from "./collections";
import { EdgeSettings } from "./edges";
import { DeviceDetails, type DetailProps } from "./inventory";
import { preset, session, type Data, type Go, type SelectTab, type Session } from "./model";

const noopGo: Go = Object.assign(() => {}, {
  link: () => ({ href: "#", onClick: () => {} }), list: () => {},
});

const noopLink = () => ({ href: "#", onClick: () => {} });

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function makeCtx(params: {
  demo: Session;
  data: Data;
  overridesOnly: boolean;
  toggleOverrides: () => void;
  nameDraft: [string, (value: string) => void];
  tab?: string;
  setTab?: SelectTab;
  onChanged: () => void;
}): DetailProps {
  const noopTab: SelectTab = Object.assign(() => {}, { link: noopLink });
  return {
    openTrial: () => {},
    createDependency: () => {},
    duplicate: noopLink,
    healthSource: ["all", () => {}],
    nameDraft: params.nameDraft,
    data: params.data,
    go: noopGo,
    range: preset(24),
    tab: params.tab ?? "Settings",
    setTab: params.setTab ?? noopTab,
    overridesOnly: params.overridesOnly,
    toggleOverrides: params.toggleOverrides,
    demo: params.demo,
    changed: () => params.onChanged(),
  };
}

function GatewayHarness({ gatewayName }: { gatewayName: string }) {
  const [demo] = useState(() => session());
  const [, setTick] = useState(0);
  const data = demo.read();
  const station = data.stations.find((s) => s.name === gatewayName)!;
  const edge = data.edges.find((e) => e.id === station.edge)!;
  const [overridesOnly, setOverridesOnly] = useState(false);
  const [tab, setTabState] = useState("Settings");
  const nameDraft = useState(station.name);
  const setTab: SelectTab = Object.assign((next: string) => setTabState(next), { link: noopLink });
  const ctx = makeCtx({
    demo,
    data,
    overridesOnly,
    toggleOverrides: () => setOverridesOnly((v) => !v),
    nameDraft,
    tab,
    setTab,
    onChanged: () => setTick((n) => n + 1),
  });
  return (
    <>
      <output data-testid="controller-url">{edge.connection?.controller.url ?? ""}</output>
      <output data-testid="controller-secret">{edge.connection?.controller.api_key_secret ?? ""}</output>
      <output data-testid="controller-refresh">{String(edge.connection?.controller.refresh_s ?? "")}</output>
      <DeviceDetails d={station} ctx={ctx} />
    </>
  );
}

function EdgeHarness({ edgeId }: { edgeId: string }) {
  const [demo] = useState(() => session());
  const [, setTick] = useState(0);
  const data = demo.read();
  const edge = data.edges.find((e) => e.id === edgeId)!;
  const [overridesOnly, setOverridesOnly] = useState(false);
  const nameDraft = useState(edge.name);
  const ctx = makeCtx({
    demo,
    data,
    overridesOnly,
    toggleOverrides: () => setOverridesOnly((v) => !v),
    nameDraft,
    onChanged: () => setTick((n) => n + 1),
  });
  return (
    <>
      <output data-testid="controller-url">{edge.connection?.controller.url ?? ""}</output>
      <output data-testid="controller-refresh">{String(edge.connection?.controller.refresh_s ?? "")}</output>
      <EdgeSettings edge={edge} ctx={ctx} />
    </>
  );
}

function ClientHarness({ clientName, extraAllowed }: { clientName: string; extraAllowed?: string[] }) {
  const [demo] = useState(() => session());
  const [, setTick] = useState(0);
  const data = demo.read();
  const baseClient = data.clients.find((c) => c.name === clientName)!;
  const client = extraAllowed ? { ...baseClient, allowed: extraAllowed } : baseClient;
  const [overridesOnly, setOverridesOnly] = useState(false);
  const [tab, setTabState] = useState("Settings");
  const nameDraft = useState(client.name);
  const setTab: SelectTab = Object.assign((next: string) => setTabState(next), { link: noopLink });
  const ctx = makeCtx({
    demo,
    data,
    overridesOnly,
    toggleOverrides: () => setOverridesOnly((v) => !v),
    nameDraft,
    tab,
    setTab,
    onChanged: () => setTick((n) => n + 1),
  });
  return (
    <>
      <output data-testid="saved-profiles">{JSON.stringify(client.profiles)}</output>
      <output data-testid="saved-allowed">{JSON.stringify(client.allowed)}</output>
      <DeviceDetails d={client} ctx={ctx} />
    </>
  );
}

function NetworksTableHarness({ data }: { data: Data }) {
  return (
    <Collection
      page="networks"
      data={data}
      range={preset(24)}
      rowLink={noopLink}
      zoomed={false}
      following={false}
      pause={() => {}}
      onZoom={() => {}}
      select={() => {}}
      search=""
      setListPage={() => {}}
      updateScope={() => {}}
      order={() => {}}
    />
  );
}

function toggleAdditionalProfile(profileName: string) {
  fireEvent.click(screen.getByRole("combobox", { name: "Additional profiles" }));
  fireEvent.click(screen.getByRole("option", { name: profileName }));
  fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });
}

function chooseOption(label: string, optionName: string) {
  fireEvent.click(screen.getByRole("combobox", { name: label }));
  const option = screen.getByRole("option", { name: optionName });
  fireEvent.pointerDown(option);
  fireEvent.mouseUp(option);
  fireEvent.click(option);
}

function readNetworkRows() {
  const rows = screen.getAllByRole("row").slice(1);
  return rows.map((row) => {
    const cells = within(row).getAllByRole("cell");
    return {
      name: cells[0]?.textContent.trim() ?? "",
      defaultProfile: cells[3]?.textContent.trim() ?? "",
      dns: cells[4]?.textContent.trim() ?? "",
      dnsTitle: cells[4]?.getAttribute("title") ?? "",
    };
  });
}

describe("EdgeSettings Overrides only with pending controller changes (#1014)", () => {
  it("keeps a connected gateway's pending controller change and inventory warning visible until Apply or Cancel while hiding inherited fields", () => {
    render(<EdgeHarness edgeId={EDGE_HOME} />);

    // Core does not support disconnecting a configured controller, so a connected gateway omits "Not connected".
    fireEvent.click(screen.getByRole("combobox", { name: "API key secret" }));
    expect(screen.queryByRole("option", { name: "Not connected" })).not.toBeInTheDocument();
    fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });

    // Edit the controller origin on the connected gateway.
    const urlInput = screen.getByLabelText<HTMLInputElement>("Console URL");
    const originalUrl = urlInput.value;
    fireEvent.change(urlInput, { target: { value: "https://192.0.2.254" } });

    const warningText = /Confirm assignments and policies in Networks after the controller origin, secret, or trust changes\./;
    expect(screen.getByText(warningText)).toBeInTheDocument();

    // Enable Overrides only: the pending controller change and warning stay visible, ordinary inherited fields stay hidden.
    fireEvent.click(screen.getByRole("button", { name: "1 override" }));
    expect(screen.queryByText(/No overrides\./)).not.toBeInTheDocument();
    expect(screen.getByText("Pending change")).toBeInTheDocument();
    expect(screen.getAllByLabelText("Console URL")).toHaveLength(1);
    expect(screen.getByLabelText<HTMLInputElement>("Console URL").value).toBe("https://192.0.2.254");
    expect(screen.getByText(warningText)).toBeInTheDocument();
    expect(screen.queryByRole("switch", { name: "Install Picket edge updates automatically" })).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Queries per second")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Cache size (MiB)")).not.toBeInTheDocument();

    // Cancel clears the pending controller change and warning while inherited fields remain hidden.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByText("Pending change")).not.toBeInTheDocument();
    expect(screen.queryByText(warningText)).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Console URL")).not.toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Keep query timing details" })).toBeInTheDocument();
    expect(screen.getByTestId("controller-url")).toHaveTextContent(originalUrl);

    // Edit again with a trailing slash (normalized on save), re-enable Overrides only, and Apply Changes.
    fireEvent.click(screen.getByRole("button", { name: "1 override" }));
    fireEvent.change(screen.getByLabelText("Console URL"), { target: { value: "https://192.0.2.254/" } });
    fireEvent.click(screen.getByRole("button", { name: "1 override" }));
    expect(screen.getByText(warningText)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(screen.getByTestId("controller-url")).toHaveTextContent("https://192.0.2.254");
    expect(screen.queryByText("Pending change")).not.toBeInTheDocument();
    expect(screen.queryByText(warningText)).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Console URL")).not.toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Keep query timing details" })).toBeInTheDocument();
    expect(screen.queryByLabelText("Queries per second")).not.toBeInTheDocument();
  });

  it("keeps a connected gateway's pending controller secret change and warning visible through DeviceDetails and clears refresh-only edits on Apply", () => {
    render(<GatewayHarness gatewayName="Home gateway" />);

    // Change the API key secret on the connected gateway through the full DeviceDetails -> EdgeSettings tree.
    const originalSecret = screen.getByTestId("controller-secret").textContent;
    chooseOption("API key secret", "Cabin UniFi API key");

    const warningText = /Confirm assignments and policies in Networks after the controller origin, secret, or trust changes\./;
    expect(screen.getByText(warningText)).toBeInTheDocument();

    // Enable Overrides only: gateway alias card and ordinary inherited fields stay hidden, pending controller change and warning stay visible.
    fireEvent.click(screen.getByRole("button", { name: "1 override" }));
    expect(screen.queryByText(/No overrides\./)).not.toBeInTheDocument();
    expect(screen.getByText("Pending change")).toBeInTheDocument();
    expect(screen.getByText(warningText)).toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: "Default profile" })).not.toBeInTheDocument();
    expect(screen.queryByRole("switch", { name: "Install Picket edge updates automatically" })).not.toBeInTheDocument();

    // Cancel reverts the secret and hides the pending section.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByText("Pending change")).not.toBeInTheDocument();
    expect(screen.queryByText(warningText)).not.toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Keep query timing details" })).toBeInTheDocument();
    expect(screen.getByTestId("controller-secret")).toHaveTextContent(originalSecret);

    // A refresh-only edit keeps the same controller generation (no remount); Apply Changes must still clear the pending section.
    fireEvent.click(screen.getByRole("button", { name: "1 override" }));
    fireEvent.change(screen.getByLabelText("Refresh interval (seconds)"), { target: { value: "600" } });
    fireEvent.click(screen.getByRole("button", { name: "1 override" }));
    expect(screen.getByText("Pending change")).toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Refresh interval (seconds)").value).toBe("600");

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(screen.getByTestId("controller-refresh")).toHaveTextContent("600");
    expect(screen.queryByText("Pending change")).not.toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Keep query timing details" })).toBeInTheDocument();
  });

  it("keeps a standalone gateway's pending controller draft visible in Overrides only until cancelled", () => {
    render(<EdgeHarness edgeId={EDGE_OFFICE} />);

    fireEvent.change(screen.getByLabelText("Console URL"), { target: { value: "https://192.0.2.99" } });
    fireEvent.click(screen.getByRole("button", { name: "1 override" }));

    expect(screen.queryByText(/No overrides\./)).not.toBeInTheDocument();
    expect(screen.getByText("Pending change")).toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Console URL").value).toBe("https://192.0.2.99");
    expect(screen.queryByRole("switch", { name: "Install Picket edge updates automatically" })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByText("Pending change")).not.toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Keep query timing details" })).toBeInTheDocument();
  });
});

describe("DeviceAccess Overrides only for explicit additional named profiles (#1014)", () => {
  it("counts and displays an explicit additional profile with Network default, keeps pending removals visible, and handles save, cancel, and return to inherited", () => {
    render(<ClientHarness clientName="Office workstation" />);

    expect(screen.getByRole("button", { name: "0 overrides" })).toBeInTheDocument();
    expect(screen.getByTestId("saved-profiles")).toHaveTextContent("[]");
    expect(screen.getByTestId("saved-allowed")).toHaveTextContent("[]");

    // Keep Network default and add an explicit additional named profile.
    toggleAdditionalProfile("Kids");
    expect(screen.getByRole("button", { name: "1 override" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(screen.getByTestId("saved-profiles")).toHaveTextContent("[]");
    expect(screen.getByTestId("saved-allowed")).toHaveTextContent('["kids"]');
    expect(screen.getByRole("button", { name: "1 override" })).toBeInTheDocument();

    // Enable Overrides only: saved additional permission stays visible while inherited default profile stays hidden.
    fireEvent.click(screen.getByRole("button", { name: "1 override" }));
    expect(screen.queryByText(/No overrides\./)).not.toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: "Default profile" })).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Name")).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Additional profiles" })).toBeInTheDocument();
    const additionalSection = screen.getByRole("heading", { name: "Additional profiles" }).closest("section")!;
    expect(within(additionalSection).getByText("Kids")).toBeInTheDocument();

    // Remove Kids in Overrides only: pending removal remains visible without showing "No overrides.".
    toggleAdditionalProfile("Kids");
    expect(screen.getByRole("button", { name: "0 overrides" })).toBeInTheDocument();
    expect(screen.queryByText(/No overrides\./)).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Additional profiles" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Apply Changes" })).toBeInTheDocument();

    // Cancel restores the saved explicit additional permission.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("button", { name: "1 override" })).toBeInTheDocument();
    expect(screen.queryByText(/No overrides\./)).not.toBeInTheDocument();
    expect(within(screen.getByRole("heading", { name: "Additional profiles" }).closest("section")!).getByText("Kids")).toBeInTheDocument();

    // Remove Kids again and save: switching back to inherited values hides Additional profiles and shows No overrides.
    toggleAdditionalProfile("Kids");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(screen.getByTestId("saved-allowed")).toHaveTextContent("[]");
    expect(screen.getByRole("button", { name: "0 overrides" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Additional profiles" })).not.toBeInTheDocument();
    expect(screen.getByText(/No overrides\./)).toBeInTheDocument();
  });

  it("handles combined default and additional overrides returning to inherited values", () => {
    // Living room TV starts with Network default and explicit allowed: ["kids"].
    render(<ClientHarness clientName="Living room TV" />);

    expect(screen.getByRole("button", { name: "1 override" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "1 override" }));
    expect(screen.queryByText(/No overrides\./)).not.toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: "Default profile" })).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Additional profiles" })).toBeInTheDocument();

    // Show all settings, set an explicit Default profile as well, save, then return both to inherited.
    fireEvent.click(screen.getByRole("button", { name: "1 override" }));
    chooseOption("Default profile", "Guests");
    expect(screen.getByRole("button", { name: "2 overrides" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    fireEvent.click(screen.getByRole("button", { name: "2 overrides" }));
    expect(screen.getByRole("combobox", { name: "Default profile" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Additional profiles" })).toBeInTheDocument();

    // Reset Default profile back to Network default; pending reset stays visible alongside Additional profiles.
    fireEvent.click(screen.getByRole("button", { name: "Use network default" }));
    expect(screen.getByRole("button", { name: "1 override" })).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Default profile" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(screen.getByRole("button", { name: "1 override" })).toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: "Default profile" })).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Additional profiles" })).toBeInTheDocument();
  });

  it("does not count hidden additional profiles while a client has a default-profile conflict", () => {
    // Family laptop starts with conflicting default profiles (kids + guests).
    render(<ClientHarness clientName="Family laptop" extraAllowed={["default"]} />);

    expect(screen.getByRole("button", { name: "1 override" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Additional profiles" })).not.toBeInTheDocument();

    // Resolving the conflict reveals Additional profiles and updates the override count accordingly.
    chooseOption("Default profile", "Network default");
    expect(screen.getByRole("button", { name: "1 override" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Additional profiles" })).toBeInTheDocument();

    chooseOption("Default profile", "Kids");
    expect(screen.getByRole("button", { name: "2 overrides" })).toBeInTheDocument();
  });
});

describe("Networks table DNS column sorting (#1014)", () => {
  it("sorts DNS by displayed state while retaining separate Default profile ordering for shared bindings", () => {
    const data = session().read();
    render(<NetworksTableHarness data={data} />);

    // Confirm Home and Cabin LAN share the Default binding while showing Redirected and Pending.
    const initial = readNetworkRows();
    expect(initial.find((r) => r.name === "Home")).toMatchObject({
      defaultProfile: "Default",
      dns: "Redirected",
      dnsTitle: "Redirected",
    });
    expect(initial.find((r) => r.name === "Cabin LAN")).toMatchObject({
      defaultProfile: "Default",
      dns: "Pending",
      dnsTitle: "Pending",
    });

    // Sort by DNS ascending: Pending -> Redirected -> Redirected -> UniFi.
    const dnsSort = screen.getByRole("button", { name: "DNS" });
    fireEvent.click(dnsSort);
    expect(readNetworkRows().map((r) => r.dns)).toEqual(["Pending", "Redirected", "Redirected", "UniFi"]);
    expect(readNetworkRows()[0]?.name).toBe("Cabin LAN");
    expect(readNetworkRows()[3]?.name).toBe("Lab");

    // Sort by DNS descending: UniFi -> Redirected -> Redirected -> Pending.
    fireEvent.click(dnsSort);
    expect(readNetworkRows().map((r) => r.dns)).toEqual(["UniFi", "Redirected", "Redirected", "Pending"]);
    expect(readNetworkRows()[0]?.name).toBe("Lab");
    expect(readNetworkRows()[3]?.name).toBe("Cabin LAN");

    // Retain separate Default profile ordering: Unmanaged ("") -> Default ("default", both Home & Cabin LAN) -> Guests ("guests").
    const defaultSort = screen.getByRole("button", { name: "Default profile" });
    fireEvent.click(defaultSort);
    const defaultAsc = readNetworkRows();
    expect(defaultAsc.map((r) => r.defaultProfile)).toEqual(["Unmanaged", "Default", "Default", "Guests"]);
    expect(new Set(defaultAsc.slice(1, 3).map((r) => r.name))).toEqual(new Set(["Home", "Cabin LAN"]));

    fireEvent.click(defaultSort);
    const defaultDesc = readNetworkRows();
    expect(defaultDesc.map((r) => r.defaultProfile)).toEqual(["Guests", "Default", "Default", "Unmanaged"]);
    expect(new Set(defaultDesc.slice(1, 3).map((r) => r.name))).toEqual(new Set(["Home", "Cabin LAN"]));
  });

  it("orders all four DNS states (Paused, Pending, Redirected, UniFi) in both directions", () => {
    const demo = session();
    const initialData = demo.read();
    const homeEdge = initialData.edges.find((e) => e.id === EDGE_HOME)!;
    const existing = homeEdge.connection!.controller;
    // Replacing the controller of Home gateway marks Home and Guest Wi-Fi as Paused (controller_changed).
    demo.connect(EDGE_HOME, {
      url: "https://console-replacement.example",
      api_key_secret: existing.api_key_secret,
      trust_store: existing.trust_store ?? null,
      pin_sha256: existing.pin_sha256 ?? null,
      refresh_s: existing.refresh_s,
      max_age_s: existing.max_age_s,
    });
    // Confirm Guest Wi-Fi (binding and suspended policy) so all four DNS states exist at once:
    // Home=Paused, Cabin LAN=Pending, Guest Wi-Fi=Redirected, Lab=UniFi.
    const afterChange = demo.read();
    const guestNet = afterChange.networks.find((n) => n.name === "Guest Wi-Fi")!;
    demo.assignNetwork(guestNet, "guests", []);
    const guestRule = afterChange.policies.find((p) => p.network === guestNet.id && p.edge === guestNet.edge);
    if (guestRule?.suspended) demo.savePolicy(guestNet, guestRule.policy);

    const data = demo.read();
    render(<NetworksTableHarness data={data} />);

    const dnsSort = screen.getByRole("button", { name: "DNS" });
    fireEvent.click(dnsSort);
    expect(readNetworkRows().map((r) => [r.name, r.dns, r.dnsTitle])).toEqual([
      ["Home", "Paused", "Paused"],
      ["Cabin LAN", "Pending", "Pending"],
      ["Guest Wi-Fi", "Redirected", "Redirected"],
      ["Lab", "UniFi", "UniFi"],
    ]);

    fireEvent.click(dnsSort);
    expect(readNetworkRows().map((r) => [r.name, r.dns, r.dnsTitle])).toEqual([
      ["Lab", "UniFi", "UniFi"],
      ["Guest Wi-Fi", "Redirected", "Redirected"],
      ["Cabin LAN", "Pending", "Pending"],
      ["Home", "Paused", "Paused"],
    ]);
  });
});
